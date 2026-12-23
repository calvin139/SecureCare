from fastapi import APIRouter, Depends, Form, HTTPException, Request
from fastapi.responses import RedirectResponse
from sqlalchemy.orm import Session, aliased, joinedload

from app.appointments import lock_appointment
from app.database import get_db
from app.models import Appointment, MedicalRecord, NurseAssignment, NursingIntake, User
from app.security.audit import log_security_event
from app.security.auth import verify_csrf
from app.security.clinical import read_fields
from app.security.crypto import encrypt_phi
from app.security.rbac import require_roles, verify_appointment_ownership
from app.security.sanitizer import sanitize_text
from app.web import render_template

router = APIRouter()
INTAKE_STATUS = "confirmed"
NOTE_LIMIT = 1000


def _intake_field(appointment_id: int) -> str:
    return f"nursing_intake:{appointment_id}"


def _check_csrf(db: Session, request: Request, user: User, token: str) -> None:
    if not verify_csrf(request, token):
        log_security_event(
            db, event_type="CSRF_BLOCKED", severity="WARNING", status="BLOCKED",
            actor=user, target_resource=request.url.path, request=request,
        )
        raise HTTPException(403, "Invalid or expired CSRF token.")


def _nurse_queue(db: Session, nurse_id: int):
    patient = aliased(User)
    doctor = aliased(User)
    return (
        db.query(
            Appointment.id, Appointment.patient_id, Appointment.appointment_time,
            patient.full_name.label("patient_name"),
            patient.ic_number.label("patient_ic_number"),
            patient.phone.label("patient_phone"),
            doctor.full_name.label("doctor_name"),
            NursingIntake.appointment_id.is_not(None).label("submitted"),
        )
        .join(NurseAssignment, NurseAssignment.appointment_id == Appointment.id)
        .join(patient, patient.id == Appointment.patient_id)
        .join(doctor, doctor.id == Appointment.doctor_id)
        .outerjoin(NursingIntake, NursingIntake.appointment_id == Appointment.id)
        .filter(NurseAssignment.nurse_id == nurse_id, Appointment.status == INTAKE_STATUS)
    )


def _assigned_case(db: Session, request: Request, user: User, appointment_id: int):
    case = _nurse_queue(db, user.id).filter(Appointment.id == appointment_id).one_or_none()
    if case is None:
        log_security_event(
            db, event_type="NURSING_ACCESS_BLOCKED", severity="WARNING", status="BLOCKED",
            actor=user, target_resource=f"appointment:{appointment_id}",
            details="Appointment is unavailable in the nurse's active assignment scope.",
            request=request,
        )
        # The same result covers missing, closed, and unassigned cases.
        raise HTTPException(404, "This appointment is unavailable in your nursing queue.")
    return case


def doctor_nursing_context(db: Session, request: Request, user: User, appointment: Appointment) -> dict:
    """Build nursing context after the caller has verified doctor ownership."""
    assignment = db.get(NurseAssignment, appointment.id)
    intake = db.get(NursingIntake, appointment.id)
    note = None
    if intake is not None:
        field = _intake_field(appointment.id)
        note = read_fields(
            db, request, user, appointment.patient_id, f"appointment:{appointment.id}",
            "NURSING_INTAKE_VIEWED", {field: intake.note_encrypted},
        )[field]
    nurses = []
    if appointment.status == INTAKE_STATUS:
        nurses = (
            db.query(User).filter(User.role == "nurse", User.is_active.is_(True))
            .order_by(User.full_name, User.id).all()
        )
    return {
        "nurse_assignment": assignment,
        "nursing_intake": intake,
        "nursing_note": note,
        "active_nurses": nurses,
        "can_assign_nurse": appointment.status == INTAKE_STATUS,
    }


@router.post("/doctor/appointments/{appointment_id}/nurse")
def set_nurse_assignment(
    appointment_id: int, request: Request, nurse_id: int = Form(...),
    csrf_token: str = Form(""), user: User = Depends(require_roles("doctor")),
    db: Session = Depends(get_db),
):
    _check_csrf(db, request, user, csrf_token)
    lock_appointment(db, appointment_id)
    appointment = verify_appointment_ownership(db, appointment_id=appointment_id, user=user, request=request)
    if appointment.status != INTAKE_STATUS:
        raise HTTPException(409, "Confirm this appointment before changing its nurse assignment.")

    assignment = db.get(NurseAssignment, appointment_id)
    previous_id = assignment.nurse_id if assignment else None
    new_id = nurse_id or None  # The form uses zero to remove the assignment.
    if new_id is not None:
        nurse = db.query(User.id).filter(
            User.id == new_id, User.role == "nurse", User.is_active.is_(True),
        ).first()
        if nurse is None:
            raise HTTPException(400, "Select an active nurse.")
    if new_id != previous_id:
        if assignment and new_id is None:
            db.delete(assignment)
        elif assignment:
            assignment.nurse_id = new_id
        else:
            db.add(NurseAssignment(appointment_id=appointment_id, nurse_id=new_id))
        log_security_event(
            db, event_type="NURSE_ASSIGNED" if new_id is not None else "NURSE_ASSIGNMENT_REVOKED",
            actor=user, target_resource=f"appointment:{appointment_id}",
            details=f"Previous nurse user ID {previous_id}. Current nurse user ID {new_id}.",
            request=request,
        )

    return RedirectResponse(f"/appointments/{appointment_id}", status_code=303)


@router.get("/nurse/dashboard")
def nurse_dashboard(
    request: Request, user: User = Depends(require_roles("nurse")), db: Session = Depends(get_db),
):
    cases = _nurse_queue(db, user.id).order_by(Appointment.appointment_time, Appointment.id).all()
    assigned_patient_ids = {case.patient_id for case in cases}
    records = []
    if assigned_patient_ids:
        records = (
            db.query(MedicalRecord)
            .options(joinedload(MedicalRecord.patient), joinedload(MedicalRecord.doctor))
            .filter(MedicalRecord.patient_id.in_(assigned_patient_ids))
            .order_by(MedicalRecord.updated_at.desc(), MedicalRecord.id.desc())
            .all()
        )
    return render_template(
        request,
        "nurse/dashboard.html",
        {"current_user": user, "cases": cases, "records": records},
    )


@router.get("/nurse/appointments/{appointment_id}")
def nurse_appointment(
    appointment_id: int, request: Request, user: User = Depends(require_roles("nurse")),
    db: Session = Depends(get_db),
):
    case = _assigned_case(db, request, user, appointment_id)
    log_security_event(
        db, event_type="NURSING_CASE_VIEWED", actor=user,
        target_resource=f"appointment:{appointment_id}", request=request,
    )
    return render_template(request, "nurse/appointment.html", {"current_user": user, "case": case})


@router.post("/nurse/appointments/{appointment_id}/intake")
def submit_intake(
    appointment_id: int, request: Request, note: str = Form(...),
    csrf_token: str = Form(""), user: User = Depends(require_roles("nurse")),
    db: Session = Depends(get_db),
):
    _check_csrf(db, request, user, csrf_token)
    lock_appointment(db, appointment_id)
    case = _assigned_case(db, request, user, appointment_id)
    if case.submitted:
        raise HTTPException(409, "An intake has already been submitted for this appointment.")
    cleaned, _ = sanitize_text(note, max_length=NOTE_LIMIT + 1)
    if len(note.strip()) > NOTE_LIMIT or not cleaned or len(cleaned) > NOTE_LIMIT:
        return render_template(
            request, "nurse/appointment.html",
            {"current_user": user, "case": case, "error": "Enter an intake note of 1 to 1,000 characters."},
            status_code=400,
        )
    db.add(NursingIntake(
        appointment_id=appointment_id, nurse_id=user.id,
        note_encrypted=encrypt_phi(
            cleaned, patient_id=case.patient_id, field_name=_intake_field(appointment_id),
        ),
    ))
    # The existing audit helper commits the note and its event together.
    log_security_event(
        db, event_type="NURSING_INTAKE_SUBMITTED", actor=user,
        target_resource=f"appointment:{appointment_id}", request=request,
    )
    return RedirectResponse(f"/nurse/appointments/{appointment_id}", status_code=303)
