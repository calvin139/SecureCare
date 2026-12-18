from fastapi import APIRouter, Depends, Form, HTTPException, Request, status
from fastapi.responses import RedirectResponse
from sqlalchemy.orm import Session, joinedload

from app.appointments import (
    OPEN_STATUSES, lock_appointment, lock_doctor_schedule, parse_future_time,
    revoke_nurse_assignment, slot_is_available,
)
from app.database import get_db
from app.models import Appointment, MedicalRecord, NursingIntake, User
from app.security.audit import log_security_event
from app.security.auth import ensure_utc, verify_csrf
from app.security.crypto import decrypt_phi
from app.security.rbac import require_roles, verify_appointment_ownership
from app.security.sanitizer import sanitize_text
from app.web import render_template

router = APIRouter()


@router.get("/patient/dashboard")
def patient_dashboard(
    request: Request,
    user: User = Depends(require_roles("patient")),
    db: Session = Depends(get_db),
):
    appointments = (
        db.query(Appointment)
        .options(joinedload(Appointment.doctor), joinedload(Appointment.medical_record))
        .filter(Appointment.patient_id == user.id)
        .order_by(Appointment.appointment_time.desc())
        .all()
    )
    records = (
        db.query(MedicalRecord)
        .options(joinedload(MedicalRecord.doctor), joinedload(MedicalRecord.appointment))
        .filter(MedicalRecord.patient_id == user.id)
        .order_by(MedicalRecord.created_at.desc())
        .all()
    )

    decrypted_records = []
    for rec in records:
        decrypted_records.append(
            {
                "id": rec.id,
                "appointment_id": rec.appointment_id,
                "doctor_name": rec.doctor.full_name if rec.doctor else "Unknown",
                "doctor_specialty": rec.doctor.specialty if rec.doctor else "",
                "diagnosis": decrypt_phi(rec.diagnosis_encrypted, patient_id=rec.patient_id, field_name="diagnosis"),
                "prescription": decrypt_phi(rec.prescription_encrypted, patient_id=rec.patient_id, field_name="prescription"),
                "created_at": rec.created_at,
            }
        )

    msg = None
    if request.query_params.get("booked") == "1":
        msg = "Appointment booked successfully."
    elif request.query_params.get("cancelled") == "1":
        msg = "Appointment cancelled."
    elif request.query_params.get("rescheduled") == "1":
        msg = "Appointment rescheduled."

    return render_template(
        request,
        "patient/dashboard.html",
        {
            "current_user": user,
            "appointments": appointments,
            "records": decrypted_records,
            "success": msg,
        },
    )


@router.get("/patient/book")
def book_appointment_page(
    request: Request,
    user: User = Depends(require_roles("patient")),
    db: Session = Depends(get_db),
):
    doctors = (
        db.query(User)
        .filter(User.role == "doctor", User.is_active.is_(True))
        .order_by(User.full_name.asc())
        .all()
    )
    return render_template(
        request,
        "patient/book_appointment.html",
        {"current_user": user, "doctors": doctors},
    )


@router.post("/patient/book")
def book_appointment_submit(
    request: Request,
    doctor_id: int = Form(...),
    appointment_time: str = Form(...),
    reason: str = Form(...),
    csrf_token: str = Form(""),
    user: User = Depends(require_roles("patient")),
    db: Session = Depends(get_db),
):
    if not verify_csrf(request, csrf_token):
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Invalid or expired CSRF token.")

    doctors = (
        db.query(User)
        .filter(User.role == "doctor", User.is_active.is_(True))
        .order_by(User.full_name.asc())
        .all()
    )

    clean_reason, xss_stripped = sanitize_text(reason, max_length=500)
    errors: list[str] = []
    if len(clean_reason) < 3:
        errors.append("Please provide a valid visit reason (at least 3 characters).")

    try:
        parsed_dt = parse_future_time(appointment_time)
    except (ValueError, OverflowError):
        errors.append("Please enter a valid future date and time.")
        parsed_dt = None

    lock_doctor_schedule(db, doctor_id)
    doctor = db.query(User).filter(User.id == doctor_id, User.role == "doctor", User.is_active.is_(True)).first()
    conflict = doctor is not None and parsed_dt is not None and not slot_is_available(db, doctor_id, parsed_dt)
    if not doctor:
        errors.append("Selected doctor is invalid or unavailable.")
    if conflict:
        errors.append("This doctor already has an appointment in that 30-minute slot. Choose a different time.")

    if errors:
        return render_template(
            request,
            "patient/book_appointment.html",
            {
                "current_user": user,
                "doctors": doctors,
                "errors": errors,
                "form_data": {"doctor_id": doctor_id, "appointment_time": appointment_time, "reason": clean_reason},
            },
            status_code=409 if conflict else 400,
        )

    appt = Appointment(
        patient_id=user.id,
        doctor_id=doctor.id,
        appointment_time=parsed_dt,
        reason=clean_reason,
        status="pending",
    )
    db.add(appt)
    db.flush()

    if xss_stripped:
        log_security_event(
            db,
            event_type="XSS_SANITIZED",
            severity="WARNING",
            status="BLOCKED",
            actor=user,
            target_resource=f"appointment:{appt.id}",
            details="HTML/script markup stripped from appointment reason field.",
            request=request,
        )

    log_security_event(
        db,
        event_type="APPOINTMENT_CREATED",
        severity="INFO",
        status="SUCCESS",
        actor=user,
        target_resource=f"appointment:{appt.id}",
        details=f"Patient booked appointment with Dr. {doctor.full_name}.",
        request=request,
    )

    return RedirectResponse(url="/patient/dashboard?booked=1", status_code=status.HTTP_303_SEE_OTHER)


@router.post("/appointments/{appointment_id}/cancel")
def cancel_appointment(
    appointment_id: int,
    request: Request,
    csrf_token: str = Form(""),
    user: User = Depends(require_roles("patient", "doctor")),
    db: Session = Depends(get_db),
):
    if not verify_csrf(request, csrf_token):
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Invalid or expired CSRF token.")

    lock_appointment(db, appointment_id)
    appt = verify_appointment_ownership(db, appointment_id=appointment_id, user=user, request=request)
    dest = "/doctor/dashboard?updated=1" if user.role == "doctor" else "/patient/dashboard?cancelled=1"
    if appt.status == "cancelled":
        return RedirectResponse(url=dest, status_code=303)
    if appt.status not in OPEN_STATUSES:
        raise HTTPException(409, "Only pending or confirmed appointments can be cancelled.")

    appt.status = "cancelled"
    details = f"Appointment cancelled by {user.role}."
    if revoke_nurse_assignment(db, appointment_id):
        details += " Nursing assignment removed."
    log_security_event(
        db, event_type="APPOINTMENT_CANCELLED", actor=user,
        target_resource=f"appointment:{appt.id}", details=details, request=request,
    )
    return RedirectResponse(url=dest, status_code=303)


@router.post("/appointments/{appointment_id}/reschedule")
def reschedule_appointment(
    appointment_id: int,
    request: Request,
    appointment_time: str = Form(...),
    csrf_token: str = Form(""),
    user: User = Depends(require_roles("patient")),
    db: Session = Depends(get_db),
):
    if not verify_csrf(request, csrf_token):
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Invalid or expired CSRF token.")

    lock_appointment(db, appointment_id)
    appt = verify_appointment_ownership(db, appointment_id=appointment_id, user=user, request=request)
    if appt.status not in OPEN_STATUSES:
        raise HTTPException(409, "Only pending or confirmed appointments can be rescheduled.")
    if appt.medical_record or db.get(NursingIntake, appointment_id):
        raise HTTPException(409, "Contact the clinic to change an appointment after intake or clinical documentation.")

    try:
        parsed_dt = parse_future_time(appointment_time)
    except (ValueError, OverflowError):
        raise HTTPException(400, "Please enter a valid future date and time.")

    destination = "/patient/dashboard?rescheduled=1"
    if ensure_utc(appt.appointment_time) == parsed_dt:
        return RedirectResponse(url=destination, status_code=303)
    lock_doctor_schedule(db, appt.doctor_id)
    if not slot_is_available(db, appt.doctor_id, parsed_dt, exclude_appointment_id=appointment_id):
        raise HTTPException(409, "This doctor already has an appointment in that 30-minute slot.")

    appt.appointment_time = parsed_dt
    appt.status = "pending"
    details = "Patient rescheduled appointment. Doctor confirmation is required."
    if revoke_nurse_assignment(db, appointment_id):
        details += " Nursing assignment removed."
    log_security_event(
        db, event_type="APPOINTMENT_RESCHEDULED", actor=user,
        target_resource=f"appointment:{appt.id}", details=details, request=request,
    )
    return RedirectResponse(url=destination, status_code=303)
