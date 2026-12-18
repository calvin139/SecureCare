from fastapi import APIRouter, Depends, Request
from sqlalchemy.orm import Session, joinedload

from app.appointments import DOCTOR_TRANSITIONS, OPEN_STATUSES
from app.database import get_db
from app.models import Appointment, MedicalRecord, NursingIntake, User
from app.routes.nurse_routes import doctor_nursing_context
from app.security.audit import log_security_event
from app.security.crypto import decrypt_phi
from app.security.rbac import (
    require_roles,
    verify_appointment_ownership,
    verify_record_ownership,
)
from app.web import render_template

router = APIRouter()


@router.get("/appointments/{appointment_id}")
def view_appointment_detail(
    appointment_id: int,
    request: Request,
    user: User = Depends(require_roles("patient", "doctor", "admin")),
    db: Session = Depends(get_db),
):
    appt = verify_appointment_ownership(db, appointment_id=appointment_id, user=user, request=request, allow_admin=False)
    appt = (
        db.query(Appointment)
        .options(
            joinedload(Appointment.patient),
            joinedload(Appointment.doctor),
            joinedload(Appointment.medical_record),
        )
        .filter(Appointment.id == appt.id)
        .first()
    )
    context = {"current_user": user, "appointment": appt}
    if user.role == "doctor":
        context.update(doctor_nursing_context(db, request, user, appt))
        context["status_options"] = DOCTOR_TRANSITIONS.get(appt.status, ())
        template_name = "doctor/appointment_detail.html"
    else:
        context["can_reschedule"] = (
            appt.status in OPEN_STATUSES and appt.medical_record is None
            and db.get(NursingIntake, appt.id) is None
        )
        template_name = "patient/appointment_detail.html"
    return render_template(
        request,
        template_name,
        context,
    )


@router.get("/records/{record_id}")
def view_record_detail(
    record_id: int,
    request: Request,
    user: User = Depends(require_roles("patient", "doctor", "admin")),
    db: Session = Depends(get_db),
):
    record = verify_record_ownership(db, record_id=record_id, user=user, request=request)
    record = (
        db.query(MedicalRecord)
        .options(
            joinedload(MedicalRecord.patient),
            joinedload(MedicalRecord.doctor),
            joinedload(MedicalRecord.appointment),
        )
        .filter(MedicalRecord.id == record.id)
        .first()
    )

    decrypted = {
        "diagnosis": decrypt_phi(record.diagnosis_encrypted, patient_id=record.patient_id, field_name="diagnosis"),
        "prescription": decrypt_phi(record.prescription_encrypted, patient_id=record.patient_id, field_name="prescription"),
        "clinical_notes": decrypt_phi(record.clinical_notes_encrypted, patient_id=record.patient_id, field_name="clinical_notes"),
    }

    log_security_event(
        db,
        event_type="EMR_VIEWED",
        severity="INFO",
        status="SUCCESS",
        actor=user,
        target_resource=f"record:{record.id}",
        details=f"{user.role.capitalize()} accessed decrypted EMR for patient:{record.patient_id}.",
        request=request,
    )

    msg = "Encrypted medical record saved successfully (AES-256-GCM)." if request.query_params.get("saved") == "1" else None
    template_name = "doctor/record_detail.html" if user.role == "doctor" else "patient/record_detail.html"
    return render_template(
        request,
        template_name,
        {
            "current_user": user,
            "record": record,
            "decrypted": decrypted,
            "success": msg,
        },
    )


@router.get("/api/appointments/{appointment_id}")
def api_get_appointment(
    appointment_id: int,
    request: Request,
    user: User = Depends(require_roles("patient", "doctor", "admin")),
    db: Session = Depends(get_db),
):
    appt = verify_appointment_ownership(db, appointment_id=appointment_id, user=user, request=request, allow_admin=False)
    return {
        "id": appt.id,
        "patient_id": appt.patient_id,
        "doctor_id": appt.doctor_id,
        "appointment_time": appt.appointment_time.isoformat(),
        "reason": appt.reason,
        "status": appt.status,
    }


@router.get("/api/records/{record_id}")
def api_get_record(
    record_id: int,
    request: Request,
    user: User = Depends(require_roles("patient", "doctor", "admin")),
    db: Session = Depends(get_db),
):
    record = verify_record_ownership(db, record_id=record_id, user=user, request=request)
    log_security_event(
        db,
        event_type="EMR_VIEWED",
        severity="INFO",
        status="SUCCESS",
        actor=user,
        target_resource=f"record:{record.id}",
        details=f"API EMR read by {user.role}.",
        request=request,
    )
    return {
        "id": record.id,
        "appointment_id": record.appointment_id,
        "patient_id": record.patient_id,
        "doctor_id": record.doctor_id,
        "diagnosis": decrypt_phi(record.diagnosis_encrypted, patient_id=record.patient_id, field_name="diagnosis"),
        "prescription": decrypt_phi(record.prescription_encrypted, patient_id=record.patient_id, field_name="prescription"),
        "clinical_notes": decrypt_phi(record.clinical_notes_encrypted, patient_id=record.patient_id, field_name="clinical_notes"),
    }
