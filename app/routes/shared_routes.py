from fastapi import APIRouter, Depends, Request
from sqlalchemy.orm import Session, joinedload

from app.appointments import DOCTOR_TRANSITIONS, OPEN_STATUSES
from app.database import get_db
from app.models import Appointment, MedicalRecord, NursingIntake, User
from app.routes.nurse_routes import doctor_nursing_context
from app.security.clinical import read_medical_record
from app.security.rbac import (
    require_roles,
    verify_appointment_ownership,
    verify_record_ownership,
)
from app.security.sanitizer import mask_last4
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
    user: User = Depends(require_roles("patient", "doctor", "nurse", "admin")),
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

    decrypted = read_medical_record(db, request, user, record)

    msg = "Encrypted medical record saved successfully (AES-256-GCM)." if request.query_params.get("saved") == "1" else None
    if user.role == "doctor":
        template_name = "doctor/record_detail.html"
    elif user.role == "nurse":
        template_name = "nurse/record_detail.html"
    else:
        template_name = "patient/record_detail.html"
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
    show_full_contact = user.role == "doctor"
    return {
        "id": appt.id,
        "patient_id": appt.patient_id,
        "patient_ic_number": (appt.patient.ic_number if show_full_contact else mask_last4(appt.patient.ic_number)) if appt.patient else None,
        "patient_phone": (appt.patient.phone if show_full_contact else mask_last4(appt.patient.phone)) if appt.patient else None,
        "doctor_id": appt.doctor_id,
        "appointment_time": appt.appointment_time.isoformat(),
        "reason": appt.reason,
        "status": appt.status,
    }


@router.get("/api/records/{record_id}")
def api_get_record(
    record_id: int,
    request: Request,
    user: User = Depends(require_roles("patient", "doctor", "nurse", "admin")),
    db: Session = Depends(get_db),
):
    record = verify_record_ownership(db, record_id=record_id, user=user, request=request)
    return {
        "id": record.id,
        "appointment_id": record.appointment_id,
        "patient_id": record.patient_id,
        "patient_ic_number": record.patient.ic_number if record.patient else None,
        "doctor_id": record.doctor_id,
        **read_medical_record(db, request, user, record),
    }
