from fastapi import APIRouter, Depends, Form, HTTPException, Request, status
from fastapi.responses import RedirectResponse
from sqlalchemy.orm import Session, joinedload

from app.database import get_db
from app.models import Appointment, MedicalRecord, User
from app.security.audit import log_security_event
from app.security.auth import verify_csrf
from app.security.crypto import decrypt_phi, encrypt_phi
from app.security.rbac import require_roles, verify_appointment_ownership, verify_record_ownership
from app.security.sanitizer import sanitize_text
from app.web import render_template

router = APIRouter()

ALLOWED_APPOINTMENT_STATUSES = {"pending", "confirmed", "completed", "cancelled"}


@router.get("/doctor/dashboard")
def doctor_dashboard(
    request: Request,
    user: User = Depends(require_roles("doctor")),
    db: Session = Depends(get_db),
):
    appointments = (
        db.query(Appointment)
        .options(joinedload(Appointment.patient), joinedload(Appointment.medical_record))
        .filter(Appointment.doctor_id == user.id)
        .order_by(Appointment.appointment_time.asc())
        .all()
    )
    records = (
        db.query(MedicalRecord)
        .options(joinedload(MedicalRecord.patient), joinedload(MedicalRecord.appointment))
        .filter(MedicalRecord.doctor_id == user.id)
        .order_by(MedicalRecord.updated_at.desc())
        .all()
    )

    decrypted_records = []
    for rec in records:
        decrypted_records.append(
            {
                "id": rec.id,
                "appointment_id": rec.appointment_id,
                "patient_name": rec.patient.full_name if rec.patient else "Unknown",
                "diagnosis": decrypt_phi(rec.diagnosis_encrypted, patient_id=rec.patient_id, field_name="diagnosis"),
                "prescription": decrypt_phi(rec.prescription_encrypted, patient_id=rec.patient_id, field_name="prescription"),
                "updated_at": rec.updated_at,
            }
        )

    msg = None
    if request.query_params.get("updated") == "1":
        msg = "Appointment status updated."
    elif request.query_params.get("emr_saved") == "1":
        msg = "Encrypted medical record saved with AES-256-GCM."

    return render_template(
        request,
        "doctor/dashboard.html",
        {
            "current_user": user,
            "appointments": appointments,
            "records": decrypted_records,
            "success": msg,
        },
    )


@router.post("/appointments/{appointment_id}/status")
def update_appointment_status(
    appointment_id: int,
    request: Request,
    new_status: str = Form(...),
    csrf_token: str = Form(""),
    user: User = Depends(require_roles("doctor")),
    db: Session = Depends(get_db),
):
    if not verify_csrf(request, csrf_token):
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Invalid or expired CSRF token.")

    appt = verify_appointment_ownership(db, appointment_id=appointment_id, user=user, request=request)
    status_clean = new_status.strip().lower()
    if status_clean not in ALLOWED_APPOINTMENT_STATUSES:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Invalid appointment status.")

    appt.status = status_clean
    db.commit()

    log_security_event(
        db,
        event_type="APPOINTMENT_UPDATED",
        severity="INFO",
        status="SUCCESS",
        actor=user,
        target_resource=f"appointment:{appt.id}",
        details=f"Doctor updated appointment status to '{status_clean}'.",
        request=request,
    )
    return RedirectResponse(url="/doctor/dashboard?updated=1", status_code=status.HTTP_303_SEE_OTHER)


@router.get("/doctor/appointments/{appointment_id}/record/new")
def new_record_page(
    appointment_id: int,
    request: Request,
    user: User = Depends(require_roles("doctor")),
    db: Session = Depends(get_db),
):
    appt = verify_appointment_ownership(db, appointment_id=appointment_id, user=user, request=request)
    if appt.medical_record:
        return RedirectResponse(url=f"/records/{appt.medical_record.id}/edit", status_code=status.HTTP_303_SEE_OTHER)

    return render_template(
        request,
        "doctor/record_form.html",
        {
            "current_user": user,
            "appointment": appt,
            "mode": "create",
            "form_data": {"diagnosis": "", "prescription": "", "clinical_notes": ""},
        },
    )


@router.post("/doctor/appointments/{appointment_id}/record/new")
def create_record_submit(
    appointment_id: int,
    request: Request,
    diagnosis: str = Form(...),
    prescription: str = Form(...),
    clinical_notes: str = Form(""),
    csrf_token: str = Form(""),
    user: User = Depends(require_roles("doctor")),
    db: Session = Depends(get_db),
):
    if not verify_csrf(request, csrf_token):
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Invalid or expired CSRF token.")

    appt = verify_appointment_ownership(db, appointment_id=appointment_id, user=user, request=request)
    if appt.medical_record:
        return RedirectResponse(url=f"/records/{appt.medical_record.id}/edit", status_code=status.HTTP_303_SEE_OTHER)

    clean_diag, xss_d = sanitize_text(diagnosis, max_length=2000)
    clean_presc, xss_p = sanitize_text(prescription, max_length=2000)
    clean_notes, xss_n = sanitize_text(clinical_notes, max_length=3000)

    errors: list[str] = []
    if len(clean_diag) < 3:
        errors.append("Diagnosis must be at least 3 characters.")
    if len(clean_presc) < 3:
        errors.append("Prescription must be at least 3 characters.")

    if errors:
        return render_template(
            request,
            "doctor/record_form.html",
            {
                "current_user": user,
                "appointment": appt,
                "mode": "create",
                "errors": errors,
                "form_data": {
                    "diagnosis": clean_diag,
                    "prescription": clean_presc,
                    "clinical_notes": clean_notes,
                },
            },
            status_code=status.HTTP_400_BAD_REQUEST,
        )

    record = MedicalRecord(
        appointment_id=appt.id,
        patient_id=appt.patient_id,
        doctor_id=user.id,
        diagnosis_encrypted=encrypt_phi(clean_diag, patient_id=appt.patient_id, field_name="diagnosis"),
        prescription_encrypted=encrypt_phi(clean_presc, patient_id=appt.patient_id, field_name="prescription"),
        clinical_notes_encrypted=encrypt_phi(clean_notes, patient_id=appt.patient_id, field_name="clinical_notes")
        if clean_notes
        else None,
    )
    appt.status = "completed"
    db.add(record)
    db.commit()
    db.refresh(record)

    if xss_d or xss_p or xss_n:
        log_security_event(
            db,
            event_type="XSS_SANITIZED",
            severity="WARNING",
            status="BLOCKED",
            actor=user,
            target_resource=f"record:{record.id}",
            details="HTML/script markup stripped from EMR input fields before AES-256-GCM encryption.",
            request=request,
        )

    log_security_event(
        db,
        event_type="EMR_CREATED",
        severity="INFO",
        status="SUCCESS",
        actor=user,
        target_resource=f"record:{record.id}",
        details=f"Created AES-256-GCM encrypted EMR for patient:{appt.patient_id} (appointment:{appt.id}).",
        request=request,
    )

    return RedirectResponse(url=f"/records/{record.id}?saved=1", status_code=status.HTTP_303_SEE_OTHER)


@router.get("/records/{record_id}/edit")
def edit_record_page(
    record_id: int,
    request: Request,
    user: User = Depends(require_roles("doctor")),
    db: Session = Depends(get_db),
):
    record = verify_record_ownership(db, record_id=record_id, user=user, request=request)
    appt = db.query(Appointment).options(joinedload(Appointment.patient)).filter(Appointment.id == record.appointment_id).first()

    return render_template(
        request,
        "doctor/record_form.html",
        {
            "current_user": user,
            "appointment": appt,
            "record": record,
            "mode": "edit",
            "form_data": {
                "diagnosis": decrypt_phi(record.diagnosis_encrypted, patient_id=record.patient_id, field_name="diagnosis"),
                "prescription": decrypt_phi(record.prescription_encrypted, patient_id=record.patient_id, field_name="prescription"),
                "clinical_notes": decrypt_phi(record.clinical_notes_encrypted, patient_id=record.patient_id, field_name="clinical_notes"),
            },
        },
    )


@router.post("/records/{record_id}/edit")
def edit_record_submit(
    record_id: int,
    request: Request,
    diagnosis: str = Form(...),
    prescription: str = Form(...),
    clinical_notes: str = Form(""),
    csrf_token: str = Form(""),
    user: User = Depends(require_roles("doctor")),
    db: Session = Depends(get_db),
):
    if not verify_csrf(request, csrf_token):
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Invalid or expired CSRF token.")

    record = verify_record_ownership(db, record_id=record_id, user=user, request=request)
    appt = db.query(Appointment).options(joinedload(Appointment.patient)).filter(Appointment.id == record.appointment_id).first()

    clean_diag, xss_d = sanitize_text(diagnosis, max_length=2000)
    clean_presc, xss_p = sanitize_text(prescription, max_length=2000)
    clean_notes, xss_n = sanitize_text(clinical_notes, max_length=3000)

    errors: list[str] = []
    if len(clean_diag) < 3:
        errors.append("Diagnosis must be at least 3 characters.")
    if len(clean_presc) < 3:
        errors.append("Prescription must be at least 3 characters.")

    if errors:
        return render_template(
            request,
            "doctor/record_form.html",
            {
                "current_user": user,
                "appointment": appt,
                "record": record,
                "mode": "edit",
                "errors": errors,
                "form_data": {
                    "diagnosis": clean_diag,
                    "prescription": clean_presc,
                    "clinical_notes": clean_notes,
                },
            },
            status_code=status.HTTP_400_BAD_REQUEST,
        )

    record.diagnosis_encrypted = encrypt_phi(clean_diag, patient_id=record.patient_id, field_name="diagnosis")
    record.prescription_encrypted = encrypt_phi(clean_presc, patient_id=record.patient_id, field_name="prescription")
    record.clinical_notes_encrypted = (
        encrypt_phi(clean_notes, patient_id=record.patient_id, field_name="clinical_notes")
        if clean_notes
        else None
    )
    db.commit()

    if xss_d or xss_p or xss_n:
        log_security_event(
            db,
            event_type="XSS_SANITIZED",
            severity="WARNING",
            status="BLOCKED",
            actor=user,
            target_resource=f"record:{record.id}",
            details="HTML/script markup stripped from updated EMR fields.",
            request=request,
        )

    log_security_event(
        db,
        event_type="EMR_UPDATED",
        severity="INFO",
        status="SUCCESS",
        actor=user,
        target_resource=f"record:{record.id}",
        details=f"Re-encrypted and updated EMR for patient:{record.patient_id}.",
        request=request,
    )

    return RedirectResponse(url=f"/records/{record.id}?saved=1", status_code=status.HTTP_303_SEE_OTHER)
