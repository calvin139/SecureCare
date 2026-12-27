import csv
import io
from fastapi import APIRouter, Depends, Form, HTTPException, Request, status
from fastapi.responses import RedirectResponse, StreamingResponse
from sqlalchemy import func, or_
from sqlalchemy.orm import Session, joinedload

from app.database import get_db
from app.models import Appointment, AuditLog, MedicalRecord, User
from app.security.audit import log_security_event
from app.security.auth import is_account_locked, lock_user, revoke_user_access, verify_csrf
from app.security.passwords import hash_password, validate_password_strength
from app.security.rbac import require_roles
from app.security.sanitizer import (
    csv_safe_cell, is_valid_email, is_valid_phone, sanitize_email, sanitize_phone, sanitize_text,
)
from app.web import render_template

router = APIRouter()

ALLOWED_ROLES = {"patient", "doctor", "nurse", "admin"}


@router.get("/admin/dashboard")
def admin_dashboard(
    request: Request,
    user: User = Depends(require_roles("admin")),
    db: Session = Depends(get_db),
):
    total_users = db.query(func.count(User.id)).scalar() or 0
    patient_count = db.query(func.count(User.id)).filter(User.role == "patient").scalar() or 0
    doctor_count = db.query(func.count(User.id)).filter(User.role == "doctor").scalar() or 0
    nurse_count = db.query(func.count(User.id)).filter(User.role == "nurse").scalar() or 0
    appointment_count = db.query(func.count(Appointment.id)).scalar() or 0
    encrypted_record_count = db.query(func.count(MedicalRecord.id)).scalar() or 0
    critical_events_count = db.query(func.count(AuditLog.id)).filter(AuditLog.severity == "CRITICAL").scalar() or 0
    blocked_attacks_count = db.query(func.count(AuditLog.id)).filter(AuditLog.status == "BLOCKED").scalar() or 0

    all_users = db.query(User).all()
    locked_accounts = sum(1 for u in all_users if is_account_locked(u)[0])

    # Metadata-only appointment schedule (Admin does NOT decrypt patient clinical notes)
    recent_appointments = (
        db.query(Appointment)
        .options(joinedload(Appointment.patient), joinedload(Appointment.doctor))
        .order_by(Appointment.appointment_time.desc())
        .limit(8)
        .all()
    )

    recent_alerts = (
        db.query(AuditLog)
        .filter(AuditLog.severity.in_(["WARNING", "CRITICAL"]))
        .order_by(AuditLog.timestamp.desc(), AuditLog.id.desc())
        .limit(8)
        .all()
    )

    return render_template(
        request,
        "admin/dashboard.html",
        {
            "current_user": user,
            "stats": {
                "total_users": total_users,
                "patient_count": patient_count,
                "doctor_count": doctor_count,
                "nurse_count": nurse_count,
                "appointment_count": appointment_count,
                "encrypted_record_count": encrypted_record_count,
                "critical_events_count": critical_events_count,
                "blocked_attacks_count": blocked_attacks_count,
                "locked_accounts": locked_accounts,
            },
            "recent_appointments": recent_appointments,
            "recent_alerts": recent_alerts,
        },
    )


@router.get("/admin/users")
def admin_users_page(
    request: Request,
    user: User = Depends(require_roles("admin")),
    db: Session = Depends(get_db),
):
    users = db.query(User).order_by(User.id.asc()).all()
    user_rows = []
    for u in users:
        locked, remaining_sec = is_account_locked(u)
        user_rows.append(
            {
                "user": u,
                "is_locked": locked,
                "lock_remaining_sec": remaining_sec,
            }
        )

    msg = None
    if request.query_params.get("created") == "1":
        msg = "New user account created with Argon2id password hash."
    elif request.query_params.get("unlocked") == "1":
        msg = "Account unlocked and failed login counter reset."
    elif request.query_params.get("toggled") == "1":
        msg = "Account activation status updated."

    return render_template(
        request,
        "admin/users.html",
        {"current_user": user, "user_rows": user_rows, "success": msg},
    )


@router.post("/admin/users/create")
def admin_create_user(
    request: Request,
    full_name: str = Form(...),
    email: str = Form(...),
    role: str = Form(...),
    specialty: str = Form(""),
    phone: str = Form(""),
    password: str = Form(...),
    csrf_token: str = Form(""),
    user: User = Depends(require_roles("admin")),
    db: Session = Depends(get_db),
):
    if not verify_csrf(request, csrf_token):
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Invalid or expired CSRF token.")

    clean_name, _ = sanitize_text(full_name, max_length=120)
    clean_email = sanitize_email(email)
    clean_role = role.strip().lower()
    clean_specialty, _ = sanitize_text(specialty, max_length=120)
    clean_phone, _ = sanitize_phone(phone)

    errors: list[str] = []
    if len(clean_name) < 2:
        errors.append("Full name must be at least 2 characters.")
    if not is_valid_email(clean_email):
        errors.append("Valid email address is required.")
    if phone.strip() and not is_valid_phone(clean_phone):
        errors.append("Please enter a valid phone number (at least 7 digits).")
    if clean_role not in ALLOWED_ROLES:
        errors.append("Invalid role selected.")
    if db.query(User).filter(User.email == clean_email).first():
        errors.append("An account with that email already exists.")
    errors.extend(validate_password_strength(password, clean_email))

    if errors:
        users = db.query(User).order_by(User.id.asc()).all()
        user_rows = [{"user": u, "is_locked": is_account_locked(u)[0], "lock_remaining_sec": is_account_locked(u)[1]} for u in users]
        return render_template(
            request,
            "admin/users.html",
            {
                "current_user": user,
                "user_rows": user_rows,
                "errors": errors,
                "form_data": {
                    "full_name": clean_name,
                    "email": clean_email,
                    "role": clean_role,
                    "specialty": clean_specialty,
                    "phone": clean_phone,
                },
            },
            status_code=status.HTTP_400_BAD_REQUEST,
        )

    new_user = User(
        full_name=clean_name,
        email=clean_email,
        role=clean_role,
        specialty=clean_specialty if clean_role == "doctor" else None,
        phone=clean_phone or None,
        password_hash=hash_password(password),
        is_active=True,
    )
    db.add(new_user)
    db.commit()
    db.refresh(new_user)

    log_security_event(
        db,
        event_type="ADMIN_USER_CREATED",
        severity="INFO",
        status="SUCCESS",
        actor=user,
        target_resource=f"user:{new_user.id}",
        details=f"Admin created {clean_role} account for {clean_email}.",
        request=request,
    )
    return RedirectResponse(url="/admin/users?created=1", status_code=status.HTTP_303_SEE_OTHER)


@router.post("/admin/users/{target_user_id}/unlock")
def admin_unlock_user(
    target_user_id: int,
    request: Request,
    csrf_token: str = Form(""),
    user: User = Depends(require_roles("admin")),
    db: Session = Depends(get_db),
):
    if not verify_csrf(request, csrf_token):
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Invalid or expired CSRF token.")

    target = lock_user(db, target_user_id)
    if not target:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="User not found.")

    target.failed_login_attempts = 0
    target.locked_until = None
    db.commit()

    log_security_event(
        db,
        event_type="ADMIN_ACCOUNT_UNLOCKED",
        severity="INFO",
        status="SUCCESS",
        actor=user,
        target_resource=f"user:{target.id}",
        details=f"Admin unlocked account {target.email} and reset failed attempts.",
        request=request,
    )
    return RedirectResponse(url="/admin/users?unlocked=1", status_code=status.HTTP_303_SEE_OTHER)


@router.post("/admin/users/{target_user_id}/toggle-active")
def admin_toggle_user_active(
    target_user_id: int,
    request: Request,
    csrf_token: str = Form(""),
    user: User = Depends(require_roles("admin")),
    db: Session = Depends(get_db),
):
    if not verify_csrf(request, csrf_token):
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Invalid or expired CSRF token.")

    if target_user_id == user.id:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="You cannot deactivate your own Admin account.")

    target = lock_user(db, target_user_id)
    if not target:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="User not found.")

    target.is_active = not target.is_active
    if not target.is_active:
        revoke_user_access(db, target)

    state = "activated" if target.is_active else "deactivated"
    log_security_event(
        db,
        event_type="ADMIN_USER_STATUS_CHANGED",
        severity="WARNING" if not target.is_active else "INFO",
        status="SUCCESS",
        actor=user,
        target_resource=f"user:{target.id}",
        details=f"Admin {state} user account {target.email}.",
        request=request,
    )
    return RedirectResponse(url="/admin/users?toggled=1", status_code=status.HTTP_303_SEE_OTHER)


def _filtered_audit_query(db: Session, severity: str, event_type: str, status_filter: str, q: str):
    query = db.query(AuditLog)
    if severity and severity in ("INFO", "WARNING", "CRITICAL"):
        query = query.filter(AuditLog.severity == severity)
    if event_type:
        query = query.filter(AuditLog.event_type == event_type)
    if status_filter and status_filter in ("SUCCESS", "FAILURE", "BLOCKED"):
        query = query.filter(AuditLog.status == status_filter)
    if q:
        pattern = f"%{q}%"
        query = query.filter(
            or_(
                AuditLog.actor_email.ilike(pattern),
                AuditLog.target_resource.ilike(pattern),
                AuditLog.details.ilike(pattern),
                AuditLog.ip_address.ilike(pattern),
                AuditLog.event_type.ilike(pattern),
            )
        )
    return query.order_by(AuditLog.timestamp.desc(), AuditLog.id.desc())


@router.get("/admin/audit-logs")
def admin_audit_logs(
    request: Request,
    severity: str = "",
    event_type: str = "",
    status_filter: str = "",
    q: str = "",
    user: User = Depends(require_roles("admin")),
    db: Session = Depends(get_db),
):
    clean_sev, _ = sanitize_text(severity, max_length=16)
    clean_evt, _ = sanitize_text(event_type, max_length=64)
    clean_status, _ = sanitize_text(status_filter, max_length=16)
    clean_q, _ = sanitize_text(q, max_length=120)

    logs = _filtered_audit_query(db, clean_sev.upper(), clean_evt.upper(), clean_status.upper(), clean_q).limit(250).all()

    distinct_events = [
        row[0]
        for row in db.query(AuditLog.event_type).distinct().order_by(AuditLog.event_type.asc()).all()
    ]

    kpi = {
        "total": db.query(func.count(AuditLog.id)).scalar() or 0,
        "critical": db.query(func.count(AuditLog.id)).filter(AuditLog.severity == "CRITICAL").scalar() or 0,
        "blocked": db.query(func.count(AuditLog.id)).filter(AuditLog.status == "BLOCKED").scalar() or 0,
        "failed_logins": db.query(func.count(AuditLog.id)).filter(AuditLog.event_type == "LOGIN_FAILED").scalar() or 0,
    }

    return render_template(
        request,
        "admin/audit_logs.html",
        {
            "current_user": user,
            "logs": logs,
            "distinct_events": distinct_events,
            "kpi": kpi,
            "filters": {
                "severity": clean_sev.upper(),
                "event_type": clean_evt.upper(),
                "status_filter": clean_status.upper(),
                "q": clean_q,
            },
        },
    )


@router.get("/admin/audit-logs/export")
def export_audit_logs_csv(
    request: Request,
    severity: str = "",
    event_type: str = "",
    status_filter: str = "",
    q: str = "",
    user: User = Depends(require_roles("admin")),
    db: Session = Depends(get_db),
):
    clean_sev, _ = sanitize_text(severity, max_length=16)
    clean_evt, _ = sanitize_text(event_type, max_length=64)
    clean_status, _ = sanitize_text(status_filter, max_length=16)
    clean_q, _ = sanitize_text(q, max_length=120)

    logs = _filtered_audit_query(db, clean_sev.upper(), clean_evt.upper(), clean_status.upper(), clean_q).limit(2000).all()

    log_security_event(
        db,
        event_type="AUDIT_LOGS_EXPORTED",
        severity="INFO",
        status="SUCCESS",
        actor=user,
        target_resource="audit_logs",
        details=f"Admin exported {len(logs)} audit log entries to CSV.",
        request=request,
    )

    buffer = io.StringIO()
    writer = csv.writer(buffer)
    writer.writerow(["ID", "Timestamp (UTC)", "Severity", "Status", "Event Type", "Actor Email", "Actor Role", "Target", "IP Address", "Details"])
    for entry in logs:
        writer.writerow(
            [
                entry.id,
                entry.timestamp.isoformat() if entry.timestamp else "",
                csv_safe_cell(entry.severity),
                csv_safe_cell(entry.status),
                csv_safe_cell(entry.event_type),
                csv_safe_cell(entry.actor_email),
                csv_safe_cell(entry.actor_role),
                csv_safe_cell(entry.target_resource),
                csv_safe_cell(entry.ip_address),
                csv_safe_cell(entry.details),
            ]
        )

    buffer.seek(0)
    return StreamingResponse(
        iter([buffer.getvalue()]),
        media_type="text/csv",
        headers={"Content-Disposition": 'attachment; filename="securecare_audit_logs.csv"'},
    )
