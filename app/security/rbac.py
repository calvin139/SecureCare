from fastapi import Depends, HTTPException, Request, status
from sqlalchemy.orm import Session

from app.database import get_db
from app.models import Appointment, MedicalRecord, NurseAssignment, User
from app.security.audit import log_security_event
from app.security.auth import get_optional_user


class AuthRedirectException(Exception):
    """Raised when an unauthenticated browser request needs to redirect to /login."""


def require_authenticated_user(
    request: Request,
    user: User | None = Depends(get_optional_user),
) -> User:
    """Require an active authenticated session. Redirects HTML browsers or returns 401 for APIs."""
    if user is None:
        accept = request.headers.get("accept", "")
        if request.url.path.startswith("/api/") or "application/json" in accept:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Authentication required.",
            )
        raise AuthRedirectException()
    return user


def require_roles(*allowed_roles: str):
    """Dependency enforcing strict Role-Based Access Control (returns 403 Forbidden)."""
    def _dependency(
        request: Request,
        user: User = Depends(require_authenticated_user),
        db: Session = Depends(get_db),
    ) -> User:
        if user.role not in allowed_roles:
            log_security_event(
                db,
                event_type="RBAC_BLOCKED",
                severity="CRITICAL",
                status="BLOCKED",
                actor=user,
                target_resource=request.url.path,
                details=f"Role '{user.role}' attempted unauthorized access to {request.method} {request.url.path} (allowed: {', '.join(allowed_roles)}).",
                request=request,
            )
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=f"403 Forbidden: Role '{user.role}' is not authorized to access this resource.",
            )
        return user

    return _dependency


def verify_appointment_ownership(
    db: Session,
    *,
    appointment_id: int,
    user: User,
    request: Request,
    allow_admin: bool = False,
) -> Appointment:
    """
    Fetch appointment and enforce strict Anti-IDOR ownership checks.
    Returns 404 if missing, 403 Forbidden if owned by another user.
    """
    appt = db.query(Appointment).filter(Appointment.id == appointment_id).first()
    if appt is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Appointment not found.")

    authorized = (
        (user.role == "patient" and appt.patient_id == user.id)
        or (user.role == "doctor" and appt.doctor_id == user.id)
        or (allow_admin and user.role == "admin")
    )
    if not authorized:
        log_security_event(
            db,
            event_type="IDOR_BLOCKED",
            severity="CRITICAL",
            status="BLOCKED",
            actor=user,
            target_resource=f"appointment:{appointment_id}",
            details=f"Anti-IDOR blocked {user.role} (user:{user.id}) from accessing appointment:{appointment_id} (patient:{appt.patient_id}, doctor:{appt.doctor_id}).",
            request=request,
        )
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="403 Forbidden: You do not have ownership permission for this appointment.",
        )
    return appt


def verify_record_ownership(
    db: Session,
    *,
    record_id: int,
    user: User,
    request: Request,
) -> MedicalRecord:
    """
    Fetch medical record and enforce strict RBAC & Anti-IDOR ownership checks.
    Owning patient, assigned doctor, or read-only nurse may view the EMR.
    Admins are intentionally denied plaintext clinical access (least privilege).
    """
    record = db.query(MedicalRecord).filter(MedicalRecord.id == record_id).first()
    if record is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Medical record not found.")

    if user.role == "admin":
        log_security_event(
            db,
            event_type="RBAC_BLOCKED",
            severity="CRITICAL",
            status="BLOCKED",
            actor=user,
            target_resource=f"record:{record_id}",
            details=f"Least-privilege policy blocked admin (user:{user.id}) from viewing clinical medical record:{record_id}.",
            request=request,
        )
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="403 Forbidden: Administrators do not have clinical access to encrypted patient medical records.",
        )

    nurse_assigned = False
    if user.role == "nurse":
        nurse_assigned = (
            db.query(NurseAssignment.appointment_id)
            .join(Appointment, Appointment.id == NurseAssignment.appointment_id)
            .filter(
                NurseAssignment.nurse_id == user.id,
                Appointment.patient_id == record.patient_id,
                Appointment.status == "confirmed",
            )
            .first()
            is not None
        )

    authorized = (
        (user.role == "patient" and record.patient_id == user.id)
        or (user.role == "doctor" and record.doctor_id == user.id)
        or nurse_assigned
    )
    if not authorized:
        log_security_event(
            db,
            event_type="IDOR_BLOCKED",
            severity="CRITICAL",
            status="BLOCKED",
            actor=user,
            target_resource=f"record:{record_id}",
            details=f"Anti-IDOR blocked {user.role} (user:{user.id}) from accessing medical record:{record_id} (patient:{record.patient_id}, doctor:{record.doctor_id}).",
            request=request,
        )
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="403 Forbidden: You are not authorized to access another user's medical record.",
        )
    return record
