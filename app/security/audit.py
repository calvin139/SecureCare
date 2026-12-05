from fastapi import Request
from sqlalchemy.orm import Session

from app.models import AuditLog, User, utcnow
from app.security.sanitizer import sanitize_text


def get_client_ip(request: Request | None) -> str:
    if request is None:
        return "127.0.0.1"
    if request.client and request.client.host:
        return request.client.host[:64]
    return "unknown"


def get_user_agent(request: Request | None) -> str:
    if request is None:
        return "system"
    ua = request.headers.get("user-agent", "unknown")
    cleaned, _ = sanitize_text(ua, max_length=255)
    return cleaned or "unknown"


def log_security_event(
    db: Session,
    *,
    event_type: str,
    severity: str = "INFO",
    status: str = "SUCCESS",
    actor: User | None = None,
    actor_email: str | None = None,
    actor_role: str | None = None,
    target_resource: str | None = None,
    details: str | None = None,
    request: Request | None = None,
) -> AuditLog:
    """Append an immutable security audit event to the audit_logs table."""
    safe_details, _ = sanitize_text(details, max_length=1000) if details else ("", False)
    safe_target, _ = sanitize_text(target_resource, max_length=120) if target_resource else ("", False)

    entry = AuditLog(
        timestamp=utcnow(),
        actor_user_id=actor.id if actor else None,
        actor_email=actor.email if actor else actor_email,
        actor_role=actor.role if actor else actor_role,
        event_type=event_type,
        severity=severity,
        status=status,
        target_resource=safe_target or None,
        ip_address=get_client_ip(request),
        user_agent=get_user_agent(request),
        details=safe_details or None,
    )
    db.add(entry)
    db.commit()
    db.refresh(entry)
    return entry
