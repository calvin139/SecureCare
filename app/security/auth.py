import hashlib
import hmac
import secrets
from datetime import datetime, timedelta, timezone
from typing import Optional

import jwt
from fastapi import Depends, Request
from itsdangerous import BadSignature, SignatureExpired, URLSafeTimedSerializer
from sqlalchemy.orm import Session

from app.config import settings
from app.database import get_db
from app.models import User, utcnow
from app.security.audit import log_security_event

SESSION_COOKIE = "securecare_session"
PENDING_2FA_COOKIE = "securecare_pending_2fa"
CSRF_COOKIE = "securecare_csrf"

_csrf_serializer = URLSafeTimedSerializer(settings.SECRET_KEY, salt="securecare-csrf-v1")


def ensure_utc(dt: Optional[datetime]) -> Optional[datetime]:
    """Normalize SQLite naive datetimes to timezone-aware UTC."""
    if dt is None:
        return None
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def is_account_locked(user: User) -> tuple[bool, int]:
    """Return (is_locked, remaining_seconds). Clears expired locks automatically."""
    locked_until = ensure_utc(user.locked_until)
    if not locked_until:
        return False, 0
    now = utcnow()
    if locked_until > now:
        remaining = int((locked_until - now).total_seconds()) + 1
        return True, remaining
    return False, 0


def record_failed_login(db: Session, user: User, request: Request) -> tuple[bool, int]:
    """
    Increment failed login counter and enforce 5-attempt brute-force lockout.
    Returns (just_locked, remaining_attempts).
    """
    user.failed_login_attempts += 1
    just_locked = False
    if user.failed_login_attempts >= settings.MAX_LOGIN_ATTEMPTS:
        user.locked_until = utcnow() + timedelta(minutes=settings.LOCKOUT_MINUTES)
        just_locked = True
    db.commit()

    log_security_event(
        db,
        event_type="LOGIN_FAILED",
        severity="WARNING",
        status="FAILURE",
        actor=user,
        target_resource=f"user:{user.id}",
        details=f"Invalid password attempt {user.failed_login_attempts}/{settings.MAX_LOGIN_ATTEMPTS}.",
        request=request,
    )

    if just_locked:
        log_security_event(
            db,
            event_type="ACCOUNT_LOCKED",
            severity="CRITICAL",
            status="BLOCKED",
            actor=user,
            target_resource=f"user:{user.id}",
            details=f"Account locked for {settings.LOCKOUT_MINUTES} minutes after {settings.MAX_LOGIN_ATTEMPTS} failed login attempts.",
            request=request,
        )
        return True, 0

    remaining = max(0, settings.MAX_LOGIN_ATTEMPTS - user.failed_login_attempts)
    return False, remaining


def _hash_otp(user_id: int, code: str) -> str:
    msg = f"{user_id}:{code}".encode("utf-8")
    key = settings.OTP_PEPPER.encode("utf-8")
    return hmac.new(key, msg, hashlib.sha256).hexdigest()


def issue_otp(db: Session, user: User) -> str:
    """Generate a 6-digit OTP, store its HMAC-SHA256 hash, and print it to the terminal console."""
    code = f"{secrets.randbelow(1_000_000):06d}"
    user.otp_hash = _hash_otp(user.id, code)
    user.otp_expires_at = utcnow() + timedelta(minutes=settings.OTP_EXPIRE_MINUTES)
    user.otp_attempts = 0
    db.commit()

    banner = (
        "\n"
        + "=" * 64
        + f"\n  [SECURECARE 2FA] 6-Digit OTP for {user.email} ({user.role.upper()}): {code}\n"
        + f"  Valid for {settings.OTP_EXPIRE_MINUTES} minutes. Do not share this code.\n"
        + "=" * 64
        + "\n"
    )
    print(banner, flush=True)
    return code


def verify_otp_code(db: Session, user: User, submitted_code: str) -> tuple[bool, str]:
    """Verify 6-digit OTP against stored HMAC hash with expiry and attempt limits."""
    code = (submitted_code or "").strip()
    if not code.isdigit() or len(code) != 6:
        return False, "Please enter a valid 6-digit numeric OTP."

    if not user.otp_hash or not user.otp_expires_at:
        return False, "No active OTP challenge found. Please sign in again."

    expires_at = ensure_utc(user.otp_expires_at)
    if expires_at is None or expires_at <= utcnow():
        user.otp_hash = None
        user.otp_expires_at = None
        user.otp_attempts = 0
        db.commit()
        return False, "OTP has expired. Please request a new OTP or sign in again."

    if user.otp_attempts >= settings.MAX_OTP_ATTEMPTS:
        user.otp_hash = None
        user.otp_expires_at = None
        db.commit()
        return False, "Too many invalid OTP attempts. Please sign in again."

    expected_hash = user.otp_hash
    actual_hash = _hash_otp(user.id, code)
    if not hmac.compare_digest(expected_hash, actual_hash):
        user.otp_attempts += 1
        db.commit()
        remaining = max(0, settings.MAX_OTP_ATTEMPTS - user.otp_attempts)
        return False, f"Incorrect OTP code. {remaining} attempt(s) remaining."

    # Valid OTP: reset lockout & OTP state
    user.otp_hash = None
    user.otp_expires_at = None
    user.otp_attempts = 0
    user.failed_login_attempts = 0
    user.locked_until = None
    db.commit()
    return True, "Verified"


def create_pending_2fa_token(user: User) -> str:
    now = utcnow()
    payload = {
        "sub": str(user.id),
        "email": user.email,
        "type": "pending_2fa",
        "iat": int(now.timestamp()),
        "exp": int((now + timedelta(minutes=settings.PENDING_2FA_EXPIRE_MINUTES)).timestamp()),
    }
    return jwt.encode(payload, settings.SECRET_KEY, algorithm="HS256")


def decode_pending_2fa_token(token: str | None) -> Optional[int]:
    if not token:
        return None
    try:
        payload = jwt.decode(token, settings.SECRET_KEY, algorithms=["HS256"])
        if payload.get("type") != "pending_2fa":
            return None
        return int(payload["sub"])
    except (jwt.PyJWTError, ValueError, KeyError):
        return None


def create_session_token(user: User) -> str:
    now = utcnow()
    payload = {
        "sub": str(user.id),
        "role": user.role,
        "email": user.email,
        "type": "session",
        "iat": int(now.timestamp()),
        "exp": int((now + timedelta(minutes=settings.SESSION_EXPIRE_MINUTES)).timestamp()),
    }
    return jwt.encode(payload, settings.SECRET_KEY, algorithm="HS256")


def decode_session_token(token: str | None) -> Optional[dict]:
    if not token:
        return None
    try:
        payload = jwt.decode(token, settings.SECRET_KEY, algorithms=["HS256"])
        if payload.get("type") != "session":
            return None
        return payload
    except jwt.PyJWTError:
        return None


def get_optional_user(request: Request, db: Session = Depends(get_db)) -> Optional[User]:
    token = request.cookies.get(SESSION_COOKIE)
    if not token:
        auth_header = request.headers.get("authorization", "")
        if auth_header.lower().startswith("bearer "):
            token = auth_header[7:].strip()
    payload = decode_session_token(token)
    if not payload:
        return None
    try:
        user_id = int(payload["sub"])
    except (ValueError, KeyError):
        return None
    user = db.query(User).filter(User.id == user_id).first()
    if not user or not user.is_active:
        return None
    locked, _ = is_account_locked(user)
    if locked:
        return None
    return user


def generate_csrf_pair(existing_nonce: str | None = None) -> tuple[str, str]:
    """Return (cookie_nonce, signed_form_token) for double-submit signed CSRF protection."""
    nonce = existing_nonce or secrets.token_urlsafe(24)
    token = _csrf_serializer.dumps(nonce)
    return nonce, token


def verify_csrf(request: Request, form_token: str | None) -> bool:
    cookie_nonce = request.cookies.get(CSRF_COOKIE)
    if not cookie_nonce or not form_token:
        return False
    try:
        signed_nonce = _csrf_serializer.loads(form_token, max_age=7200)
        return hmac.compare_digest(str(signed_nonce), str(cookie_nonce))
    except (BadSignature, SignatureExpired):
        return False


def get_or_create_csrf(request: Request) -> tuple[str, str]:
    existing = request.cookies.get(CSRF_COOKIE)
    return generate_csrf_pair(existing)
