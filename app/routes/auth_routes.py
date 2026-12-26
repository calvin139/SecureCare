import math
from fastapi import APIRouter, Depends, Form, HTTPException, Request, status
from fastapi.responses import RedirectResponse
from sqlalchemy.orm import Session

from app.config import settings
from app.database import get_db
from app.models import User
from app.security.audit import log_security_event
from app.security.auth import (
    PENDING_2FA_COOKIE,
    SESSION_COOKIE,
    CSRF_COOKIE,
    create_ticket,
    get_ticket,
    lock_user,
    get_optional_user,
    is_account_locked,
    issue_otp,
    record_failed_login,
    verify_csrf,
    verify_otp_code,
)
from app.security.demo import DEMO_ACCOUNTS, local_demo_enabled
from app.security.passwords import (
    hash_password,
    needs_rehash,
    validate_password_strength,
    verify_password,
)
from app.security.sanitizer import (
    is_valid_email,
    is_valid_ic_number,
    sanitize_email,
    sanitize_ic_number,
    sanitize_phone,
    sanitize_text,
)
from app.web import dashboard_url_for_role, render_template

router = APIRouter()


@router.get("/")
def root(user: User | None = Depends(get_optional_user)):
    if user:
        return RedirectResponse(url=dashboard_url_for_role(user.role), status_code=status.HTTP_303_SEE_OTHER)
    return RedirectResponse(url="/login", status_code=status.HTTP_303_SEE_OTHER)


@router.get("/login")
def login_page(request: Request, user: User | None = Depends(get_optional_user)):
    if user:
        return RedirectResponse(url=dashboard_url_for_role(user.role), status_code=status.HTTP_303_SEE_OTHER)
    msg = None
    if request.query_params.get("registered") == "1":
        msg = "Registration successful. Please sign in and verify your 6-digit OTP."
    elif request.query_params.get("logged_out") == "1":
        msg = "You have been securely signed out."
    accounts = DEMO_ACCOUNTS if local_demo_enabled(request) else {}
    selected = request.query_params.get("demo_account")
    demo_email = f"{selected}@securecare.local" if selected in accounts else ""
    return render_template(request, "login.html", {
        "success": msg,
        "email_value": demo_email,
        "demo_password": "SecureCare#2026" if demo_email else "",
    })


@router.post("/login")
def login_submit(
    request: Request,
    email: str = Form(...),
    password: str = Form(...),
    csrf_token: str = Form(""),
    db: Session = Depends(get_db),
):
    if not verify_csrf(request, csrf_token):
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Invalid or expired CSRF token.")

    clean_email = sanitize_email(email)
    user = db.query(User).filter(User.email == clean_email).first()

    if not user:
        log_security_event(
            db,
            event_type="LOGIN_FAILED",
            severity="WARNING",
            status="FAILURE",
            actor_email=clean_email,
            target_resource=f"email:{clean_email}",
            details="Login attempted for unknown email address.",
            request=request,
        )
        return render_template(
            request,
            "login.html",
            {"error": "Invalid email or password.", "email_value": clean_email},
            status_code=status.HTTP_401_UNAUTHORIZED,
        )

    password_valid = (
        user.is_active and not is_account_locked(user)[0] and verify_password(user.password_hash, password)
    )
    user = lock_user(db, user.id)
    if user is None:
        raise HTTPException(401, "Invalid email or password.")
    locked, remaining_seconds = is_account_locked(user)
    if locked:
        mins = max(1, math.ceil(remaining_seconds / 60))
        log_security_event(
            db,
            event_type="LOCKED_LOGIN_BLOCKED",
            severity="CRITICAL",
            status="BLOCKED",
            actor=user,
            target_resource=f"user:{user.id}",
            details=f"Blocked login attempt while account is locked ({remaining_seconds}s remaining).",
            request=request,
        )
        return render_template(
            request,
            "login.html",
            {
                "error": f"Account temporarily locked due to {settings.MAX_LOGIN_ATTEMPTS} failed login attempts. Try again in ~{mins} minute(s) or contact an Administrator.",
                "email_value": clean_email,
            },
            status_code=423,
        )

    if not user.is_active:
        log_security_event(
            db,
            event_type="INACTIVE_LOGIN_BLOCKED",
            severity="WARNING",
            status="BLOCKED",
            actor=user,
            target_resource=f"user:{user.id}",
            details="Deactivated account attempted to log in.",
            request=request,
        )
        return render_template(
            request,
            "login.html",
            {"error": "This account has been deactivated. Please contact an Administrator.", "email_value": clean_email},
            status_code=status.HTTP_403_FORBIDDEN,
        )

    if not password_valid:
        just_locked, remaining_attempts = record_failed_login(db, user, request)
        if just_locked:
            return render_template(
                request,
                "login.html",
                {
                    "error": f"Account locked for {settings.LOCKOUT_MINUTES} minutes after {settings.MAX_LOGIN_ATTEMPTS} consecutive failed login attempts.",
                    "email_value": clean_email,
                },
                status_code=423,
            )
        return render_template(
            request,
            "login.html",
            {
                "error": f"Invalid email or password. {remaining_attempts} attempt(s) remaining before lockout.",
                "email_value": clean_email,
            },
            status_code=status.HTTP_401_UNAUTHORIZED,
        )

    if needs_rehash(user.password_hash):
        user.password_hash = hash_password(password)

    # Password verified -> reset failed attempts and trigger 6-digit 2FA OTP
    user.failed_login_attempts = 0
    user.locked_until = None
    ticket, pending_token = create_ticket(db, user, "pending_2fa")
    issue_otp(user, ticket)
    log_security_event(
        db,
        event_type="OTP_SENT",
        severity="INFO",
        status="SUCCESS",
        actor=user,
        target_resource=f"user:{user.id}",
        details="Password verified; 6-digit 2FA OTP generated and printed to server terminal.",
        request=request,
    )

    response = RedirectResponse(url="/verify-2fa", status_code=status.HTTP_303_SEE_OTHER)
    response.set_cookie(
        key=PENDING_2FA_COOKIE,
        value=pending_token,
        httponly=True,
        samesite="lax",
        secure=settings.SECURE_COOKIES,
        max_age=settings.PENDING_2FA_EXPIRE_MINUTES * 60,
        path="/",
    )
    return response


@router.get("/verify-2fa")
def verify_2fa_page(request: Request, db: Session = Depends(get_db)):
    pending = get_ticket(request, db, "pending_2fa")
    if not pending:
        return RedirectResponse(url="/login", status_code=303)
    user, ticket = pending

    resent = ticket.resends > 0 and request.query_params.get("resent") == "1"
    return render_template(
        request,
        "verify_2fa.html",
        {
            "pending_email": user.email,
            "info": "A fresh 6-digit OTP has been printed to the server terminal console." if resent else None,
        },
    )


@router.post("/verify-2fa")
def verify_2fa_submit(
    request: Request,
    otp_code: str = Form(...),
    csrf_token: str = Form(""),
    db: Session = Depends(get_db),
):
    if not verify_csrf(request, csrf_token):
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Invalid or expired CSRF token.")

    pending = get_ticket(request, db, "pending_2fa", for_update=True)
    if not pending:
        return RedirectResponse(url="/login", status_code=303)
    user, ticket = pending

    ok, message = verify_otp_code(user, otp_code)
    if not ok:
        log_security_event(
            db,
            event_type="OTP_FAILED",
            severity="WARNING",
            status="FAILURE",
            actor=user,
            target_resource=f"user:{user.id}",
            details=f"2FA OTP verification failed: {message}",
            request=request,
        )
        return render_template(
            request,
            "verify_2fa.html",
            {"pending_email": user.email, "error": message, "ended": not user.otp_hash},
            status_code=status.HTTP_401_UNAUTHORIZED,
        )

    db.delete(ticket)
    _, session_token = create_ticket(db, user, "session")
    log_security_event(
        db,
        event_type="LOGIN_SUCCESS",
        severity="INFO",
        status="SUCCESS",
        actor=user,
        target_resource=f"user:{user.id}",
        details=f"Authenticated successfully with Argon2id + 6-digit 2FA OTP as {user.role}.",
        request=request,
    )

    response = RedirectResponse(url=dashboard_url_for_role(user.role), status_code=status.HTTP_303_SEE_OTHER)
    response.delete_cookie(CSRF_COOKIE, path="/")
    response.delete_cookie(PENDING_2FA_COOKIE, path="/")
    response.set_cookie(
        key=SESSION_COOKIE,
        value=session_token,
        httponly=True,
        samesite="lax",
        secure=settings.SECURE_COOKIES,
        max_age=settings.SESSION_EXPIRE_MINUTES * 60,
        path="/",
    )
    return response


@router.post("/verify-2fa/resend")
def resend_2fa(
    request: Request,
    csrf_token: str = Form(""),
    db: Session = Depends(get_db),
):
    if not verify_csrf(request, csrf_token):
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Invalid or expired CSRF token.")

    pending = get_ticket(request, db, "pending_2fa", for_update=True)
    if not pending:
        return RedirectResponse(url="/login", status_code=303)
    user, ticket = pending

    if not user.otp_hash or user.otp_attempts >= settings.MAX_OTP_ATTEMPTS:
        raise HTTPException(401, "The verification challenge ended. Please sign in again.")
    if ticket.resends >= settings.MAX_OTP_RESENDS:
        raise HTTPException(429, "Resend limit reached. Use the latest code or sign in again.")
    ticket.resends += 1
    issue_otp(user, ticket)
    log_security_event(
        db,
        event_type="OTP_RESENT",
        severity="INFO",
        status="SUCCESS",
        actor=user,
        target_resource=f"user:{user.id}",
        details="User requested a fresh 6-digit 2FA OTP.",
        request=request,
    )
    return RedirectResponse(url="/verify-2fa?resent=1", status_code=status.HTTP_303_SEE_OTHER)


@router.get("/register")
def register_page(request: Request, user: User | None = Depends(get_optional_user)):
    if user:
        return RedirectResponse(url=dashboard_url_for_role(user.role), status_code=status.HTTP_303_SEE_OTHER)
    return render_template(request, "register.html")


@router.post("/register")
def register_submit(
    request: Request,
    full_name: str = Form(...),
    email: str = Form(...),
    ic_number: str = Form(""),
    phone: str = Form(""),
    password: str = Form(...),
    confirm_password: str = Form(...),
    csrf_token: str = Form(""),
    db: Session = Depends(get_db),
):
    if not verify_csrf(request, csrf_token):
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Invalid or expired CSRF token.")

    clean_name, name_xss = sanitize_text(full_name, max_length=120)
    clean_email = sanitize_email(email)
    clean_ic, ic_xss = sanitize_ic_number(ic_number)
    clean_phone = sanitize_phone(phone)
    _, phone_xss = sanitize_text(phone, max_length=30)

    errors: list[str] = []
    if len(clean_name) < 2:
        errors.append("Full name must be at least 2 characters.")
    if not is_valid_email(clean_email):
        errors.append("Please enter a valid email address.")
    if not clean_ic or not is_valid_ic_number(clean_ic):
        errors.append("IC number must be 6 to 20 letters, digits, or hyphens (e.g. 990101-14-5678).")
    phone_digits = sum(ch.isdigit() for ch in clean_phone)
    if not clean_phone or phone_digits < 7:
        errors.append("Please enter a valid phone number (at least 7 digits).")
    if password != confirm_password:
        errors.append("Passwords do not match.")
    errors.extend(validate_password_strength(password, clean_email))

    existing = db.query(User).filter(User.email == clean_email).first()
    if existing:
        errors.append("An account with this email already exists.")

    if errors:
        return render_template(
            request,
            "register.html",
            {
                "errors": errors,
                "form_data": {
                    "full_name": clean_name,
                    "email": clean_email,
                    "ic_number": clean_ic,
                    "phone": clean_phone,
                },
            },
            status_code=status.HTTP_400_BAD_REQUEST,
        )

    # Self-registration is strictly restricted to 'patient' role (prevents privilege escalation)
    new_user = User(
        full_name=clean_name,
        email=clean_email,
        ic_number=clean_ic,
        phone=clean_phone,
        password_hash=hash_password(password),
        role="patient",
        is_active=True,
    )
    db.add(new_user)
    db.commit()
    db.refresh(new_user)

    if name_xss or ic_xss or phone_xss:
        log_security_event(
            db,
            event_type="XSS_SANITIZED",
            severity="WARNING",
            status="BLOCKED",
            actor=new_user,
            target_resource=f"user:{new_user.id}",
            details="HTML/script markup stripped from registration profile fields.",
            request=request,
        )

    log_security_event(
        db,
        event_type="USER_REGISTERED",
        severity="INFO",
        status="SUCCESS",
        actor=new_user,
        target_resource=f"user:{new_user.id}",
        details="New patient account registered with Argon2id hash.",
        request=request,
    )

    return RedirectResponse(url="/login?registered=1", status_code=status.HTTP_303_SEE_OTHER)


@router.post("/logout")
def logout(
    request: Request,
    csrf_token: str = Form(""),
    db: Session = Depends(get_db),
):
    if not verify_csrf(request, csrf_token):
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Invalid or expired CSRF token.")

    active = get_ticket(request, db, "session", for_update=True)
    pending = get_ticket(request, db, "pending_2fa", for_update=True)
    if pending:
        db.delete(pending[1])
    if active:
        user, ticket = active
        db.delete(ticket)
        log_security_event(
            db,
            event_type="LOGOUT",
            severity="INFO",
            status="SUCCESS",
            actor=user,
            target_resource=f"user:{user.id}",
            details="User signed out.",
            request=request,
        )
    elif pending:
        db.commit()
    response = RedirectResponse(url="/login?logged_out=1", status_code=status.HTTP_303_SEE_OTHER)
    response.delete_cookie(SESSION_COOKIE, path="/")
    response.delete_cookie(CSRF_COOKIE, path="/")
    response.delete_cookie(PENDING_2FA_COOKIE, path="/")
    return response
