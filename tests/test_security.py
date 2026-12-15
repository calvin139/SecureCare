import re
import sqlite3
import tempfile
from pathlib import Path

import pytest
from cryptography.exceptions import InvalidTag
from fastapi.testclient import TestClient

from app.config import settings
from app.database import Base, SessionLocal, engine
from app.models import AuditLog, MedicalRecord, User
from app.security.auth import issue_otp
from app.security.crypto import decrypt_phi, encrypt_phi
from app.security.passwords import validate_password_strength
from app.security.sanitizer import is_valid_email
from seed import seed_database


def _extract_csrf(html: str) -> str:
    match = re.search(r'name="csrf_token"\s+value="([^"]+)"', html)
    assert match, "CSRF hidden token not found in form HTML"
    return match.group(1)


@pytest.fixture()
def client(tmp_path, monkeypatch):
    # Re-seed clean state in clinic.db for isolated test run? Better: point SQLAlchemy or test on fresh tables!
    Base.metadata.drop_all(bind=engine)
    Base.metadata.create_all(bind=engine)
    seed_database()

    from app.main import app

    with TestClient(app) as c:
        yield c


def _login_with_2fa(client: TestClient, email: str, password: str, capsys) -> None:
    login_page = client.get("/login")
    csrf = _extract_csrf(login_page.text)
    resp = client.post(
        "/login",
        data={"email": email, "password": password, "csrf_token": csrf},
        follow_redirects=False,
    )
    assert resp.status_code == 303
    assert resp.headers["location"] == "/verify-2fa"

    captured = capsys.readouterr().out
    otp_match = re.search(r"6-Digit OTP for [^:]+:\s*(\d{6})", captured)
    assert otp_match, f"Expected 6-digit OTP in console output, got:\n{captured}"
    otp_code = otp_match.group(1)

    verify_page = client.get("/verify-2fa")
    csrf2 = _extract_csrf(verify_page.text)
    resp2 = client.post(
        "/verify-2fa",
        data={"otp_code": otp_code, "csrf_token": csrf2},
        follow_redirects=False,
    )
    assert resp2.status_code == 303


def test_password_policy_and_argon2_hashing(client):
    weak_errors = validate_password_strength("weakpass", "alice@example.com")
    assert len(weak_errors) >= 3

    reg_page = client.get("/register")
    csrf = _extract_csrf(reg_page.text)
    bad = client.post(
        "/register",
        data={
            "full_name": "Test User",
            "email": "test@example.com",
            "phone": "123456",
            "password": "short",
            "confirm_password": "short",
            "csrf_token": csrf,
        },
    )
    assert bad.status_code == 400

    db = SessionLocal()
    try:
        user = db.query(User).filter(User.email == "patient1@securecare.local").first()
        assert user.password_hash.startswith("$argon2id$")
        assert "SecureCare#2026" not in user.password_hash
    finally:
        db.close()


def test_five_attempt_brute_force_lockout_and_2fa(client, capsys):
    for attempt in range(4):
        page = client.get("/login")
        csrf = _extract_csrf(page.text)
        resp = client.post(
            "/login",
            data={"email": "patient1@securecare.local", "password": "WrongPassword!99", "csrf_token": csrf},
        )
        assert resp.status_code == 401

    # 5th attempt triggers lockout (423 Locked)
    page = client.get("/login")
    csrf = _extract_csrf(page.text)
    locked_resp = client.post(
        "/login",
        data={"email": "patient1@securecare.local", "password": "WrongPassword!99", "csrf_token": csrf},
    )
    assert locked_resp.status_code == 423

    # Even valid password is blocked while locked
    page = client.get("/login")
    csrf = _extract_csrf(page.text)
    blocked_valid = client.post(
        "/login",
        data={"email": "patient1@securecare.local", "password": "SecureCare#2026", "csrf_token": csrf},
    )
    assert blocked_valid.status_code == 423

    # Patient 2 can still log in with valid password + 2FA OTP
    _login_with_2fa(client, "patient2@securecare.local", "SecureCare#2026", capsys)
    dash = client.get("/patient/dashboard")
    assert dash.status_code == 200
    assert "Bob Lim" in dash.text


def test_rbac_and_anti_idor_403_and_audit_logging(client, capsys):
    # Log in as Patient 1
    _login_with_2fa(client, "patient1@securecare.local", "SecureCare#2026", capsys)

    # Own record works
    own = client.get("/records/1")
    assert own.status_code == 200
    assert "Acute viral upper respiratory tract infection" in own.text

    # Anti-IDOR: Patient 1 trying Patient 2's record (/records/2) and API -> 403 Forbidden
    idor_html = client.get("/records/2")
    assert idor_html.status_code == 403
    idor_api = client.get("/api/records/2")
    assert idor_api.status_code == 403
    idor_appt = client.get("/appointments/2")
    assert idor_appt.status_code == 403

    # RBAC: Patient 1 trying Doctor & Admin portals -> 403 Forbidden
    assert client.get("/doctor/dashboard").status_code == 403
    assert client.get("/admin/audit-logs").status_code == 403

    # Verify Admin cannot decrypt clinical EMR (least privilege -> 403)
    client.cookies.clear()
    _login_with_2fa(client, "admin@securecare.local", "SecureCare#2026", capsys)
    assert client.get("/records/1").status_code == 403

    # Verify Audit Logs dashboard shows IDOR_BLOCKED & RBAC_BLOCKED events
    audit_page = client.get("/admin/audit-logs")
    assert audit_page.status_code == 200
    assert "IDOR_BLOCKED" in audit_page.text
    assert "RBAC_BLOCKED" in audit_page.text


def test_aes_256_gcm_at_rest_and_aad_binding(client):
    db = SessionLocal()
    try:
        rec = db.query(MedicalRecord).filter(MedicalRecord.id == 1).first()
        assert rec.diagnosis_encrypted.startswith("v1:")
        assert rec.prescription_encrypted.startswith("v1:")
        assert "Acute viral" not in rec.diagnosis_encrypted
        assert "Paracetamol" not in rec.prescription_encrypted

        # Attempting to decrypt patient 1's ciphertext under patient 2's AAD must fail
        with pytest.raises(InvalidTag):
            decrypt_phi(rec.diagnosis_encrypted, patient_id=2, field_name="diagnosis")
    finally:
        db.close()


def test_sqli_and_xss_protection(client, capsys):
    # SQLi attempt in login
    page = client.get("/login")
    csrf = _extract_csrf(page.text)
    sqli = client.post(
        "/login",
        data={"email": "' OR 1=1 --", "password": "' OR '1'='1", "csrf_token": csrf},
    )
    assert sqli.status_code == 401

    # Log in as Patient 1 and submit XSS payload in appointment reason
    _login_with_2fa(client, "patient1@securecare.local", "SecureCare#2026", capsys)
    book_page = client.get("/patient/book")
    csrf_book = _extract_csrf(book_page.text)

    resp = client.post(
        "/patient/book",
        data={
            "doctor_id": "3",
            "appointment_time": "2030-05-15T10:30",
            "reason": "<script>alert('XSS')</script>Chest checkup<img src=x onerror=alert(1)>",
            "csrf_token": csrf_book,
        },
        follow_redirects=True,
    )
    assert resp.status_code == 200
    assert "<script>" not in resp.text
    assert "onerror=alert" not in resp.text
    assert "Chest checkup" in resp.text
    assert "Content-Security-Policy" in resp.headers
    assert "script-src 'self'" in resp.headers["Content-Security-Policy"]


def test_centralized_email_validation():
    assert is_valid_email("patient1@securecare.local") is True
    assert is_valid_email("dr.jane_smith+clinic@example.com") is True
    assert is_valid_email("invalid-email") is False
    assert is_valid_email("missing-domain@") is False
    assert is_valid_email("") is False
    assert is_valid_email(None) is False
