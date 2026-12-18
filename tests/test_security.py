import re

import pytest
from cryptography.exceptions import InvalidTag
from fastapi.testclient import TestClient

from app.database import Base, SessionLocal, engine
from app.models import AuditLog, MedicalRecord, NursingIntake, User
from app.security.crypto import decrypt_phi, encrypt_phi
from app.security.passwords import validate_password_strength
from app.security.sanitizer import is_valid_email
from seed import seed_database


def _extract_csrf(html: str) -> str:
    match = re.search(r'name="csrf_token"\s+value="([^"]+)"', html)
    assert match, "CSRF hidden token not found in form HTML"
    return match.group(1)


@pytest.fixture()
def client():
    # The test-only database is configured in conftest.py.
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


DEMO_PASSWORD = "SecureCare#2026"


def _sign_in_as(client, account, capsys):
    client.cookies.clear()
    _login_with_2fa(client, f"{account}@securecare.local", DEMO_PASSWORD, capsys)


def test_nursing_handoff_permissions_and_encrypted_storage(client, capsys):
    _sign_in_as(client, "nurse1", capsys)
    dashboard = client.get("/")
    assert dashboard.url.path == "/nurse/dashboard"
    assert "Alice Tan" in dashboard.text
    assert "Bob Lim" not in dashboard.text
    case = client.get("/nurse/appointments/3")
    assert case.status_code == 200
    for private_value in ("cardiovascular wellness", "patient1@securecare.local", "+60 12-301"):
        assert private_value not in case.text
    for path in ("/records/1", "/api/records/1", "/appointments/3", "/api/appointments/3", "/admin/audit-logs"):
        assert client.get(path).status_code == 403

    note = "Patient checked in and is ready for consultation."
    path = "/nurse/appointments/3/intake"
    assert client.post(path, data={"note": note}).status_code == 403
    csrf = _extract_csrf(case.text)
    assert client.post(path, data={"note": " " * 3, "csrf_token": csrf}).status_code == 400
    assert client.post(path, data={"note": "x" * 1001, "csrf_token": csrf}).status_code == 400
    saved = client.post(path, data={"note": note, "csrf_token": csrf})
    assert saved.status_code == 200
    assert "Intake submitted to the assigned doctor" in saved.text
    assert note not in saved.text
    assert client.post(path, data={"note": "Replacement", "csrf_token": csrf}).status_code == 409

    with SessionLocal() as db:
        row = db.get(NursingIntake, 3)
        assert row.note_encrypted.startswith("v1:")
        assert note not in row.note_encrypted
        with pytest.raises(InvalidTag):
            decrypt_phi(row.note_encrypted, patient_id=1, field_name="nursing_intake:4")
        handoff = db.query(AuditLog).filter_by(event_type="NURSING_INTAKE_SUBMITTED").one()
        assert handoff.actor_role == "nurse"
        assert handoff.target_resource == "appointment:3"
        assert not handoff.details

    _sign_in_as(client, "doctor2", capsys)
    assert note in client.get("/appointments/3").text
    _sign_in_as(client, "patient1", capsys)
    assert note not in client.get("/appointments/3").text
    _sign_in_as(client, "admin", capsys)
    assert client.get("/appointments/3").status_code == 403
    audit = client.get("/admin/audit-logs")
    assert audit.status_code == 200
    assert "NURSING_INTAKE_SUBMITTED" in audit.text
    assert "NURSING_INTAKE_VIEWED" in audit.text
    assert "CSRF_BLOCKED" in audit.text
    assert note not in audit.text


def test_nursing_assignment_scope_and_revocation(client, capsys):
    path = "/doctor/appointments/3/nurse"
    _sign_in_as(client, "doctor1", capsys)
    csrf = _extract_csrf(client.get("/doctor/dashboard").text)
    assert client.post(path, data={"nurse_id": 7, "csrf_token": csrf}).status_code == 403

    _sign_in_as(client, "nurse2", capsys)
    queue = client.get("/nurse/dashboard")
    assert "No confirmed appointments" in queue.text
    assert client.get("/nurse/appointments/3").status_code == 404
    assert client.get("/nurse/appointments/9999").status_code == 404
    csrf = _extract_csrf(queue.text)
    assert client.post("/nurse/appointments/3/intake", data={"csrf_token": csrf, "note": "Observation"}).status_code == 404
    assert client.post(path, data={"nurse_id": 7, "csrf_token": csrf}).status_code == 403

    _sign_in_as(client, "doctor2", capsys)
    detail = client.get("/appointments/3")
    csrf = _extract_csrf(detail.text)
    assert client.post(path, data={"nurse_id": 7}).status_code == 403
    assert client.post(path, data={"nurse_id": 1, "csrf_token": csrf}).status_code == 400
    assert client.post(path, data={"nurse_id": 7, "csrf_token": csrf}, follow_redirects=False).status_code == 303

    _sign_in_as(client, "nurse1", capsys)
    assert client.get("/nurse/appointments/3").status_code == 404
    _sign_in_as(client, "nurse2", capsys)
    assert client.get("/nurse/appointments/3").status_code == 200

    _sign_in_as(client, "doctor2", capsys)
    csrf = _extract_csrf(client.get("/appointments/3").text)
    assert client.post(path, data={"nurse_id": 0, "csrf_token": csrf}, follow_redirects=False).status_code == 303
    _sign_in_as(client, "nurse2", capsys)
    assert client.get("/nurse/appointments/3").status_code == 404

    _sign_in_as(client, "admin", capsys)
    for event in ("NURSE_ASSIGNED", "NURSE_ASSIGNMENT_REVOKED", "NURSING_ACCESS_BLOCKED"):
        assert event in client.get("/admin/audit-logs", params={"event_type": event}).text


def test_nurse_provisioning_is_admin_only_and_deactivation_is_enforced(client, capsys):
    csrf = _extract_csrf(client.get("/register").text)
    form = {
        "full_name": "New Staff", "email": "new-nurse@example.com", "role": "nurse",
        "password": DEMO_PASSWORD, "confirm_password": DEMO_PASSWORD, "csrf_token": csrf,
    }
    assert client.post("/register", data=form, follow_redirects=False).status_code == 303
    with SessionLocal() as db:
        assert db.query(User).filter_by(email=form["email"]).one().role == "patient"

    _sign_in_as(client, "nurse1", capsys)
    import httpx
    nurse_cookies = httpx.Cookies(client.cookies)
    assert client.post("/admin/users/create", data=form).status_code == 403

    _sign_in_as(client, "admin", capsys)
    csrf = _extract_csrf(client.get("/admin/users").text)
    form.update(email="provisioned-nurse@example.com", csrf_token=csrf)
    assert client.post("/admin/users/create", data=form, follow_redirects=False).status_code == 303
    with SessionLocal() as db:
        assert db.query(User).filter_by(email=form["email"]).one().role == "nurse"
        nurse_id = db.query(User).filter_by(email="nurse1@securecare.local").one().id
    assert client.post(f"/admin/users/{nurse_id}/toggle-active", data={"csrf_token": csrf}, follow_redirects=False).status_code == 303

    client.cookies = nurse_cookies
    response = client.get("/nurse/dashboard", follow_redirects=False)
    assert response.status_code == 303
    assert response.headers["location"] == "/login"


def test_local_demo_sign_ins_reuse_role_policies(client, monkeypatch):
    app = client.app
    with TestClient(app, base_url="http://127.0.0.1", client=("127.0.0.1", 50000)) as local:
        login = local.get("/login")
        csrf = _extract_csrf(login.text)
        assert "/demo/login" not in login.text
        assert local.post("/demo/login", data={"account": "admin", "csrf_token": csrf}).status_code == 404

        monkeypatch.setattr(app.state, "local_demo", True, raising=False)
        login = local.get("/login")
        assert "/demo/login" in login.text
        csrf = _extract_csrf(login.text)
        assert local.post("/demo/login", data={"account": "admin"}).status_code == 403
        assert local.post("/demo/login", data={"account": "unknown", "csrf_token": csrf}).status_code == 404

        for account, role in (("patient1", "patient"), ("doctor2", "doctor"), ("nurse1", "nurse"), ("admin", "admin")):
            response = local.post(
                "/demo/login", data={"account": account, "csrf_token": csrf}, follow_redirects=False,
            )
            assert response.status_code == 303
            assert response.headers["location"] == f"/{role}/dashboard"
            portal = local.get(response.headers["location"])
            assert portal.status_code == 200
            assert "Switch Account" in portal.text
            if role == "nurse":
                assert local.get("/nurse/appointments/3").status_code == 200
                assert local.get("/admin/audit-logs").status_code == 403
            assert local.post("/logout", data={"csrf_token": csrf}, follow_redirects=False).status_code == 303

    with TestClient(app, base_url="http://127.0.0.1", client=("192.0.2.4", 50000)) as remote:
        csrf = _extract_csrf(remote.get("/login").text)
        assert remote.post("/demo/login", data={"account": "admin", "csrf_token": csrf}).status_code == 404

    with SessionLocal() as db:
        events = db.query(AuditLog).filter_by(event_type="DEMO_LOGIN").all()
        assert {event.actor_role for event in events} == {"patient", "doctor", "nurse", "admin"}
