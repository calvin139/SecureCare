from concurrent.futures import ThreadPoolExecutor
from datetime import timedelta
import re

import pytest
from cryptography.exceptions import InvalidTag
from fastapi.testclient import TestClient

from app.database import Base, SessionLocal, engine
from app.models import Appointment, AuditLog, MedicalRecord, NurseAssignment, NursingIntake, User, utcnow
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


def _request_otp(client: TestClient, email: str, capsys) -> str:
    """Pass the password step and return the OTP printed to the server console."""
    csrf = _extract_csrf(client.get("/login").text)
    resp = client.post(
        "/login",
        data={"email": email, "password": "SecureCare#2026", "csrf_token": csrf},
        follow_redirects=False,
    )
    assert resp.headers["location"] == "/verify-2fa"
    return re.search(r"6-Digit OTP for [^:]+:\s*(\d{6})", capsys.readouterr().out).group(1)


def _submit_otp(client: TestClient, code: str):
    csrf = _extract_csrf(client.get("/verify-2fa").text)
    return client.post(
        "/verify-2fa",
        data={"otp_code": code, "csrf_token": csrf},
        follow_redirects=False,
    )


def test_expired_otp_is_rejected(client, capsys):
    email = "patient1@securecare.local"
    otp = _request_otp(client, email, capsys)

    # Move the stored expiry into the past instead of waiting five minutes.
    with SessionLocal() as db:
        user = db.query(User).filter_by(email=email).one()
        user.otp_expires_at = utcnow() - timedelta(seconds=1)
        db.commit()

    # The code itself is correct, so only the expiry can cause the refusal.
    resp = _submit_otp(client, otp)
    assert resp.status_code == 401
    assert "OTP has expired" in resp.text
    assert client.get("/patient/dashboard", follow_redirects=False).headers["location"] == "/login"
    with SessionLocal() as db:
        assert db.query(User).filter_by(email=email).one().otp_hash is None
        assert db.query(AuditLog).filter_by(event_type="OTP_FAILED").count() == 1


def test_otp_is_invalidated_after_five_wrong_codes(client, capsys):
    email = "patient1@securecare.local"
    otp = _request_otp(client, email, capsys)
    wrong = "000000" if otp != "000000" else "111111"

    for remaining in (4, 3, 2, 1, 0):
        resp = _submit_otp(client, wrong)
        assert resp.status_code == 401
        assert f"{remaining} attempt(s) remaining" in resp.text

    # The correct code no longer works once the attempt limit is reached.
    blocked = _submit_otp(client, otp)
    assert blocked.status_code == 401
    assert "Too many invalid OTP attempts" in blocked.text
    assert client.get("/patient/dashboard", follow_redirects=False).headers["location"] == "/login"

    # Signing in again issues a new code that works.
    fresh = _request_otp(client, email, capsys)
    assert _submit_otp(client, fresh).headers["location"] == "/patient/dashboard"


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
    assert "**********5678" in dashboard.text
    assert "***********1001" in dashboard.text
    assert "980512-14-5678" not in dashboard.text
    assert "+60 12-301 1001" not in dashboard.text
    assert "Bob Lim" not in dashboard.text
    case = client.get("/nurse/appointments/3")
    assert case.status_code == 200
    assert "980512-14-5678" in case.text
    assert "+60 12-301 1001" in case.text
    for private_value in ("cardiovascular wellness", "patient1@securecare.local"):
        assert private_value not in case.text
    for path in ("/appointments/3", "/api/appointments/3", "/admin/audit-logs"):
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
        "ic_number": "P1234567", "phone": "+60 12-345 6789",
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


def test_demo_presets_still_require_password_and_otp(client, monkeypatch, capsys):
    app = client.app
    preset = "/login?demo_account=nurse1"
    with TestClient(app, base_url="http://127.0.0.1", client=("127.0.0.1", 50000)) as local:
        assert 'value="nurse1@securecare.local"' not in local.get(preset).text
        monkeypatch.setattr(app.state, "local_demo", True, raising=False)
        login = local.get(preset)
        assert 'value="nurse1@securecare.local"' in login.text
        assert f'value="{DEMO_PASSWORD}"' in login.text
        assert f'value="{DEMO_PASSWORD}"' not in local.get("/login?demo_account=unknown").text
        assert local.post("/demo/login", data={"account": "nurse1"}).status_code == 404

        csrf = _extract_csrf(login.text)
        form = {"email": "nurse1@securecare.local", "csrf_token": csrf}
        assert local.post("/login", data={**form, "password": "wrong-password"}).status_code == 401
        response = local.post("/login", data={**form, "password": DEMO_PASSWORD}, follow_redirects=False)
        assert response.headers["location"] == "/verify-2fa"
        assert local.get("/nurse/dashboard", follow_redirects=False).headers["location"] == "/login"

        otp = re.search(r"6-Digit OTP for [^:]+:\s*(\d{6})", capsys.readouterr().out).group(1)
        csrf = _extract_csrf(local.get("/verify-2fa").text)
        response = local.post("/verify-2fa", data={"csrf_token": csrf, "otp_code": otp}, follow_redirects=False)
        assert response.headers["location"] == "/nurse/dashboard"
        assert "Switch Account" in local.get("/nurse/dashboard").text

    with TestClient(app, base_url="http://127.0.0.1", client=("192.0.2.4", 50000)) as remote:
        assert 'value="nurse1@securecare.local"' not in remote.get(preset).text


def test_closed_appointments_cannot_restore_nursing_access(client, capsys):
    _sign_in_as(client, "doctor1", capsys)
    csrf = _extract_csrf(client.get("/appointments/4").text)
    status_url = "/appointments/4/status"
    assert client.post(status_url, data={"new_status": "completed", "csrf_token": csrf}).status_code == 409
    assert client.post(status_url, data={"new_status": "cancelled", "csrf_token": csrf}, follow_redirects=False).status_code == 303
    assert client.post(status_url, data={"new_status": "confirmed", "csrf_token": csrf}).status_code == 409

    _sign_in_as(client, "nurse1", capsys)
    csrf = _extract_csrf(client.get("/nurse/appointments/3").text)
    assert client.post("/nurse/appointments/3/intake", data={
        "note": "Patient checked in.", "csrf_token": csrf,
    }, follow_redirects=False).status_code == 303

    _sign_in_as(client, "patient1", capsys)
    detail = client.get("/appointments/3")
    assert "/appointments/3/reschedule" not in detail.text
    csrf = _extract_csrf(detail.text)
    assert client.post("/appointments/3/reschedule", data={
        "appointment_time": "2090-05-15T10:30", "csrf_token": csrf,
    }).status_code == 409

    _sign_in_as(client, "doctor2", capsys)
    csrf = _extract_csrf(client.get("/appointments/3").text)
    assert client.post("/appointments/3/status", data={
        "new_status": "completed", "csrf_token": csrf,
    }, follow_redirects=False).status_code == 303
    assert client.post("/appointments/3/status", data={
        "new_status": "confirmed", "csrf_token": csrf,
    }).status_code == 409
    detail = client.get("/appointments/3")
    assert "/appointments/3/status" not in detail.text
    assert "Patient checked in." in detail.text

    _sign_in_as(client, "nurse1", capsys)
    assert client.get("/nurse/appointments/3").status_code == 404
    with SessionLocal() as db:
        assert db.get(Appointment, 3).status == "completed"
        assert db.get(NurseAssignment, 3) is None
        assert db.get(NursingIntake, 3) is not None


def test_booking_conflicts_and_reschedule_revoke_the_old_grant(client, capsys):
    _sign_in_as(client, "patient1", capsys)
    csrf = _extract_csrf(client.get("/patient/book").text)
    booking = {
        "doctor_id": 4, "appointment_time": "2090-05-15T10:00",
        "reason": "Routine appointment", "csrf_token": csrf,
    }
    assert client.post("/patient/book", data=booking, follow_redirects=False).status_code == 303
    assert client.post("/patient/book", data=booking).status_code == 409
    assert client.post("/patient/book", data={**booking, "appointment_time": "2090-05-15T09:31"}).status_code == 409
    assert client.post("/patient/book", data={**booking, "appointment_time": "2090-05-15T10:30"}, follow_redirects=False).status_code == 303
    assert client.post("/patient/book", data={**booking, "doctor_id": 3}, follow_redirects=False).status_code == 303

    reschedule = {"appointment_time": "2090-05-15T10:15", "csrf_token": csrf}
    assert client.post("/appointments/3/reschedule", data=reschedule).status_code == 409
    with SessionLocal() as db:
        assert db.get(Appointment, 3).status == "confirmed"
        assert db.get(NurseAssignment, 3) is not None
    assert client.post("/appointments/3/reschedule", data={
        **reschedule, "appointment_time": "2090-05-15T11:00",
    }, follow_redirects=False).status_code == 303
    with SessionLocal() as db:
        assert db.get(Appointment, 3).status == "pending"
        assert db.get(NurseAssignment, 3) is None
        booked = db.query(Appointment).filter_by(doctor_id=4, reason="Routine appointment").order_by(Appointment.id).first()
        booked_id = booked.id

    assert client.post(f"/appointments/{booked_id}/cancel", data={"csrf_token": csrf}, follow_redirects=False).status_code == 303
    assert client.post("/patient/book", data=booking, follow_redirects=False).status_code == 303
    _sign_in_as(client, "doctor2", capsys)
    csrf = _extract_csrf(client.get("/appointments/3").text)
    assert client.post("/appointments/3/status", data={"new_status": "confirmed", "csrf_token": csrf}, follow_redirects=False).status_code == 303
    _sign_in_as(client, "nurse1", capsys)
    assert client.get("/nurse/appointments/3").status_code == 404


def test_concurrent_bookings_for_the_same_doctor_accept_one(client, capsys):
    _sign_in_as(client, "patient1", capsys)
    csrf = _extract_csrf(client.get("/patient/book").text)
    cookies = dict(client.cookies)
    form = {
        "doctor_id": 4, "appointment_time": "2090-06-01T12:00",
        "reason": "Concurrent booking", "csrf_token": csrf,
    }

    def book(_):
        with TestClient(client.app, cookies=cookies) as parallel_client:
            return parallel_client.post("/patient/book", data=form, follow_redirects=False).status_code

    with ThreadPoolExecutor(max_workers=2) as executor:
        assert sorted(executor.map(book, range(2))) == [303, 409]
    with SessionLocal() as db:
        assert db.query(Appointment).filter_by(doctor_id=4, reason=form["reason"]).count() == 1


def test_otp_resend_preserves_deadline_and_attempt_budget(client, capsys):
    email = "nurse1@securecare.local"
    code = _request_otp(client, email, capsys)
    wrong = "000000" if code != "000000" else "111111"
    with SessionLocal() as db:
        deadline = db.query(User).filter_by(email=email).one().otp_expires_at
    assert _submit_otp(client, wrong).status_code == 401
    form = {"csrf_token": _extract_csrf(client.get("/verify-2fa").text)}
    for _ in range(3):
        assert client.post("/verify-2fa/resend", data=form, follow_redirects=False).status_code == 303
    assert client.post("/verify-2fa/resend", data=form).status_code == 429
    with SessionLocal() as db:
        user = db.query(User).filter_by(email=email).one()
        assert user.otp_attempts == 1
        assert user.otp_expires_at == deadline
        assert db.query(AuditLog).filter_by(event_type="OTP_RESENT").count() == 3
    latest = re.findall(r"6-Digit OTP for [^:]+:\s*(\d{6})", capsys.readouterr().out)[-1]
    assert _submit_otp(client, latest).headers["location"] == "/nurse/dashboard"


def test_pending_login_is_consumed_once_even_with_parallel_requests(client, capsys):
    code = _request_otp(client, "doctor1@securecare.local", capsys)
    form = {"csrf_token": _extract_csrf(client.get("/verify-2fa").text), "otp_code": code}
    cookies = dict(client.cookies)

    def verify(_):
        with TestClient(client.app, cookies=cookies) as browser:
            return browser.post("/verify-2fa", data=form, follow_redirects=False).headers["location"]

    with ThreadPoolExecutor(max_workers=2) as pool:
        assert sorted(pool.map(verify, range(2))) == ["/doctor/dashboard", "/login"]
    with SessionLocal() as db:
        assert db.query(AuditLog).filter_by(event_type="LOGIN_SUCCESS").count() == 1


def test_logout_and_deactivation_permanently_end_old_sessions(client, capsys):
    _sign_in_as(client, "patient1", capsys)
    saved = dict(client.cookies)
    csrf = _extract_csrf(client.get("/patient/dashboard").text)
    assert client.post("/logout", data={"csrf_token": csrf}, follow_redirects=False).status_code == 303
    with TestClient(client.app, cookies=saved) as previous:
        assert previous.get("/api/records/1").status_code == 401

    _sign_in_as(client, "nurse1", capsys)
    saved = dict(client.cookies)
    _sign_in_as(client, "admin", capsys)
    csrf = _extract_csrf(client.get("/admin/users").text)
    with SessionLocal() as db:
        nurse_id = db.query(User).filter_by(email="nurse1@securecare.local").one().id
    for _ in range(2):
        response = client.post(f"/admin/users/{nurse_id}/toggle-active", data={"csrf_token": csrf},
                               follow_redirects=False)
        assert response.status_code == 303
    with TestClient(client.app, cookies=saved) as previous:
        assert previous.get("/nurse/dashboard", follow_redirects=False).headers["location"] == "/login"


def test_lockout_cancels_pending_otp_and_expired_lock_gets_new_budget(client, capsys):
    email = "patient1@securecare.local"
    otp = _request_otp(client, email, capsys)
    form = {"email": email, "password": "incorrect", "csrf_token": _extract_csrf(client.get("/login").text)}
    for expected in (401, 401, 401, 401, 423):
        assert client.post("/login", data=form).status_code == expected
    verify = client.post("/verify-2fa", data={"otp_code": otp, "csrf_token": form["csrf_token"]},
                         follow_redirects=False)
    assert verify.headers["location"] == "/login"
    with SessionLocal() as db:
        user = db.query(User).filter_by(email=email).one()
        assert user.otp_hash is None
        user.locked_until = utcnow() - timedelta(seconds=1)
        db.commit()
    assert client.post("/login", data=form).status_code == 401
    with SessionLocal() as db:
        assert db.query(User).filter_by(email=email).one().failed_login_attempts == 1


def test_emr_creation_respects_visit_state_and_closes_the_nursing_grant(client, capsys):
    _sign_in_as(client, "doctor1", capsys)
    path = "/doctor/appointments/4/record/new"
    csrf = _extract_csrf(client.get("/appointments/4").text)
    form = {"csrf_token": csrf, "diagnosis": "Sample finding", "prescription": "Sample text"}
    assert path not in client.get("/doctor/dashboard").text
    for state in ("pending", "cancelled"):
        if state == "cancelled":
            client.post("/appointments/4/cancel", data={"csrf_token": csrf})
        assert client.get(path).status_code == 409
        assert client.post(path, data=form).status_code == 409
        with SessionLocal() as db:
            assert db.get(Appointment, 4).status == state
            assert db.query(MedicalRecord).filter_by(appointment_id=4).count() == 0

    _sign_in_as(client, "doctor2", capsys)
    path = "/doctor/appointments/3/record/new"
    form["csrf_token"] = _extract_csrf(client.get(path).text)
    created = client.post(path, data=form, follow_redirects=False)
    assert created.status_code == 303
    assert "Sample finding" in client.get(created.headers["location"]).text
    assert "Sample finding" not in client.get("/doctor/dashboard").text
    assert client.post(path, data=form, follow_redirects=False).headers["location"].endswith("/edit")
    with SessionLocal() as db:
        assert db.get(Appointment, 3).status == "completed"
        assert db.get(NurseAssignment, 3) is None
        record = db.query(MedicalRecord).filter_by(appointment_id=3).one()
        assert "Sample finding" not in record.diagnosis_encrypted
        record_id = record.id
    _sign_in_as(client, "patient1", capsys)
    assert "Sample finding" not in client.get("/patient/dashboard").text
    assert client.get(f"/api/records/{record_id}").json()["diagnosis"] == "Sample finding"
    _sign_in_as(client, "nurse1", capsys)
    assert client.get("/nurse/appointments/3").status_code == 404


def test_unreadable_fields_are_withheld_and_reported(client, capsys):
    with SessionLocal() as db:
        db.get(MedicalRecord, 1).diagnosis_encrypted = "invalid test fixture"
        db.commit()
    _sign_in_as(client, "patient1", capsys)
    assert client.get("/patient/dashboard").status_code == 200
    for path in ("/records/1", "/api/records/1"):
        result = client.get(path)
        assert result.status_code == 409
        assert "Paracetamol" not in result.text
        assert "invalid test fixture" not in result.text
    with SessionLocal() as db:
        assert db.query(AuditLog).filter_by(event_type="CLINICAL_INTEGRITY_FAILED",
                                            status="BLOCKED", target_resource="record:1").count() == 2
        assert db.query(AuditLog).filter_by(event_type="EMR_VIEWED").count() == 0


def test_audit_export_is_admin_only_filtered_and_logged(client, capsys):
    import csv
    import io

    path = "/admin/audit-logs/export"
    _sign_in_as(client, "nurse2", capsys)
    assert client.get(path).status_code == 403
    assert client.get("/nurse/appointments/3").status_code == 404
    _sign_in_as(client, "admin", capsys)
    response = client.get(path, params={"event_type": "NURSING_ACCESS_BLOCKED", "status_filter": "BLOCKED"})
    assert response.status_code == 200
    rows = list(csv.DictReader(io.StringIO(response.text)))
    assert len(rows) == 1
    assert rows[0]["Target"] == "appointment:3"
    assert rows[0]["Actor Role"] == "nurse"
    assert rows[0]["Event Type"] == "NURSING_ACCESS_BLOCKED"
    with SessionLocal() as db:
        assert db.query(AuditLog).filter_by(event_type="AUDIT_LOGS_EXPORTED").count() == 1


def test_nurse_emr_view_only_cannot_modify(client, capsys):
    _sign_in_as(client, "nurse1", capsys)

    dash = client.get("/nurse/dashboard")
    assert dash.status_code == 200
    assert "Record #1" in dash.text
    assert "**********5678" in dash.text
    assert "***********1001" in dash.text
    assert "980512-14-5678" not in dash.text
    assert "+60 12-301 1001" not in dash.text

    # Nurse can view EMR (HTML and API), seeing patient IC only (no phone number, no Edit link)
    rec_page = client.get("/records/1")
    assert rec_page.status_code == 200
    assert "Acute viral upper respiratory tract infection" in rec_page.text
    assert "980512-14-5678" in rec_page.text
    assert "+60 12-301 1001" not in rec_page.text
    assert "/records/1/edit" not in rec_page.text

    rec_api = client.get("/api/records/1")
    assert rec_api.status_code == 200
    assert rec_api.json()["patient_ic_number"] == "980512-14-5678"
    assert "patient_phone" not in rec_api.json()

    # Nurse cannot view unassigned patient's EMR (Anti-IDOR -> 403 Forbidden)
    assert client.get("/records/2").status_code == 403
    assert client.get("/api/records/2").status_code == 403

    # Nurse cannot create or edit any EMR (403 Forbidden)
    csrf = _extract_csrf(dash.text)
    assert client.get("/records/1/edit").status_code == 403
    assert client.post(
        "/records/1/edit",
        data={"diagnosis": "Tampered", "prescription": "Tampered", "csrf_token": csrf},
    ).status_code == 403
    assert client.get("/doctor/appointments/3/record/new").status_code == 403
    assert client.post(
        "/doctor/appointments/3/record/new",
        data={"diagnosis": "Tampered", "prescription": "Tampered", "csrf_token": csrf},
    ).status_code == 403


def test_patient_profile_ic_phone_and_display_rules(client, capsys):
    # Non-patients cannot access /patient/profile
    _sign_in_as(client, "nurse1", capsys)
    assert client.get("/patient/profile").status_code == 403

    _sign_in_as(client, "patient1", capsys)
    profile = client.get("/patient/profile")
    assert profile.status_code == 200
    assert "980512-14-5678" in profile.text
    assert "+60 12-301 1001" in profile.text

    csrf = _extract_csrf(profile.text)
    bad = client.post(
        "/patient/profile",
        data={"ic_number": "12", "phone": "123", "csrf_token": csrf},
    )
    assert bad.status_code == 400

    updated = client.post(
        "/patient/profile",
        data={"ic_number": "<b>990808-14-9999</b>", "phone": "+60 19-888 7777", "csrf_token": csrf},
        follow_redirects=True,
    )
    assert updated.status_code == 200
    assert "Profile updated successfully" in updated.text
    assert "990808-14-9999" in updated.text
    assert "+60 19-888 7777" in updated.text

    # Patient dashboard and appointment views show MASKED IC and Phone (last 4 only)
    pt_dash = client.get("/patient/dashboard")
    assert pt_dash.status_code == 200
    assert "**********9999" in pt_dash.text
    assert "***********7777" in pt_dash.text
    assert "990808-14-9999" not in pt_dash.text
    assert "+60 19-888 7777" not in pt_dash.text

    appt_page = client.get("/appointments/1")
    assert appt_page.status_code == 200
    assert "**********9999" in appt_page.text
    assert "***********7777" in appt_page.text
    assert "990808-14-9999" not in appt_page.text
    assert "+60 19-888 7777" not in appt_page.text

    appt_api = client.get("/api/appointments/1")
    assert appt_api.status_code == 200
    assert appt_api.json()["patient_ic_number"] == "**********9999"
    assert appt_api.json()["patient_phone"] == "***********7777"

    # Opened EMR view shows FULL IC ONLY (not phone)
    emr_page = client.get("/records/1")
    assert emr_page.status_code == 200
    assert "990808-14-9999" in emr_page.text
    assert "+60 19-888 7777" not in emr_page.text
    assert "***********7777" not in emr_page.text

    # Doctor dashboard masks IC/Phone; doctor appointment detail & EMR show full details
    _sign_in_as(client, "doctor1", capsys)
    doc_dash = client.get("/doctor/dashboard")
    assert "**********9999" in doc_dash.text
    assert "***********7777" in doc_dash.text
    assert "990808-14-9999" not in doc_dash.text
    assert "+60 19-888 7777" not in doc_dash.text

    doc_appt = client.get("/appointments/1")
    assert "990808-14-9999" in doc_appt.text
    assert "+60 19-888 7777" in doc_appt.text
    doc_appt_api = client.get("/api/appointments/1")
    assert doc_appt_api.json()["patient_ic_number"] == "990808-14-9999"
    assert doc_appt_api.json()["patient_phone"] == "+60 19-888 7777"

    doc_emr = client.get("/records/1")
    assert "990808-14-9999" in doc_emr.text
    assert "+60 19-888 7777" not in doc_emr.text
    assert "***********7777" not in doc_emr.text

    # Admin dashboard also shows MASKED IC and Phone only
    _sign_in_as(client, "admin", capsys)
    admin_dash = client.get("/admin/dashboard")
    assert "**********9999" in admin_dash.text
    assert "***********7777" in admin_dash.text
    assert "990808-14-9999" not in admin_dash.text
    assert "+60 19-888 7777" not in admin_dash.text


def test_registration_requires_identity_phone_and_digit(client):
    form = dict(full_name="Demo Visitor", email="visitor@example.com",
                ic_number="P1234567", phone="+60 12-345 6789",
                password=DEMO_PASSWORD, confirm_password=DEMO_PASSWORD)
    for change in ({"ic_number": ""}, {"phone": ""},
                   {"password": "LongEnough#ABC", "confirm_password": "LongEnough#ABC"}):
        token = _extract_csrf(client.get("/register").text)
        response = client.post("/register", data={**form, **change, "csrf_token": token})
        assert response.status_code == 400
        if "password" in change:
            assert "at least one digit" in response.text
        with SessionLocal() as db:
            assert db.query(User).filter_by(email=form["email"]).count() == 0
    form["csrf_token"] = _extract_csrf(client.get("/register").text)
    assert client.post("/register", data=form, follow_redirects=False).status_code == 303
    with SessionLocal() as db:
        person = db.query(User).filter_by(email=form["email"]).one()
        assert person.role == "patient" and person.ic_number == "P1234567"


def test_profile_preserves_name_and_email(client, capsys):
    _sign_in_as(client, "patient1", capsys)
    token = _extract_csrf(client.get("/patient/profile").text)
    response = client.post("/patient/profile", data=dict(
        csrf_token=token, ic_number="P7654321", phone="0123456789",
        full_name="Other Name", email="other@example.com"))
    assert response.status_code == 200
    with SessionLocal() as db:
        person = db.query(User).filter_by(email="patient1@securecare.local").one()
        assert (person.full_name, person.ic_number, person.phone) == ("Alice Tan", "P7654321", "0123456789")


def test_prior_emr_access_ends_after_last_assignment(client, capsys):
    _sign_in_as(client, "nurse1", capsys)
    for path in ("/records/1", "/api/records/1"):
        assert client.get(path).status_code == 200
    import httpx
    cookies = httpx.Cookies(client.cookies)
    _sign_in_as(client, "doctor2", capsys)
    path = "/doctor/appointments/3/record/new"
    token = _extract_csrf(client.get(path).text)
    response = client.post(path, data=dict(csrf_token=token, diagnosis="Sample finding",
                           prescription="Demo only"), follow_redirects=False)
    assert response.status_code == 303
    with SessionLocal() as db:
        assert db.get(Appointment, 3).status == "completed"
        new_id = db.query(MedicalRecord).filter_by(appointment_id=3).one().id
    client.cookies = cookies
    assert client.get("/nurse/dashboard").status_code == 200
    assert client.get("/nurse/appointments/3").status_code == 404
    for rid in (1, new_id):
        for prefix in ("/records/", "/api/records/"):
            assert client.get(prefix + str(rid)).status_code == 403
