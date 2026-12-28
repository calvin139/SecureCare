"""Optional local checks. Run explicitly with python -m pytest -v tests/local_contact_checks.py."""
import pytest
from test_security import client, _extract_csrf, _sign_in_as, DEMO_PASSWORD
from app.database import SessionLocal
from app.models import User


@pytest.mark.parametrize("page", ["/register", "/patient/profile"], ids=["registration", "profile"])
@pytest.mark.parametrize("field,value", [
    ("phone", "-123456789"),
    ("phone", "012--3456789"),
    ("phone", "1234567abc"),
    ("ic_number", "-123456789"),
    ("ic_number", "990101--14-5678"),
    ("ic_number", "------"),
])
def test_invalid_contact_is_rejected(client, capsys, page, field, value):
    form = dict(ic_number="P1234567", phone="+60 12-345 6789")
    if page == "/register":
        email = "visitor@example.com"
        form.update(full_name="Demo Visitor", email=email,
                    password=DEMO_PASSWORD, confirm_password=DEMO_PASSWORD)
        original = None
    else:
        _sign_in_as(client, "patient1", capsys)
        email = "patient1@securecare.local"
        original = ("980512-14-5678", "+60 12-301 1001")

    form[field] = value
    form["csrf_token"] = _extract_csrf(client.get(page).text)
    response = client.post(page, data=form, follow_redirects=False)
    assert response.status_code == 400
    with SessionLocal() as db:
        user = db.query(User).filter_by(email=email).one_or_none()
        actual = None if user is None else (user.ic_number, user.phone)
        assert actual == original
