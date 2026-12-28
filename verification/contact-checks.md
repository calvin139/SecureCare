# Supplementary contact validation checks

The student ran these checks locally against application revision 707e39e on macOS with Python 3.11.18 and pytest 9.2.0. This summary transcribes the terminal result.

    python -m pytest -v tests/local_contact_checks.py
    12 passed, 1 warning in 2.16s

Starlette reported a deprecation warning about TestClient using httpx.

Each of six invalid values was submitted separately during patient registration and profile editing. All requests returned HTTP 400. No new account was created and the stored IC and phone number remained unchanged.

These checks are separate from T01–T27. Run the original suite with:

    python -m pytest -v tests/test_security.py
