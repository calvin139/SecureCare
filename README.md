# SecureCare — Mini Clinic Appointment & EMR Portal

**Course:** BTIS2073 Information Security and Assurance  
**Stack:** Python FastAPI · SQLite (SQLAlchemy ORM) · Tailwind CSS · Jinja2

SecureCare is a defense-in-depth clinic appointment and Electronic Medical Record (EMR) prototype demonstrating five core application security controls.

## Security Features

1. **Authentication, Password Policy, Lockout & 2FA OTP**
   - 12+ character strong password policy (uppercase, lowercase, digit, special character, no whitespace).
   - Argon2id password hashing (`argon2-cffi`).
   - 5-attempt consecutive brute-force lockout (`HTTP 423`, 15-minute lock).
   - 6-digit 2FA OTP challenge printed to the server terminal console with HMAC-SHA256 verification.
2. **Strict RBAC & Anti-IDOR Ownership Checks**
   - Role isolation for `patient`, `doctor`, and `admin` portals.
   - Per-record ownership checks returning `HTTP 403 Forbidden` when accessing another user's appointment or EMR (`/appointments/{id}`, `/records/{id}`, `/api/...`).
   - Least-privilege restriction preventing Admins from decrypting clinical PHI.
3. **AES-256-GCM Encryption at Rest**
   - `diagnosis`, `prescription`, and `clinical_notes` are encrypted using `AESGCM` with a 256-bit key (`SECURECARE_AES_KEY`), fresh 96-bit nonces, and per-patient Additional Authenticated Data (AAD).
4. **SQLi & XSS Defense-in-Depth**
   - Parameterized SQLAlchemy ORM queries across all database operations.
   - `bleach` input sanitization, Jinja2 HTML autoescaping, signed CSRF protection, and strict `Content-Security-Policy` headers (`script-src 'self'`).
5. **Admin Security Audit Logs Dashboard**
   - Append-only `audit_logs` table capturing logins, lockouts, OTP events, EMR reads/writes, XSS sanitization, and blocked RBAC/IDOR attempts with filtering and CSV export.

## Local Setup

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
python seed.py
python run.py
```

Open `http://127.0.0.1:8000` in your browser and check the terminal console for the 6-digit 2FA OTP after submitting login credentials.

### Seeded Demo Accounts (Password: `SecureCare#2026`)
- **Patients:** `patient1@securecare.local`, `patient2@securecare.local`
- **Doctors:** `doctor1@securecare.local`, `doctor2@securecare.local`
- **Admin:** `admin@securecare.local`

## Running Security Tests

```powershell
pytest -v
```
