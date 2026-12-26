# SecureCare — Mini Clinic Appointment & EMR Portal

**Course:** BTIS2073 Information Security and Assurance  
**Stack:** Python FastAPI · SQLite (SQLAlchemy ORM) · Tailwind CSS · Jinja2

SecureCare is a defense-in-depth clinic appointment and Electronic Medical Record (EMR) prototype demonstrating five core application security controls.

## Security Features

1. **Authentication, Password Policy, Lockout & 2FA OTP**
   - 12+ character strong password policy (uppercase, lowercase, digit, special character, no whitespace).
   - Argon2id password hashing (`argon2-cffi`).
   - 5-attempt consecutive brute-force lockout (`HTTP 423`, 15-minute lock).
   - Six-digit OTP in the server terminal simulates the second step. A challenge allows five attempts and three resends within five minutes. Resending preserves the deadline and failed attempts.
   - A signed cookie references a server-side login ticket. Sign-out revokes that session. Lockout and deactivation revoke all outstanding sessions and pending challenges for that user.
2. **Strict RBAC & Anti-IDOR Ownership Checks**
   - Role isolation for `patient`, `doctor`, `nurse`, and `admin` portals.
   - Per-record ownership checks returning `HTTP 403 Forbidden` when accessing another user's appointment or EMR (`/appointments/{id}`, `/records/{id}`, `/api/...`).
   - Nurses may read EMRs only for patients with a confirmed visit assigned to them. Administrators cannot open EMRs.
3. **AES-256-GCM Encryption at Rest**
   - `diagnosis`, `prescription`, and `clinical_notes` are encrypted using `AESGCM` with a 256-bit key (`SECURECARE_AES_KEY`), fresh 96-bit nonces, and per-patient Additional Authenticated Data (AAD).
4. **SQLi & XSS Defense-in-Depth**
   - Parameterized SQLAlchemy ORM queries across all database operations.
   - `bleach` input sanitization, Jinja2 HTML autoescaping, signed CSRF protection, and strict `Content-Security-Policy` headers (`script-src 'self'`).
5. **Admin Security Audit Logs Dashboard**
   - Application-level append-only `audit_logs` table capturing logins, lockouts, OTP events, EMR reads/writes, XSS sanitization, and blocked RBAC/IDOR attempts with filtering and CSV export.

## Local Setup

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
python seed.py
python run.py
```

Open `http://127.0.0.1:8000` in your browser and check the terminal console for the 6-digit 2FA OTP after submitting login credentials.

On macOS/Linux, use `source .venv/bin/activate` instead of the PowerShell activation
command. Use Python 3.10 or later. The demo credentials and console OTP are for
local use with the synthetic seed data.

### Seeded Demo Accounts (Password: `SecureCare#2026`)
- **Patients:** `patient1@securecare.local`, `patient2@securecare.local`
- **Doctors:** `doctor1@securecare.local`, `doctor2@securecare.local`
- **Nurses:** `nurse1@securecare.local` (assigned to #3), `nurse2@securecare.local` (empty queue)
- **Admin:** `admin@securecare.local`

## Nursing Workflow

1. The administrator creates nurse accounts in **Users & Lockouts**. Public registration creates patient accounts.
2. The doctor opens one of their appointments, confirms it, and uses **Nursing Handoff** to assign an active nurse. Selecting **Unassigned** removes access. Reassignment replaces the previous nurse's access.
3. The assigned nurse opens the case from **Nursing Queue** and submits one intake note of up to 1,000 characters. The queue shows the patient name, doctor name, scheduled time, and submission status. The queue masks IC and phone. Intake shows both in full. The read-only EMR includes the IC and omits the phone.
4. The appointment doctor reads the decrypted handoff on the appointment page. Reassignment preserves the handoff, including the submitting nurse and timestamp. Closing or rescheduling a visit removes the assignment. A subsequent confirmation requires the doctor to assign a nurse again.
5. The administrator filters **Security Audit Logs** for `NURSE_ASSIGNED`, `NURSE_ASSIGNMENT_REVOKED`, `NURSING_CASE_VIEWED`, `NURSING_INTAKE_SUBMITTED`, `NURSING_INTAKE_VIEWED`, `NURSING_ACCESS_BLOCKED`, or `CSRF_BLOCKED`.

On an existing database, startup adds missing nursing and login ticket tables. Sessions issued before the login ticket upgrade require a new sign-in. Provision
nurses from the administrator screen and assign them from the doctor screen.
The seed script skips databases that already contain users.

## Running Security Tests

```powershell
python -m pytest -v
```

The suite uses a temporary SQLite database isolated from the application database.

## Local Demo Account Presets

After installing the Python requirements, run:

```sh
python demo.py
```

Open `http://127.0.0.1:8000/login` and select a sample account under **Local
Demo** to fill the email and password. Click **Verify Credentials & Send OTP**, then enter the six-digit code from the running server terminal. Use
**Switch Account** to return to the chooser. Select the assigned nurse to
submit intake for Appointment #3, the other nurse to show an empty queue,
Dr. Marcus Chen to read the handoff, and Administrator to review events.

The demo launcher listens on loopback and uses a temporary seeded SQLite
database and fresh signing and encryption keys. Changes are discarded when the
demo stops. Use `python run.py` for the standard launcher. Both launchers require
password and OTP verification and use port 8000.

## Appointment Rules

Appointments reserve a 30-minute window with the selected doctor in UTC.
Booking and rescheduling reject overlapping appointments for the same doctor.
Adjacent slots can meet at the same boundary. Cancellation releases the slot.

Doctors can confirm or cancel a pending appointment, and complete or cancel
a confirmed appointment. Completed and cancelled appointments are closed.
Patients can reschedule an open appointment before intake or clinical
documentation is submitted. A successful time change returns the visit to
Pending for confirmation and removes any existing nurse assignment. Completion
or cancellation removes the nursing assignment while retaining any submitted
handoff for the appointment doctor.

The doctor can create an EMR for a confirmed visit or document an already
completed visit. Saving the first EMR completes a confirmed appointment and
closes nursing access. Dashboards show record metadata. Opening a record or
its edit form checks ownership and logs a successful read only after all fields
are verified. Unreadable clinical data returns HTTP 409 and records a
`CLINICAL_INTEGRITY_FAILED` event.
