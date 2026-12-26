# SecureCare Architecture: Mini Clinic Appointment & EMR Portal

## Project Overview

- **Course:** BTIS2073 Information Security and Assurance
- **Objective:** A working clinic portal for appointment booking, nursing intake and medical records, with layered controls that protect patient data.
- **Roles:** Patient, Doctor, Nurse, Administrator

## Technology Stack

| Part | Used in this project |
| --- | --- |
| Frontend | Jinja2 templates, Tailwind CSS, a small vanilla JS file |
| Backend | Python, FastAPI, Uvicorn |
| Database | SQLite through SQLAlchemy ORM |
| Password hashing | `argon2-cffi` (Argon2id) |
| Encryption | `cryptography` (AES-256-GCM) |
| Sessions and CSRF | `PyJWT`, `itsdangerous` |
| Input sanitization | `bleach` |
| Tests | `pytest`, FastAPI `TestClient` |

## System Architecture

```text
+-------------------------------------------------------------------+
|                       Client Tier (Browser)                       |
|  - Patient, Doctor, Nurse and Admin portals (server-rendered)     |
+---------------------------------+---------------------------------+
                                  | HTTP on 127.0.0.1 (TLS needed before live use)
                                  v
+-------------------------------------------------------------------+
|                           Security Layer                          |
|  1. Password check with 5-attempt, 15-minute account lockout      |
|  2. 6-digit OTP (console), then JWT session cookie                |
|  3. Role checks (RBAC) and per-record ownership checks            |
|  4. Signed CSRF token on every POST form                          |
|  5. Input sanitization, Jinja2 autoescaping, CSP headers          |
|  6. Security audit logging                                        |
+---------------------------------+---------------------------------+
                                  |
                                  v
+-------------------------------------------------------------------+
|                 Application Layer (FastAPI routes)                |
|  - auth:    register, login, OTP verify and resend, logout        |
|  - patient: book, reschedule, cancel                              |
|  - doctor:  confirm, complete, cancel, write EMR, assign nurse    |
|  - nurse:   assigned queue, submit one intake note                |
|  - shared:  appointment and EMR pages, read-only JSON API         |
|  - admin:   accounts, unlock, audit log filter and CSV export     |
+---------------------------------+---------------------------------+
                                  | Parameterized queries (SQLAlchemy ORM)
                                  v
+-------------------------------------------------------------------+
|                   Data Tier: SQLite (clinic.db)                   |
|  - users              Argon2id password hash, lockout, OTP state  |
|  - login_tickets      pending challenges and active sessions      |
|  - appointments       linked to patient and doctor                |
|  - medical_records    AES-256-GCM encrypted clinical fields       |
|  - nurse_assignments  current nurse for an appointment            |
|  - nursing_intakes    AES-256-GCM encrypted intake note           |
|  - audit_logs         append-only through the application         |
+-------------------------------------------------------------------+
```

The OTP is printed to the server terminal because this is a local demonstration.
It is not sent by email or SMS. The application only adds audit rows and has no
route that edits or deletes them, but someone with direct database access could.

## Authentication and clinical reads

Only the most recent pending sign-in for each user is current. Each resend
replaces the code within the original five-minute window and shares the same
five attempts. At most three resends are allowed. Verification serializes on
the account before consuming the pending ticket and issuing the session. Each
authenticated request requires a signed, unexpired token and its live database
ticket. Logout deletes the current ticket. Lockout or deactivation clears all
tickets and pending OTP state. New sign-ins remove expired tickets.

Patient and doctor dashboards list EMR metadata. The record page, doctor
edit form and JSON API verify ownership before decrypting fields. The application
logs the read after it verifies the content. If the content fails verification,
the response withholds all clinical fields and logs a critical event.

## Nursing Handoff

The queue masks IC and phone. Intake details show both for a confirmed
appointment assigned to the nurse. The server separately checks whether
the nurse has any confirmed assignment for the record's patient. If so,
the nurse can read that patient's EMRs, including history, with the full IC
and no phone. A nurse cannot create or edit an EMR.

`nurse_assignments` holds the current appointment-to-nurse grant. The owning
doctor assigns an active nurse or removes the grant using a signed CSRF token.
`nursing_intakes` stores one handoff per appointment, with the submitting nurse,
UTC timestamp, and AES-256-GCM ciphertext. The note uses additional authenticated
data derived from the patient ID and the appointment-specific nursing intake
field. Only the appointment doctor reads its plaintext. Both tables use the
appointment foreign key as their primary key and are created on startup.

Assignment changes and submissions acquire a write lock on the appointment
before checking state. Each change commits with its audit event. The audit
events carry identity and resource metadata. Nursing note text stays out of
those events. Rescheduling, cancellation or completion removes the assignment.
Creating the first EMR requires a confirmed or completed appointment and closes
the assignment for that visit as part of the same transaction. The nurse role has no administrative or diagnosis/prescription
write permissions.
