# System Architecture Specification: Mini Clinic Appointment & EMR Web Portal

## 1. Project Overview
- **Course:** BTIS2073 Information Security and Assurance
- **System Name:** SecureCare — Mini Clinic Appointment & Electronic Medical Record (EMR) Portal
- **Objective:** Build a working web portal for a small clinic that streamlines appointment booking and medical record management while enforcing defense-in-depth security controls to protect sensitive patient data (PII/PHI).
- **Recommended Tech Stack (Antigravity Prototype):**
  - **Frontend:** HTML5, Tailwind CSS, Vanilla JS (or React / Jinja2 templates)
  - **Backend:** Python (FastAPI / Flask) or Node.js (Express / Next.js)
  - **Database:** SQLite (`clinic.db`) via SQLAlchemy or Prisma ORM
  - **Security Libraries:** `argon2-cffi` / `bcrypt` (password hashing), `cryptography` / Node `crypto` (AES-256-GCM), `bleach` / `DOMPurify` (XSS sanitization)

---

## 2. High-Level System Architecture

```text
+-------------------------------------------------------------------+
|                        Client Tier (Browser)                      |
|  - Patient Portal   - Doctor Portal   - Receptionist/Admin Panel  |
|  - Client-Side Form Validation & CSP Enforcement                  |
+---------------------------------+---------------------------------+
                                  | HTTPS / TLS (or Local SSL Demo)
                                  v
+-------------------------------------------------------------------+
|                   Security & Middleware Layer                     |
|  1. Rate Limiter / Brute-Force Lockout (Login Endpoint)           |
|  2. Session / JWT Authentication & 2FA OTP Verifier               |
|  3. RBAC & Anti-IDOR Ownership Middleware                         |
|  4. Input Sanitizer & Output Encoder (Anti-XSS)                   |
|  5. Security Audit Logger (Async Event Recorder)                  |
+---------------------------------+---------------------------------+
                                  |
                                  v
+-------------------------------------------------------------------+
|                    Application & Business Layer                   |
|  - Auth Service (Register, Login, Password Policy, Email OTP)     |
|  - Appointment Service (Book, Reschedule, Cancel, View Schedule)  |
|  - EMR Service (Encrypt/Decrypt Diagnosis & Prescriptions)        |
|  - Admin Service (Account Management & Audit Log Viewer)          |
+---------------------------------+---------------------------------+
                                  | Parameterized Queries (ORM)
                                  v
+-------------------------------------------------------------------+
|                      Data Persistence Tier                        |
|  SQLite Database (clinic.db)                                      |
|  - [users] (Argon2id/bcrypt password hashes)                      |
|  - [appointments] (Linked to patient_id & doctor_id)              |
|  - [medical_records] (AES-256-GCM encrypted diagnosis/notes)      |
|  - [audit_logs] (Append-only security event trail)                |
+-------------------------------------------------------------------+
## Nursing Handoff

The nurse portal projects only the scheduled time, patient and doctor display
names, and intake status for confirmed appointments with a matching
`nurse_assignments.nurse_id`. The same scope is enforced on detail and write
requests. Nurse requests to the shared appointment and EMR routes are rejected
by their role dependency.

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
those events. The nurse role has no administrative or diagnosis/prescription
write permissions.
