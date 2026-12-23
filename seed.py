from datetime import timedelta

from app.database import Base, SessionLocal, engine, ensure_schema_columns
from app.models import Appointment, AuditLog, MedicalRecord, NurseAssignment, User, utcnow
from app.security.crypto import encrypt_phi
from app.security.passwords import hash_password


def seed_database() -> None:
    Base.metadata.create_all(bind=engine)
    ensure_schema_columns()
    db = SessionLocal()
    try:
        if db.query(User).count() > 0:
            print("[seed.py] Database already contains users; skipping duplicate seed.")
            return

        demo_password_hash = hash_password("SecureCare#2026")

        patient1 = User(
            full_name="Alice Tan",
            email="patient1@securecare.local",
            ic_number="980512-14-5678",
            phone="+60 12-301 1001",
            password_hash=demo_password_hash,
            role="patient",
            is_active=True,
        )
        patient2 = User(
            full_name="Bob Lim",
            email="patient2@securecare.local",
            ic_number="951120-10-4321",
            phone="+60 12-302 2002",
            password_hash=demo_password_hash,
            role="patient",
            is_active=True,
        )
        doctor1 = User(
            full_name="Evelyn Wong",
            email="doctor1@securecare.local",
            phone="+60 12-401 3001",
            password_hash=demo_password_hash,
            role="doctor",
            specialty="General Practice",
            is_active=True,
        )
        doctor2 = User(
            full_name="Marcus Chen",
            email="doctor2@securecare.local",
            phone="+60 12-402 4002",
            password_hash=demo_password_hash,
            role="doctor",
            specialty="Cardiology",
            is_active=True,
        )
        admin = User(
            full_name="System Administrator",
            email="admin@securecare.local",
            phone="+60 12-500 9000",
            password_hash=demo_password_hash,
            role="admin",
            is_active=True,
        )

        nurse1 = User(full_name="Nadia Lee", email="nurse1@securecare.local",
                      password_hash=demo_password_hash, role="nurse")
        nurse2 = User(full_name="Hannah Lim", email="nurse2@securecare.local",
                      password_hash=demo_password_hash, role="nurse")
        db.add_all([patient1, patient2, doctor1, doctor2, admin, nurse1, nurse2])
        db.commit()
        for u in (patient1, patient2, doctor1, doctor2, admin):
            db.refresh(u)

        now = utcnow()
        appt1 = Appointment(
            patient_id=patient1.id,
            doctor_id=doctor1.id,
            appointment_time=now - timedelta(days=2),
            reason="Persistent seasonal cough and mild fever",
            status="completed",
        )
        appt2 = Appointment(
            patient_id=patient2.id,
            doctor_id=doctor2.id,
            appointment_time=now - timedelta(days=1),
            reason="Routine blood pressure and ECG follow-up",
            status="completed",
        )
        appt3 = Appointment(
            patient_id=patient1.id,
            doctor_id=doctor2.id,
            appointment_time=now + timedelta(days=3),
            reason="Annual cardiovascular wellness screening",
            status="confirmed",
        )
        appt4 = Appointment(
            patient_id=patient2.id,
            doctor_id=doctor1.id,
            appointment_time=now + timedelta(days=5),
            reason="General checkup and vaccination consultation",
            status="pending",
        )

        db.add_all([appt1, appt2, appt3, appt4])
        db.commit()
        for a in (appt1, appt2, appt3, appt4):
            db.refresh(a)

        db.add(NurseAssignment(appointment_id=appt3.id, nurse_id=nurse1.id))

        rec1 = MedicalRecord(
            appointment_id=appt1.id,
            patient_id=patient1.id,
            doctor_id=doctor1.id,
            diagnosis_encrypted=encrypt_phi(
                "Acute viral upper respiratory tract infection (J06.9)",
                patient_id=patient1.id,
                field_name="diagnosis",
            ),
            prescription_encrypted=encrypt_phi(
                "Paracetamol 500mg every 6 hours PRN fever; Cetirizine 10mg once daily for 5 days.",
                patient_id=patient1.id,
                field_name="prescription",
            ),
            clinical_notes_encrypted=encrypt_phi(
                "Lungs clear on auscultation. Advised hydration and rest. Return if fever persists >72h.",
                patient_id=patient1.id,
                field_name="clinical_notes",
            ),
        )
        rec2 = MedicalRecord(
            appointment_id=appt2.id,
            patient_id=patient2.id,
            doctor_id=doctor2.id,
            diagnosis_encrypted=encrypt_phi(
                "Essential hypertension, stage 1 (I10) — well controlled",
                patient_id=patient2.id,
                field_name="diagnosis",
            ),
            prescription_encrypted=encrypt_phi(
                "Amlodipine 5mg once daily in the morning; low-sodium DASH diet.",
                patient_id=patient2.id,
                field_name="prescription",
            ),
            clinical_notes_encrypted=encrypt_phi(
                "BP 128/82 mmHg. Normal sinus rhythm on 12-lead ECG. Repeat lipid panel in 3 months.",
                patient_id=patient2.id,
                field_name="clinical_notes",
            ),
        )

        db.add_all([rec1, rec2])
        db.commit()
        db.refresh(rec1)
        db.refresh(rec2)

        db.add_all(
            [
                AuditLog(
                    timestamp=now - timedelta(hours=2),
                    actor_user_id=admin.id,
                    actor_email=admin.email,
                    actor_role=admin.role,
                    event_type="SYSTEM_SEEDED",
                    severity="INFO",
                    status="SUCCESS",
                    target_resource="clinic.db",
                    ip_address="127.0.0.1",
                    user_agent="seed.py",
                    details="Initialized SecureCare prototype with Argon2id accounts and AES-256-GCM EMR records.",
                ),
                AuditLog(
                    timestamp=now - timedelta(hours=1),
                    actor_user_id=doctor1.id,
                    actor_email=doctor1.email,
                    actor_role=doctor1.role,
                    event_type="EMR_CREATED",
                    severity="INFO",
                    status="SUCCESS",
                    target_resource=f"record:{rec1.id}",
                    ip_address="127.0.0.1",
                    user_agent="seed.py",
                    details=f"Encrypted EMR created for patient:{patient1.id}.",
                ),
            ]
        )
        db.commit()

        print("=" * 64)
        print("SecureCare database seeded successfully (clinic.db)")
        print("Demo password for all accounts: SecureCare#2026")
        print("  Patient 1 : patient1@securecare.local (Record #1)")
        print("  Patient 2 : patient2@securecare.local (Record #2)")
        print("  Doctor 1  : doctor1@securecare.local  (General Practice)")
        print("  Doctor 2  : doctor2@securecare.local  (Cardiology)")
        print("  Nurse 1   : nurse1@securecare.local   (Assigned to Appointment #3)")
        print("  Nurse 2   : nurse2@securecare.local   (Empty queue)")
        print("  Admin     : admin@securecare.local    (Audit Logs & Users)")
        print("=" * 64)
    finally:
        db.close()


if __name__ == "__main__":
    seed_database()
