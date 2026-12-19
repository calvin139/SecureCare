from cryptography.exceptions import InvalidTag
from fastapi import HTTPException, Request
from sqlalchemy.orm import Session

from app.models import MedicalRecord, User
from app.security.audit import log_security_event
from app.security.crypto import decrypt_phi


def read_fields(
    db: Session, request: Request, user: User, patient_id: int,
    target: str, event: str, fields: dict[str, str | None],
) -> dict[str, str]:
    """Read an authorized set of fields as a unit and record the outcome."""
    try:
        values = {
            field: decrypt_phi(token, patient_id=patient_id, field_name=field)
            for field, token in fields.items()
        }
    except (InvalidTag, ValueError):
        log_security_event(
            db, event_type="CLINICAL_INTEGRITY_FAILED", actor=user, target_resource=target,
            request=request, severity="CRITICAL", status="BLOCKED",
            details="Encrypted content could not be verified. Clinical data withheld.",
        )
        raise HTTPException(409, "Unable to verify the clinical data. Please contact the clinic.") from None

    log_security_event(
        db, event_type=event, actor=user, target_resource=target, request=request,
        details=f"Authorized clinical read through {request.url.path}.",
    )
    return values


def read_medical_record(db: Session, request: Request, user: User, record: MedicalRecord) -> dict[str, str]:
    return read_fields(db, request, user, record.patient_id, f"record:{record.id}", "EMR_VIEWED", {
        "diagnosis": record.diagnosis_encrypted,
        "prescription": record.prescription_encrypted,
        "clinical_notes": record.clinical_notes_encrypted,
    })
