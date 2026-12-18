from datetime import datetime, timedelta, timezone

from sqlalchemy import update
from sqlalchemy.orm import Session

from app.models import Appointment, NurseAssignment, User, utcnow


APPOINTMENT_DURATION = timedelta(minutes=30)
DOCTOR_TRANSITIONS = {
    "pending": ("confirmed", "cancelled"),
    "confirmed": ("completed", "cancelled"),
    "completed": (),
    "cancelled": (),
}
OPEN_STATUSES = ("pending", "confirmed")


def parse_future_time(value: str) -> datetime:
    start = datetime.fromisoformat(value.strip())
    if start.tzinfo is None:
        start = start.replace(tzinfo=timezone.utc)
    else:
        start = start.astimezone(timezone.utc)
    if start <= utcnow() or start > datetime.max.replace(tzinfo=timezone.utc) - APPOINTMENT_DURATION:
        raise ValueError("Appointment time is out of range.")
    return start


def lock_appointment(db: Session, appointment_id: int) -> None:
    # Lock before reading state. This takes SQLite's write lock or a row lock
    # on databases that support row-level locking.
    db.execute(
        update(Appointment).where(Appointment.id == appointment_id)
        .values(updated_at=Appointment.updated_at)
    )


def lock_doctor_schedule(db: Session, doctor_id: int) -> None:
    db.execute(update(User).where(User.id == doctor_id).values(id=User.id))


def slot_is_available(
    db: Session, doctor_id: int, start: datetime, *, exclude_appointment_id: int | None = None,
) -> bool:
    """Check a half-open 30-minute slot under the doctor's schedule lock."""
    conflicts = db.query(Appointment.id).filter(
        Appointment.doctor_id == doctor_id,
        Appointment.status != "cancelled",
        Appointment.appointment_time > start - APPOINTMENT_DURATION,
        Appointment.appointment_time < start + APPOINTMENT_DURATION,
    )
    if exclude_appointment_id is not None:
        conflicts = conflicts.filter(Appointment.id != exclude_appointment_id)
    return conflicts.first() is None


def revoke_nurse_assignment(db: Session, appointment_id: int) -> bool:
    assignment = db.get(NurseAssignment, appointment_id)
    if assignment is None:
        return False
    db.delete(assignment)
    return True
