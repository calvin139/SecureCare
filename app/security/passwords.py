import re
from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerifyMismatchError

# Argon2id configuration (OWASP-aligned parameters)
_ph = PasswordHasher(
    time_cost=3,
    memory_cost=65536,  # 64 MiB
    parallelism=2,
    hash_len=32,
    salt_len=16,
)

COMMON_WEAK_PASSWORDS = {
    "password123!",
    "admin123456!",
    "qwerty12345!",
    "welcome1234!",
    "securecare1!",
    "letmein1234!",
}


def validate_password_strength(password: str, email: str = "") -> list[str]:
    """Enforce strong password policy and return a list of unmet requirements."""
    errors: list[str] = []
    if len(password) < 12:
        errors.append("Password must be at least 12 characters long.")
    if len(password) > 128:
        errors.append("Password must not exceed 128 characters.")
    if any(ch.isspace() for ch in password):
        errors.append("Password must not contain whitespace.")
    if not re.search(r"[A-Z]", password):
        errors.append("Password must include at least one uppercase letter (A-Z).")
    if not re.search(r"[a-z]", password):
        errors.append("Password must include at least one lowercase letter (a-z).")
    if not re.search(r"\d", password):
        errors.append("Password must include at least one digit (0-9).")
    if not re.search(r"[!@#$%^&*()_+\-=\[\]{}|;:',.<>?/~`\"\\]", password):
        errors.append("Password must include at least one special character.")
    if password.lower() in COMMON_WEAK_PASSWORDS:
        errors.append("Password is too common; choose a stronger passphrase.")
    if email:
        local_part = email.split("@", 1)[0].strip().lower()
        if len(local_part) >= 4 and local_part in password.lower():
            errors.append("Password must not contain your email username.")
    return errors


def hash_password(password: str) -> str:
    """Hash a plaintext password using Argon2id."""
    return _ph.hash(password)


def verify_password(password_hash: str, password: str) -> bool:
    """Verify a plaintext password against an Argon2id hash."""
    try:
        return _ph.verify(password_hash, password)
    except (VerifyMismatchError, InvalidHashError):
        return False


def needs_rehash(password_hash: str) -> bool:
    return _ph.check_needs_rehash(password_hash)
