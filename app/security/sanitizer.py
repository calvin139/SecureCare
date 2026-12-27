import re
import bleach


def sanitize_text(value: str | None, max_length: int = 1000) -> tuple[str, bool]:
    """
    Strip all HTML tags/attributes using bleach to neutralize stored XSS payloads.
    Returns (cleaned_text, was_modified_by_sanitizer).
    """
    if value is None:
        return "", False
    raw = value.strip()
    cleaned = bleach.clean(raw, tags=[], attributes={}, protocols=[], strip=True).strip()
    # Collapse excessive control chars while preserving normal newlines
    cleaned = re.sub(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]", "", cleaned)
    if len(cleaned) > max_length:
        cleaned = cleaned[:max_length].strip()
    was_stripped = cleaned != raw and ("<" in raw or ">" in raw)
    return cleaned, was_stripped


def sanitize_email(value: str | None) -> str:
    cleaned, _ = sanitize_text(value, max_length=180)
    return cleaned.lower()


EMAIL_REGEX = re.compile(r"^[a-zA-Z0-9._%+\-]+@[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,}$")


def is_valid_email(email: str | None) -> bool:
    """Return True when the normalized email matches the expected format."""
    if not email:
        return False
    return bool(EMAIL_REGEX.match(email))


IC_REGEX = re.compile(r"[A-Za-z0-9]+(?:-[A-Za-z0-9]+)*")
# Allow a country prefix and an optional parenthesised area code.
PHONE_REGEX = re.compile(r"(?:\+[0-9]+[ -]?)?(?:\([0-9]+\)[ -]?)?[0-9]+(?:[ -][0-9]+)*")


def sanitize_ic_number(value: str | None) -> tuple[str, bool]:
    cleaned, was_stripped = sanitize_text(value, max_length=30)
    return cleaned.upper() if cleaned.isascii() else cleaned, was_stripped


def is_valid_ic_number(ic: str | None) -> bool:
    """Require nonempty alphanumeric groups separated by single hyphens."""
    return bool(ic and 6 <= len(ic) <= 20 and IC_REGEX.fullmatch(ic))


def sanitize_phone(value: str | None) -> tuple[str, bool]:
    # Keep invalid characters for validation instead of silently changing the number.
    return sanitize_text(value, max_length=31)


def is_valid_phone(phone: str) -> bool:
    return (
        7 <= len(phone) <= 30
        and PHONE_REGEX.fullmatch(phone) is not None
        and sum(ch.isdigit() for ch in phone) >= 7
    )


def mask_last4(value: str | None) -> str:
    """Mask all characters except the last 4 with '*' for dashboard/appointment summaries."""
    if not value:
        return "Not set"
    text = value.strip()
    if not text:
        return "Not set"
    if len(text) <= 4:
        return "*" * len(text)
    return ("*" * (len(text) - 4)) + text[-4:]


def csv_safe_cell(value: object) -> str:
    """Prevent CSV formula injection (=, +, -, @, tab, CR) in exported reports."""
    text = "" if value is None else str(value)
    if text and text[0] in ("=", "+", "-", "@", "\t", "\r"):
        return "'" + text
    return text
