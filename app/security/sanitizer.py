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


def sanitize_phone(value: str | None) -> str:
    cleaned, _ = sanitize_text(value, max_length=30)
    return re.sub(r"[^0-9+\-\s()]", "", cleaned)


def csv_safe_cell(value: object) -> str:
    """Prevent CSV formula injection (=, +, -, @, tab, CR) in exported reports."""
    text = "" if value is None else str(value)
    if text and text[0] in ("=", "+", "-", "@", "\t", "\r"):
        return "'" + text
    return text
