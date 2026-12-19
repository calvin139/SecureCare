import base64
import os
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from app.config import settings


def _load_aes_key() -> bytes:
    raw = settings.AES_KEY_B64.strip()
    # Pad base64 if needed
    padded = raw + "=" * (-len(raw) % 4)
    key = base64.urlsafe_b64decode(padded.encode("ascii"))
    if len(key) != 32:
        raise ValueError("SECURECARE_AES_KEY must decode to exactly 32 bytes (256 bits).")
    return key


_AES_KEY = _load_aes_key()


def encrypt_phi(plaintext: str, *, patient_id: int, field_name: str) -> str:
    """
    Encrypt sensitive PHI using AES-256-GCM with patient and field AAD binding.
    Format: v1:<b64_nonce>:<b64_ciphertext_and_tag>
    """
    if plaintext is None:
        plaintext = ""
    nonce = os.urandom(12)  # 96-bit NIST-recommended nonce for GCM
    aad = f"patient:{patient_id}|field:{field_name}".encode("utf-8")
    aesgcm = AESGCM(_AES_KEY)
    ct = aesgcm.encrypt(nonce, plaintext.encode("utf-8"), aad)
    return (
        f"v1:{base64.urlsafe_b64encode(nonce).decode('ascii')}:"
        f"{base64.urlsafe_b64encode(ct).decode('ascii')}"
    )


def decrypt_phi(token: str | None, *, patient_id: int, field_name: str) -> str:
    """Decrypt AES-256-GCM encrypted PHI and verify AAD & authentication tag."""
    if token is None and field_name == "clinical_notes":
        return ""
    if not token:
        raise ValueError("Missing ciphertext.")
    parts = token.split(":", 2)
    if len(parts) != 3 or parts[0] != "v1":
        raise ValueError("Unsupported ciphertext format.")
    nonce = base64.urlsafe_b64decode(parts[1].encode("ascii"))
    ct = base64.urlsafe_b64decode(parts[2].encode("ascii"))
    aad = f"patient:{patient_id}|field:{field_name}".encode("utf-8")
    aesgcm = AESGCM(_AES_KEY)
    plaintext_bytes = aesgcm.decrypt(nonce, ct, aad)
    return plaintext_bytes.decode("utf-8")
