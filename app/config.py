import base64
import os
import secrets
from pathlib import Path
from dotenv import load_dotenv

BASE_DIR = Path(__file__).resolve().parent.parent
ENV_PATH = BASE_DIR / ".env"


def _ensure_env_file() -> None:
    """Create a local .env with cryptographically random keys if missing."""
    if not ENV_PATH.exists():
        secret_key = secrets.token_hex(32)
        aes_key = base64.urlsafe_b64encode(os.urandom(32)).decode("ascii")
        otp_pepper = secrets.token_hex(32)
        ENV_PATH.write_text(
            f"SECURECARE_SECRET_KEY={secret_key}\n"
            f"SECURECARE_AES_KEY={aes_key}\n"
            f"SECURECARE_OTP_PEPPER={otp_pepper}\n"
            f"DATABASE_URL=sqlite:///./clinic.db\n",
            encoding="utf-8",
        )


_ensure_env_file()
load_dotenv(dotenv_path=ENV_PATH)


class Settings:
    APP_NAME: str = "SecureCare EMR"
    BASE_DIR: Path = BASE_DIR
    DATABASE_URL: str = os.getenv("DATABASE_URL", f"sqlite:///{(BASE_DIR / 'clinic.db').as_posix()}")

    SECRET_KEY: str = os.getenv("SECURECARE_SECRET_KEY") or secrets.token_hex(32)
    AES_KEY_B64: str = os.getenv("SECURECARE_AES_KEY") or base64.urlsafe_b64encode(os.urandom(32)).decode("ascii")
    OTP_PEPPER: str = os.getenv("SECURECARE_OTP_PEPPER") or secrets.token_hex(32)

    # Auth & Brute-Force Policy
    SESSION_EXPIRE_MINUTES: int = 120
    PENDING_2FA_EXPIRE_MINUTES: int = 5
    OTP_EXPIRE_MINUTES: int = 5
    MAX_LOGIN_ATTEMPTS: int = 5
    LOCKOUT_MINUTES: int = 15
    MAX_OTP_ATTEMPTS: int = 5
    MAX_OTP_RESENDS: int = 3

    # Cookie settings (set SECURE_COOKIES=true in production behind HTTPS)
    SECURE_COOKIES: bool = os.getenv("SECURE_COOKIES", "false").lower() == "true"


settings = Settings()
