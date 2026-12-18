"""Run an isolated, loopback-only SecureCare demonstration."""
import base64
import os
from pathlib import Path
import secrets
from tempfile import TemporaryDirectory


def main() -> None:
    with TemporaryDirectory(prefix="securecare-demo-") as directory:
        # Set these before importing the app. The demo never opens the normal
        # database or signs sessions with the normal application's key.
        os.environ["DATABASE_URL"] = f"sqlite:///{Path(directory) / 'clinic.db'}"
        os.environ["SECURECARE_SECRET_KEY"] = secrets.token_hex(32)
        os.environ["SECURECARE_AES_KEY"] = base64.urlsafe_b64encode(secrets.token_bytes(32)).decode("ascii")
        os.environ["SECURECARE_OTP_PEPPER"] = secrets.token_hex(32)
        os.environ["SECURE_COOKIES"] = "false"

        import uvicorn
        from app.main import app
        from seed import seed_database

        seed_database()
        app.state.local_demo = True
        uvicorn.run(app, host="127.0.0.1", port=8000, proxy_headers=False)


if __name__ == "__main__":
    main()
