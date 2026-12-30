"""
deepdetect - Settings, read from the environment or .env
"""

import os

from dotenv import load_dotenv

load_dotenv()

MIN_SECRET_LENGTH = 32


def _require_jwt_secret() -> str:
    secret = os.getenv("JWT_SECRET", "")
    if len(secret) < MIN_SECRET_LENGTH:
        raise RuntimeError(
            f"JWT_SECRET must be set to at least {MIN_SECRET_LENGTH} characters. "
            'Generate one with: python -c "import secrets; print(secrets.token_hex(32))"'
        )
    return secret


JWT_SECRET = _require_jwt_secret()
TOKEN_EXPIRE_MINUTES = int(os.getenv("TOKEN_EXPIRE_MINUTES", "60"))

# Needed only to create the first admin. Empty means registration is closed.
FIRST_ADMIN_SECRET = os.getenv("FIRST_ADMIN_SECRET", "")

DB_URL = os.getenv("DB_URL", "sqlite:///./deepdetect.db")
CORS_ORIGINS = [o.strip() for o in os.getenv("CORS_ORIGINS", "http://localhost:5173").split(",") if o.strip()]
MAX_UPLOAD_BYTES = 50 * 1024 * 1024
API_VERSION = "3.0.0"
