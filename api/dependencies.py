"""
deepdetect - Auth dependencies
Password hashing, JWT creation/verification and route protection.
"""

from datetime import datetime, timedelta, timezone

import bcrypt
import jwt
from fastapi import Depends, HTTPException, status
from fastapi.security import OAuth2PasswordBearer

from api.config import JWT_SECRET, TOKEN_EXPIRE_MINUTES
from api.db import crud

ALGORITHM = "HS256"
BCRYPT_MAX_BYTES = 72

oauth2_scheme = OAuth2PasswordBearer(tokenUrl="/auth/login")
optional_oauth2_scheme = OAuth2PasswordBearer(tokenUrl="/auth/login", auto_error=False)


def get_password_hash(password: str) -> str:
    return bcrypt.hashpw(password.encode(), bcrypt.gensalt()).decode()


# Checked when the username doesn't exist, so both cases take equally long.
_DUMMY_HASH = get_password_hash("no-such-user")


def verify_password(plain: str, hashed: str | None) -> bool:
    encoded = plain.encode()
    if len(encoded) > BCRYPT_MAX_BYTES:
        return False
    matches = bcrypt.checkpw(encoded, (hashed or _DUMMY_HASH).encode())
    return matches and hashed is not None


def create_access_token(username: str, expires_delta: timedelta | None = None) -> str:
    expire = datetime.now(timezone.utc) + (expires_delta or timedelta(minutes=TOKEN_EXPIRE_MINUTES))
    return jwt.encode({"sub": username, "exp": expire}, JWT_SECRET, algorithm=ALGORITHM)


def user_from_token(token: str):
    """Return the active user a token belongs to, or raise 401."""
    unauthorized = HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="Invalid or expired token",
        headers={"WWW-Authenticate": "Bearer"},
    )
    try:
        payload = jwt.decode(
            token, JWT_SECRET, algorithms=[ALGORITHM], options={"require": ["sub", "exp"]},
        )
    except jwt.PyJWTError:
        raise unauthorized from None
    user = crud.get_user_by_username(payload["sub"])
    if user is None or not user.is_active:
        raise unauthorized
    return user


def get_current_user(token: str = Depends(oauth2_scheme)):
    return user_from_token(token)


def require_admin(current_user=Depends(get_current_user)):
    # The role comes from the database, so a role change applies immediately.
    if current_user.role != "admin":
        raise HTTPException(status.HTTP_403_FORBIDDEN, "Action requires 'admin' role")
    return current_user
