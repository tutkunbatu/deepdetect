"""
deepdetect - Authentication router
POST /auth/register  - first admin (setup secret), then admins only
POST /auth/login     - exchange credentials for a JWT
GET  /auth/me        - current user
GET  /auth/users     - all users (admin only)
GET  /auth/audit     - audit log (admin only)
"""

import hmac
import time
from collections import defaultdict
from typing import List

from fastapi import APIRouter, Depends, Header, HTTPException, Query, Request, status
from fastapi.security import OAuth2PasswordRequestForm

from api.config import FIRST_ADMIN_SECRET
from api.db import crud
from api.dependencies import (
    create_access_token, get_current_user, get_password_hash,
    optional_oauth2_scheme, require_admin, user_from_token, verify_password,
)
from api.schemas import AuditLogResponse, Token, UserCreate, UserResponse

router = APIRouter(prefix="/auth", tags=["Auth"])

MAX_FAILED_LOGINS = 5
LOCKOUT_SECONDS = 300
# In memory: enough for one server process, reset on restart.
_failed_logins: dict[tuple, list[float]] = defaultdict(list)


def _client_ip(request: Request) -> str | None:
    return request.client.host if request.client else None


@router.post("/register", response_model=UserResponse, status_code=201)
def register(
    user_data: UserCreate,
    request: Request,
    x_setup_secret: str = Header(""),
    token: str | None = Depends(optional_oauth2_scheme),
):
    """
    With no users yet, create the first admin using the X-Setup-Secret header.
    After that, only a logged-in admin can create accounts.
    """
    role = user_data.role
    if crud.list_users():
        if token is None:
            raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Admin login required")
        require_admin(user_from_token(token))
    else:
        if not FIRST_ADMIN_SECRET or not hmac.compare_digest(
            x_setup_secret.encode(), FIRST_ADMIN_SECRET.encode()
        ):
            raise HTTPException(status.HTTP_403_FORBIDDEN, "Valid setup secret required")
        role = "admin"

    if crud.user_exists(user_data.username, user_data.email):
        raise HTTPException(status.HTTP_409_CONFLICT, "Username or email already exists")

    user = crud.create_user(
        username=user_data.username,
        hashed_password=get_password_hash(user_data.password),
        role=role,
        email=user_data.email,
    )
    crud.log_action("register", username=user.username, user_id=user.id,
                    endpoint="/auth/register", ip_address=_client_ip(request))
    return user


@router.post("/login", response_model=Token)
def login(request: Request, form_data: OAuth2PasswordRequestForm = Depends()):
    """Authenticate and return a JWT access token."""
    key = (_client_ip(request), form_data.username)
    now = time.monotonic()
    recent = [t for t in _failed_logins.pop(key, []) if now - t < LOCKOUT_SECONDS]
    if recent:
        _failed_logins[key] = recent
    if len(recent) >= MAX_FAILED_LOGINS:
        raise HTTPException(status.HTTP_429_TOO_MANY_REQUESTS, "Too many failed logins. Try again later.")

    user = crud.get_user_by_username(form_data.username)
    valid = verify_password(form_data.password, user.hashed_password if user else None)
    if not valid or not user.is_active:
        _failed_logins[key].append(now)
        crud.log_action("login_failed", username=form_data.username[:50],
                        endpoint="/auth/login", ip_address=_client_ip(request))
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Incorrect username or password",
            headers={"WWW-Authenticate": "Bearer"},
        )

    _failed_logins.pop(key, None)
    crud.log_action("login", username=user.username, user_id=user.id,
                    endpoint="/auth/login", ip_address=_client_ip(request))
    return Token(access_token=create_access_token(user.username), role=user.role, username=user.username)


@router.get("/me", response_model=UserResponse)
def me(current_user=Depends(get_current_user)):
    return current_user


@router.get("/users", response_model=List[UserResponse])
def list_users(current_user=Depends(require_admin)):
    return crud.list_users()


@router.get("/audit", response_model=List[AuditLogResponse])
def audit_log(limit: int = Query(200, ge=1, le=1000), current_user=Depends(require_admin)):
    return crud.list_audit_logs(limit=limit)
