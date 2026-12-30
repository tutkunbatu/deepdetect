import subprocess
import sys
from datetime import timedelta

import pytest

from api.dependencies import create_access_token
from tests.conftest import PASSWORD, login

NEW = {"username": "mallory", "password": PASSWORD, "role": "admin"}


@pytest.mark.parametrize("headers", [{}, {"X-Setup-Secret": "wrong"}])
def test_first_admin_needs_setup_secret(client, headers):
    assert client.post("/auth/register", json=NEW, headers=headers).status_code == 403


def test_registration_closed_when_no_setup_secret_is_configured(client, monkeypatch):
    monkeypatch.setattr("api.routers.auth.FIRST_ADMIN_SECRET", "")
    r = client.post("/auth/register", json=NEW, headers={"X-Setup-Secret": ""})
    assert r.status_code == 403


def test_setup_secret_is_useless_after_first_admin(client, admin):
    r = client.post("/auth/register", json=NEW, headers={"X-Setup-Secret": "test-setup-secret"})
    assert r.status_code == 401


def test_analyst_cannot_create_users_or_read_admin_data(client, analyst):
    assert client.post("/auth/register", json=NEW, headers=analyst).status_code == 403
    assert client.get("/auth/users", headers=analyst).status_code == 403
    assert client.get("/auth/audit", headers=analyst).status_code == 403


def test_duplicate_user_is_rejected(client, admin):
    r = client.post("/auth/register", json={**NEW, "username": "admin"}, headers=admin)
    assert r.status_code == 409


@pytest.mark.parametrize("password", ["short", "x" * 73])
def test_password_length_is_enforced(client, admin, password):
    r = client.post("/auth/register", json={**NEW, "password": password}, headers=admin)
    assert r.status_code == 422


@pytest.mark.parametrize("path", ["/events", "/events/stats", "/alerts", "/alerts/count", "/model/info", "/auth/me"])
def test_login_required(client, path):
    assert client.get(path).status_code == 401


def test_bad_tokens_are_rejected(client, admin):
    expired = create_access_token("admin", timedelta(seconds=-1))
    unknown = create_access_token("nobody")
    for token in (expired, unknown, "garbage"):
        assert client.get("/auth/me", headers={"Authorization": f"Bearer {token}"}).status_code == 401


def test_repeated_failed_logins_are_blocked(client, admin):
    for _ in range(5):
        assert login(client, "admin", "wrong").status_code == 401
    assert login(client, "admin").status_code == 429


def test_overlong_login_password_is_not_a_server_error(client, admin):
    assert login(client, "admin", "x" * 200).status_code == 401


@pytest.mark.parametrize("secret", ["", "too-short"])
def test_server_refuses_to_start_without_a_strong_jwt_secret(secret):
    r = subprocess.run([sys.executable, "-c", "import api.config"], capture_output=True, text=True,
                       env={**__import__("os").environ, "JWT_SECRET": secret})
    assert r.returncode != 0 and "JWT_SECRET must be set" in r.stderr
