"""Tests run against a temporary database and a tiny model, never the real ones."""

import os
import tempfile

_TMP = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
os.environ.update(
    JWT_SECRET="test-secret-" + "x" * 32,
    FIRST_ADMIN_SECRET="test-setup-secret",
    DB_URL=f"sqlite:///{_TMP.name}/test.db",
)

import bcrypt
import numpy as np
import pytest
from fastapi.testclient import TestClient
from sklearn.ensemble import RandomForestClassifier
from sklearn.preprocessing import LabelEncoder

import model.infer as infer
from api.db.base import Base, engine
from api.main import app
from api.routers import auth
from model.feature_config import FEATURE_COLS

PASSWORD = "correct horse battery"


@pytest.fixture(autouse=True)
def fast_password_hashing(monkeypatch):
    gensalt = bcrypt.gensalt
    monkeypatch.setattr(bcrypt, "gensalt", lambda: gensalt(rounds=4))


@pytest.fixture(autouse=True)
def clean_state():
    Base.metadata.drop_all(engine)
    Base.metadata.create_all(engine)
    auth._failed_logins.clear()


@pytest.fixture(autouse=True)
def tiny_model(monkeypatch):
    """Learns that many forward packets means DoS."""
    rng = np.random.default_rng(0)
    X = rng.uniform(0, 100, (300, len(FEATURE_COLS)))
    packets = X[:, FEATURE_COLS.index("pkt_fwd")]
    encoder = LabelEncoder().fit(["DoS", "Normal", "Port Scan"])
    y = encoder.transform(np.where(packets > 50, "DoS", np.where(packets > 25, "Normal", "Port Scan")))
    model = RandomForestClassifier(n_estimators=10, random_state=0).fit(X, y)
    monkeypatch.setattr(infer, "_MODEL", model)
    monkeypatch.setattr(infer, "_ENCODER", encoder)
    monkeypatch.setattr(infer, "_METADATA", {
        "model_version": "test", "dataset": "test", "accuracy": 1.0, "macro_f1": 1.0,
        "feature_cols": FEATURE_COLS, "classes": encoder.classes_.tolist(),
        "per_class_f1": {"DoS": 1.0}, "top10_features": [{"feature": "pkt_fwd", "importance": 1.0}],
    })
    return model, encoder


@pytest.fixture
def client(monkeypatch):
    monkeypatch.setattr("api.main.load_model", lambda: True)
    with TestClient(app) as c:
        yield c


def login(client, username, password=PASSWORD):
    return client.post("/auth/login", data={"username": username, "password": password})


@pytest.fixture
def admin(client):
    """Auth headers of the first admin."""
    r = client.post("/auth/register", json={"username": "admin", "password": PASSWORD},
                    headers={"X-Setup-Secret": "test-setup-secret"})
    assert r.status_code == 201, r.text
    return {"Authorization": f"Bearer {login(client, 'admin').json()['access_token']}"}


@pytest.fixture
def analyst(client, admin):
    r = client.post("/auth/register", json={"username": "analyst", "password": PASSWORD}, headers=admin)
    assert r.status_code == 201, r.text
    return {"Authorization": f"Bearer {login(client, 'analyst').json()['access_token']}"}


@pytest.fixture
def flow():
    """A valid /analyze body that the tiny model calls DoS."""
    body = {name: 50 for name in FEATURE_COLS}
    return {**body, "pkt_fwd": 90, "src_ip": "10.0.0.1", "dst_ip": "10.0.0.2", "src_port": 1234}
