from __future__ import annotations

import os
import tempfile
from pathlib import Path

_TMP = Path(tempfile.mkdtemp(prefix="tracepoint-tests-"))
os.environ["TP_DATABASE_URL"] = f"sqlite:///{(_TMP / 'test.db').as_posix()}"
os.environ["TP_SECRET_KEY"] = "test-secret-key-not-for-production"
os.environ["TP_WORKER_ENABLED"] = "false"
os.environ["TP_ENVIRONMENT"] = "test"

import pytest
from app.db import Base, engine
from app.main import app
from app.security import auth_limiter
from fastapi.testclient import TestClient


@pytest.fixture(autouse=True)
def fresh_db():
    Base.metadata.drop_all(bind=engine)
    Base.metadata.create_all(bind=engine)
    auth_limiter._hits.clear()
    yield


@pytest.fixture()
def client():
    with TestClient(app) as test_client:
        yield test_client


def register(client: TestClient, email: str = "ada@example.com", password: str = "correct-horse-1"):
    response = client.post(
        "/api/v1/auth/register",
        json={"email": email, "password": password, "display_name": "Ada"},
    )
    assert response.status_code == 201, response.text
    return response.json()


@pytest.fixture()
def account(client):
    payload = register(client)
    return {
        "token": payload["access_token"],
        "user": payload["user"],
        "email": "ada@example.com",
        "password": "correct-horse-1",
    }


@pytest.fixture()
def auth(account):
    return {"Authorization": f"Bearer {account['token']}"}
