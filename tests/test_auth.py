from __future__ import annotations

from conftest import register


def test_register_returns_token_and_user(client):
    payload = register(client)
    assert payload["token_type"] == "bearer"
    assert payload["access_token"]
    assert payload["user"]["email"] == "ada@example.com"
    assert payload["user"]["plan"] == "free"


def test_register_rejects_duplicate_email(client):
    register(client)
    response = client.post(
        "/api/v1/auth/register",
        json={"email": "ADA@example.com", "password": "another-pass-1"},
    )
    assert response.status_code == 409
    body = response.json()
    assert body["title"] == "Email already registered"
    assert response.headers["content-type"].startswith("application/problem+json")


def test_register_rejects_weak_password(client):
    response = client.post(
        "/api/v1/auth/register", json={"email": "weak@example.com", "password": "short"}
    )
    assert response.status_code == 422
    body = response.json()
    assert body["errors"][0]["field"] == "password"


def test_login_returns_token(client, account):
    response = client.post(
        "/api/v1/auth/login", json={"email": account["email"], "password": account["password"]}
    )
    assert response.status_code == 200
    assert response.json()["user"]["email"] == account["email"]


def test_login_rejects_wrong_password(client, account):
    response = client.post(
        "/api/v1/auth/login", json={"email": account["email"], "password": "nope-nope-1"}
    )
    assert response.status_code == 401
    assert response.json()["title"] == "Invalid credentials"


def test_me_requires_authentication(client):
    response = client.get("/api/v1/auth/me")
    assert response.status_code == 401
    assert response.headers["www-authenticate"] == "Bearer"
    assert response.json()["title"] == "Not authenticated"


def test_me_and_usage(client, auth):
    me = client.get("/api/v1/auth/me", headers=auth)
    assert me.status_code == 200
    assert me.json()["email"] == "ada@example.com"

    usage = client.get("/api/v1/auth/me/usage", headers=auth)
    assert usage.status_code == 200
    body = usage.json()
    assert body["plan"] == "free"
    assert body["scans_used"] == 0
    assert body["scans_limit"] == 25
