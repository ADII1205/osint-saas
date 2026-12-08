from __future__ import annotations

from app.models import Plan
from app.quotas import PLAN_LIMITS


def test_create_key_returns_secret_once(client, auth):
    response = client.post("/api/v1/keys", json={"name": "ci-deploy"}, headers=auth)
    assert response.status_code == 201
    body = response.json()
    assert body["key"].startswith("tp_live_")
    assert body["prefix"] == body["key"][:16]

    listed = client.get("/api/v1/keys", headers=auth).json()
    assert len(listed) == 1
    assert "key" not in listed[0]
    assert listed[0]["name"] == "ci-deploy"


def test_api_key_authenticates(client, auth):
    raw = client.post("/api/v1/keys", json={"name": "script"}, headers=auth).json()["key"]
    response = client.get("/api/v1/auth/me", headers={"X-API-Key": raw})
    assert response.status_code == 200
    assert response.json()["email"] == "ada@example.com"


def test_revoked_key_stops_working(client, auth):
    created = client.post("/api/v1/keys", json={"name": "temp"}, headers=auth).json()
    assert client.get("/api/v1/auth/me", headers={"X-API-Key": created["key"]}).status_code == 200

    assert client.delete(f"/api/v1/keys/{created['id']}", headers=auth).status_code == 204
    assert client.get("/api/v1/auth/me", headers={"X-API-Key": created["key"]}).status_code == 401


def test_key_limit_is_enforced(client, auth, monkeypatch):
    monkeypatch.setitem(PLAN_LIMITS[Plan.FREE], "api_keys", 1)
    assert client.post("/api/v1/keys", json={"name": "one"}, headers=auth).status_code == 201
    response = client.post("/api/v1/keys", json={"name": "two"}, headers=auth)
    assert response.status_code == 429
    assert response.json()["title"] == "Key limit reached"


def test_cannot_revoke_someone_elses_key(client, auth):
    created = client.post("/api/v1/keys", json={"name": "mine"}, headers=auth).json()
    other = client.post(
        "/api/v1/auth/register",
        json={"email": "grace@example.com", "password": "another-horse-2"},
    ).json()
    other_auth = {"Authorization": f"Bearer {other['access_token']}"}
    assert client.delete(f"/api/v1/keys/{created['id']}", headers=other_auth).status_code == 404
