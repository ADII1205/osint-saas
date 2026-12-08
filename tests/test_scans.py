from __future__ import annotations

import pytest
from app.models import Plan
from app.quotas import PLAN_LIMITS


def create_scan(client, auth, target="example.com", **options):
    payload = {"target": target}
    if options:
        payload["options"] = options
    return client.post("/api/v1/scans", json=payload, headers=auth)


def test_create_scan_queues_and_is_readable(client, auth):
    response = create_scan(client, auth)
    assert response.status_code == 202, response.text
    scan = response.json()
    assert scan["status"] == "queued"
    assert scan["target"] == "example.com"
    assert scan["progress"] == 0
    assert response.headers["location"].endswith(scan["id"])

    detail = client.get(f"/api/v1/scans/{scan['id']}", headers=auth)
    assert detail.status_code == 200
    assert detail.json()["findings"] == []


@pytest.mark.parametrize(
    "target",
    ["https://example.com", "not a domain", "127.0.0.1", "localhost", "exa_mple.com", ""],
)
def test_create_scan_rejects_bad_targets(client, auth, target):
    response = create_scan(client, auth, target=target)
    assert response.status_code == 422
    assert response.headers["content-type"].startswith("application/problem+json")


def test_duplicate_active_scan_conflicts(client, auth):
    first = create_scan(client, auth)
    assert first.status_code == 202
    second = create_scan(client, auth)
    assert second.status_code == 409
    assert second.json()["title"] == "Scan already in progress"


def test_concurrency_limit(client, auth, monkeypatch):
    monkeypatch.setitem(PLAN_LIMITS[Plan.FREE], "concurrency", 1)
    monkeypatch.setitem(PLAN_LIMITS[Plan.FREE], "scans_per_month", 50)
    assert create_scan(client, auth, "example.com").status_code == 202
    response = create_scan(client, auth, "example.org")
    assert response.status_code == 429
    assert response.json()["title"] == "Concurrency limit reached"


def test_monthly_quota(client, auth, monkeypatch):
    monkeypatch.setitem(PLAN_LIMITS[Plan.FREE], "scans_per_month", 1)
    monkeypatch.setitem(PLAN_LIMITS[Plan.FREE], "concurrency", 5)
    assert create_scan(client, auth, "example.com").status_code == 202
    response = create_scan(client, auth, "example.org")
    assert response.status_code == 429
    body = response.json()
    assert body["title"] == "Monthly scan limit reached"
    assert body["scans_limit"] == 1
    assert response.headers["content-type"].startswith("application/problem+json")


def test_cancel_queued_scan(client, auth):
    scan = create_scan(client, auth).json()
    response = client.post(f"/api/v1/scans/{scan['id']}/cancel", headers=auth)
    assert response.status_code == 200
    assert response.json()["status"] == "cancelled"

    again = client.post(f"/api/v1/scans/{scan['id']}/cancel", headers=auth)
    assert again.status_code == 409


def test_delete_scan(client, auth):
    scan = create_scan(client, auth).json()
    assert client.delete(f"/api/v1/scans/{scan['id']}", headers=auth).status_code == 204
    assert client.get(f"/api/v1/scans/{scan['id']}", headers=auth).status_code == 404


def test_scans_are_private(client, auth):
    scan = create_scan(client, auth).json()
    other = client.post(
        "/api/v1/auth/register",
        json={"email": "grace@example.com", "password": "another-horse-2"},
    ).json()
    other_auth = {"Authorization": f"Bearer {other['access_token']}"}
    assert client.get(f"/api/v1/scans/{scan['id']}", headers=other_auth).status_code == 404
    assert client.get("/api/v1/scans", headers=other_auth).json()["total"] == 0


def test_list_filters_and_pagination(client, auth, monkeypatch):
    monkeypatch.setitem(PLAN_LIMITS[Plan.FREE], "concurrency", 10)
    for target in ("example.com", "example.org", "example.net"):
        assert create_scan(client, auth, target).status_code == 202

    listing = client.get("/api/v1/scans?limit=2&offset=0", headers=auth).json()
    assert listing["total"] == 3
    assert len(listing["items"]) == 2

    queued = client.get("/api/v1/scans?status=queued", headers=auth).json()
    assert queued["total"] == 3

    search = client.get("/api/v1/scans?search=example.net", headers=auth).json()
    assert search["total"] == 1


def test_report_exports(client, auth):
    scan = create_scan(client, auth).json()

    markdown = client.get(f"/api/v1/scans/{scan['id']}/report?format=md", headers=auth)
    assert markdown.status_code == 200
    assert markdown.text.startswith(f"# Reconnaissance report — {scan['target']}")
    assert "attachment" in markdown.headers["content-disposition"]

    payload = client.get(f"/api/v1/scans/{scan['id']}/report?format=json", headers=auth)
    assert payload.status_code == 200
    assert payload.json()["id"] == scan["id"]
