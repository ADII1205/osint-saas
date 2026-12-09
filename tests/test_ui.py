from __future__ import annotations

import pytest


def csrf(client) -> str:
    return client.cookies.get("tp_csrf")


def test_landing_page(client):
    response = client.get("/")
    assert response.status_code == 200
    assert "before someone else does" in response.text
    assert "Tracepoint" in response.text


def test_docs_and_status_pages(client):
    assert client.get("/docs").status_code == 200
    assert client.get("/status").status_code == 200


def test_dashboard_requires_login(client):
    response = client.get("/app", follow_redirects=False)
    assert response.status_code == 303
    assert "/login" in response.headers["location"]


def test_register_then_see_dashboard(client):
    page = client.get("/register")
    assert page.status_code == 200
    token = csrf(client)
    assert token

    response = client.post(
        "/auth/register",
        data={
            "email": "ui@example.com",
            "password": "correct-horse-1",
            "display_name": "UI User",
            "csrf": token,
        },
        follow_redirects=False,
    )
    assert response.status_code == 303
    assert response.headers["location"] == "/app"

    dashboard = client.get("/app")
    assert dashboard.status_code == 200
    assert "Overview" in dashboard.text


def test_login_form_shows_error_for_bad_credentials(client):
    client.get("/login")
    response = client.post(
        "/auth/login",
        data={"email": "nobody@example.com", "password": "wrong", "csrf": csrf(client)},
    )
    assert response.status_code == 401
    assert "match an account" in response.text


def test_form_post_requires_csrf(client):
    client.get("/register")
    client.post(
        "/auth/register",
        data={"email": "csrf@example.com", "password": "correct-horse-1", "csrf": csrf(client)},
        follow_redirects=False,
    )
    response = client.post("/app/scans", data={"target": "example.com"})
    assert response.status_code == 403
    assert response.headers["content-type"].startswith("application/problem+json")


def test_scan_flow_through_the_ui(client):
    client.get("/register")
    client.post(
        "/auth/register",
        data={"email": "flow@example.com", "password": "correct-horse-1", "csrf": csrf(client)},
        follow_redirects=False,
    )
    response = client.post(
        "/app/scans",
        data={"target": "example.com", "csrf": csrf(client)},
        follow_redirects=False,
    )
    assert response.status_code == 303
    assert response.headers["location"].startswith("/app/scans/")

    detail = client.get(response.headers["location"])
    assert detail.status_code == 200
    assert "example.com" in detail.text


def test_dashboard_offers_explicit_lookup_kinds(client):
    client.get("/register")
    client.post(
        "/auth/register",
        data={
            "email": "kinds@example.com",
            "password": "correct-horse-1",
            "csrf": csrf(client),
        },
        follow_redirects=False,
    )
    page = client.get("/app")
    for kind in ("domain", "ip", "email", "username"):
        assert f'data-kind="{kind}"' in page.text
    assert "you@example.com" in page.text
    assert "@torvalds" in page.text


@pytest.mark.parametrize(
    ("target", "kind", "shown"),
    (
        ("you@example.com", "email", "you@example.com"),
        ("@ada-ui", "username", "@ada-ui"),
    ),
)
def test_identity_targets_can_be_queued_from_ui(client, target, kind, shown):
    client.get("/register")
    client.post(
        "/auth/register",
        data={
            "email": "identity@example.com",
            "password": "correct-horse-1",
            "csrf": csrf(client),
        },
        follow_redirects=False,
    )

    response = client.post(
        "/app/scans",
        data={"target": target, "csrf": csrf(client)},
        follow_redirects=False,
    )
    assert response.status_code == 303
    assert response.headers["location"].startswith("/app/scans/")
    detail = client.get(response.headers["location"])
    assert detail.status_code == 200
    assert kind in detail.text
    assert shown in detail.text


def test_first_visit_login_form_has_usable_csrf(client):
    response = client.get("/login")
    assert response.status_code == 200
    assert 'name="csrf" value=""' not in response.text
    assert 'name="csrf" value="' in response.text
    assert client.cookies.get("tp_csrf")


def test_not_found_page(client):
    response = client.get("/nope")
    assert response.status_code == 404
    assert "Nothing at this address" in response.text


def test_identity_scan_page_lists_only_confirmed_matches(client):
    client.get("/register")
    client.post(
        "/auth/register",
        data={
            "email": "matches@example.com",
            "password": "correct-horse-1",
            "csrf": csrf(client),
        },
        follow_redirects=False,
    )
    queued = client.post(
        "/app/scans",
        data={"target": "@ada-ui", "csrf": csrf(client)},
        follow_redirects=False,
    )
    scan_id = queued.headers["location"].rsplit("/", 1)[-1]

    from app.db import SessionLocal
    from app.models import Finding, Severity

    with SessionLocal() as db:
        db.add_all(
            [
                Finding(
                    scan_id=scan_id,
                    category="username",
                    severity=Severity.INFO,
                    title="Public profiles found on 1 of 40 sites",
                    data={
                        "checked": 40,
                        "profiles": [{"site": "GitHub", "url": "https://github.com/ada-ui"}],
                    },
                ),
                Finding(
                    scan_id=scan_id,
                    category="username",
                    severity=Severity.INFO,
                    title="3 site(s) blocked automated checks",
                    data={"blocked": ["Instagram", "Reddit"]},
                ),
                Finding(
                    scan_id=scan_id,
                    category="username",
                    severity=Severity.LOW,
                    title="Handle unclaimed on 1 high-value site(s)",
                    data={"sites": ["Keybase"]},
                ),
            ]
        )
        db.commit()

    detail = client.get(f"/app/scans/{scan_id}")
    assert detail.status_code == 200
    assert "Showing confirmed matches only" in detail.text
    assert "https://github.com/ada-ui" in detail.text
    assert "Instagram" not in detail.text
    assert "Keybase" not in detail.text
