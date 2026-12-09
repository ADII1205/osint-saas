from __future__ import annotations

import json

import httpx
from app.config import get_settings
from app.scanners import enabled
from app.scanners.base import ScanContext
from app.scanners.email import EmailScanner
from app.scanners.http import HttpScanner
from app.scanners.username import Site, UsernameScanner, load_catalog


def _ctx(target: str, kind: str, handler) -> tuple[ScanContext, httpx.AsyncClient]:
    client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
    context = ScanContext(
        target=target, kind=kind, options={}, settings=get_settings(), http=client
    )
    return context, client


def test_packaged_catalog_is_usable():
    sites = load_catalog()
    assert len(sites) >= 1000
    assert all("{username}" in site.url for site in sites)
    assert len({site.name for site in sites}) == len(sites)
    assert len({site.url for site in sites}) == len(sites)


def test_catalog_accepts_whatsmyname_export(tmp_path):
    path = tmp_path / "wmn-data.json"
    path.write_text(
        json.dumps(
            {
                "sites": [
                    {
                        "name": "Example",
                        "uri_check": "https://example.test/@{account}",
                        "e_code": 200,
                        "e_string": "No such account",
                        "cat": "social",
                    },
                    {
                        "name": "Gone",
                        "uri_check": "https://gone.test/u/{account}",
                        "e_code": 404,
                    },
                ]
            }
        ),
        encoding="utf-8",
    )

    sites = load_catalog(path)
    assert [site.name for site in sites] == ["Example", "Gone"]
    assert sites[0].url == "https://example.test/@{username}"
    assert sites[0].category == "social"
    assert sites[0].not_found_text == "No such account"
    assert sites[0].not_found_status == 0
    assert sites[1].not_found_status == 404


async def test_username_scanner_classifies_profiles():
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path.startswith("/missing"):
            return httpx.Response(404)
        if request.url.path.startswith("/blocked"):
            return httpx.Response(403)
        return httpx.Response(200, text="profile")

    sites = [
        Site("Found", "https://example.test/{username}"),
        Site("Missing", "https://example.test/missing/{username}"),
        Site("Blocked", "https://example.test/blocked/{username}"),
    ]
    context, client = _ctx("ada", "username", handler)
    async with client:
        findings = await UsernameScanner(sites=sites).run(context)

    summary = findings[0]
    profiles = summary.data["profiles"]
    assert len(profiles) == 1
    assert profiles[0]["site"] == "Found"
    assert profiles[0]["url"] == "https://example.test/ada"
    assert profiles[0]["domain"] == "example.test"
    assert summary.data["checked"] == 3
    assert any("blocked automated checks" in finding.title for finding in findings)


async def test_username_scanner_honours_not_found_text():
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, text="No such user.")

    sites = [
        Site(
            "Hacker News",
            "https://news.test/user?id={username}",
            not_found_text="No such user.",
        )
    ]
    context, client = _ctx("ghost", "username", handler)
    async with client:
        findings = await UsernameScanner(sites=sites).run(context)

    assert findings[0].title == "No public profiles found"


async def test_catalog_accepts_maigret_export(tmp_path):
    path = tmp_path / "maigret.json"
    path.write_text(
        json.dumps(
            {
                "sites": {
                    "Example": {
                        "url": "https://example.test/{username}",
                        "alexaRank": 10,
                        "checkType": "message",
                        "absenceStrs": ["No such account", "gone"],
                        "presenseStrs": ["profile-header"],
                        "tags": ["social"],
                    }
                }
            }
        ),
        encoding="utf-8",
    )

    sites = load_catalog(path)
    assert len(sites) == 1
    assert sites[0].not_found_texts == ("No such account", "gone")
    assert sites[0].presence_texts == ("profile-header",)
    assert sites[0].not_found_status == 0


async def test_username_scanner_requires_presence_text():
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path.startswith("/generic"):
            return httpx.Response(200, text="welcome to our site")
        return httpx.Response(200, text="profile-header for ada")

    sites = [
        Site("Present", "https://example.test/{username}", presence_texts=("profile-header",)),
        Site(
            "Generic",
            "https://example.test/generic/{username}",
            presence_texts=("profile-header",),
        ),
    ]
    context, client = _ctx("ada", "username", handler)
    async with client:
        findings = await UsernameScanner(sites=sites).run(context)

    profiles = findings[0].data["profiles"]
    assert [profile["site"] for profile in profiles] == ["Present"]


async def test_email_scanner_reports_policy_role_and_gravatar(monkeypatch):
    async def fake_routing(self, domain):
        return [(10, "mx.mailinator.com")], "Mailinator"

    async def fake_policy(self, domain):
        return None, None

    monkeypatch.setattr(EmailScanner, "_mail_routing", fake_routing)
    monkeypatch.setattr(EmailScanner, "_mail_policy", fake_policy)

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.host == "www.gravatar.com":
            return httpx.Response(200)
        if request.url.host == "gravatar.com":
            return httpx.Response(
                200,
                json={
                    "entry": [
                        {
                            "displayName": "Ada",
                            "accounts": [
                                {
                                    "domain": "github.com",
                                    "username": "ada",
                                    "url": "https://github.com/ada",
                                }
                            ],
                        }
                    ]
                },
            )
        return httpx.Response(404)

    context, client = _ctx("admin@mailinator.com", "email", handler)
    async with client:
        findings = await EmailScanner().run(context)

    titles = {finding.title for finding in findings}
    assert "Disposable email domain" in titles
    assert "Role address (admin@)" in titles
    assert "Gravatar links 1 other account(s)" in titles
    assert "Domain has no SPF record" in titles
    assert "Domain has no DMARC policy" in titles


async def test_email_scanner_flags_missing_mx(monkeypatch):
    async def fake_routing(self, domain):
        return [], None

    async def fake_policy(self, domain):
        return "v=spf1 -all", "reject"

    monkeypatch.setattr(EmailScanner, "_mail_routing", fake_routing)
    monkeypatch.setattr(EmailScanner, "_mail_policy", fake_policy)

    context, client = _ctx("person@example.com", "email", lambda request: httpx.Response(404))
    async with client:
        findings = await EmailScanner().run(context)

    assert findings[0].severity.value == "high"
    assert findings[0].title == "Domain has no MX records"


def test_email_scanner_ignores_other_kinds():
    scanner = EmailScanner()
    context = ScanContext(
        target="example.com",
        kind="domain",
        options={},
        settings=get_settings(),
        http=httpx.AsyncClient(),
    )
    assert scanner.supports(context) is False


async def test_email_scanner_links_github_account_from_commits(monkeypatch):
    async def fake_routing(self, domain):
        return [(10, "mx.example.com")], "Example"

    async def fake_policy(self, domain):
        return "v=spf1 -all", "reject"

    monkeypatch.setattr(EmailScanner, "_mail_routing", fake_routing)
    monkeypatch.setattr(EmailScanner, "_mail_policy", fake_policy)

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.host == "api.github.com":
            return httpx.Response(
                200,
                json={
                    "items": [
                        {
                            "author": {
                                "login": "ada",
                                "avatar_url": "https://avatars.example/ada.png",
                            },
                            "commit": {"author": {"name": "Ada Lovelace"}},
                        }
                    ]
                },
            )
        return httpx.Response(404)

    context, client = _ctx("ada@example.com", "email", handler)
    async with client:
        findings = await EmailScanner().run(context)

    titles = [finding.title for finding in findings]
    assert any("GitHub linked 1 account" in title for title in titles)
    accounts = [account for finding in findings for account in finding.data.get("accounts", [])]
    assert accounts and accounts[0]["username"] == "ada"
    assert not any("No public accounts linked" in title for title in titles)


def test_domain_scanners_are_gated_by_target_kind():
    email_ctx = ScanContext(
        target="you@example.com",
        kind="email",
        options={},
        settings=get_settings(),
        http=httpx.AsyncClient(),
    )
    username_ctx = ScanContext(
        target="ada",
        kind="username",
        options={},
        settings=get_settings(),
        http=httpx.AsyncClient(),
    )
    assert enabled(HttpScanner(), email_ctx) is False
    assert enabled(HttpScanner(), username_ctx) is False
    assert enabled(EmailScanner(), email_ctx) is True
    assert enabled(EmailScanner(), username_ctx) is False
    assert enabled(UsernameScanner(), username_ctx) is True
    assert enabled(UsernameScanner(), email_ctx) is False
