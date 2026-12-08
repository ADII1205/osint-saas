from __future__ import annotations

import uuid

import pytest
from app.config import get_settings
from app.db import SessionLocal
from app.models import Finding, Scan, ScanStatus, User
from app.scanners.base import Scanner, ScannerError, draft
from app.services import orchestrator
from app.targets import InvalidTarget
from sqlalchemy import select


def make_scan(target: str = "example.com", kind: str = "domain", cancel: bool = False) -> str:
    with SessionLocal() as db:
        user = User(
            email=f"u{uuid.uuid4().hex[:8]}@example.com", password_hash="x", display_name="T"
        )
        db.add(user)
        db.commit()
        db.refresh(user)
        scan = Scan(user_id=user.id, target=target, kind=kind, options={}, cancel_requested=cancel)
        db.add(scan)
        db.commit()
        db.refresh(scan)
        return scan.id


def load(scan_id: str) -> tuple[Scan, list[Finding]]:
    with SessionLocal() as db:
        scan = db.get(Scan, scan_id)
        findings = db.scalars(select(Finding).where(Finding.scan_id == scan_id)).all()
        db.expunge_all()
        return scan, findings


@pytest.fixture(autouse=True)
def no_network(monkeypatch):
    async def allow(_host: str) -> None:
        return None

    monkeypatch.setattr(orchestrator, "assert_public_target", allow)


class DnsFake(Scanner):
    key = "dns"
    label = "DNS"
    category = "dns"
    weight = 10
    requires_domain = False

    async def run(self, ctx):
        return [draft("dns", "info", "Resolved", "ok", records={"A": ["93.184.216.34"]})]


class HttpFake(Scanner):
    key = "http"
    label = "HTTP"
    category = "http"
    weight = 20
    requires_domain = False

    async def run(self, ctx):
        return [
            draft("http", "critical", "Exposed .git directory", "bad", path="/.git/config"),
            draft("http", "low", "Missing HSTS", ""),
        ]


class BoomFake(Scanner):
    key = "boom"
    label = "Boom"
    category = "boom"
    weight = 10
    requires_domain = False

    async def run(self, ctx):
        raise ScannerError("registry unreachable")


class SlowFake(Scanner):
    key = "slow"
    label = "Slow"
    category = "slow"
    weight = 10
    requires_domain = False

    async def run(self, ctx):
        import asyncio

        await asyncio.sleep(0.5)
        return []


async def test_scan_completes_and_scores():
    scan_id = make_scan()
    await orchestrator.execute_scan(scan_id, scanners=[DnsFake(), HttpFake()])

    scan, findings = load(scan_id)
    assert scan.status is ScanStatus.SUCCEEDED
    assert scan.progress == 100
    assert scan.stage == "complete"
    assert scan.started_at and scan.finished_at
    assert scan.risk_score is not None and scan.risk_score > 0
    assert scan.grade in set("ABCDEF")
    assert len(findings) == 3
    assert scan.findings_count == 3


async def test_scanner_failure_is_recorded_not_fatal():
    scan_id = make_scan()
    await orchestrator.execute_scan(scan_id, scanners=[DnsFake(), BoomFake()])

    scan, findings = load(scan_id)
    assert scan.status is ScanStatus.SUCCEEDED
    titles = {finding.title for finding in findings}
    assert "Boom unavailable" in titles


async def test_scanner_timeout_is_recorded(monkeypatch):
    monkeypatch.setattr(get_settings(), "scanner_timeout_seconds", 0.05)
    scan_id = make_scan()
    await orchestrator.execute_scan(scan_id, scanners=[SlowFake()])

    scan, findings = load(scan_id)
    assert scan.status is ScanStatus.SUCCEEDED
    assert any("timed out" in finding.title for finding in findings)


async def test_cancelled_before_start():
    scan_id = make_scan(cancel=True)
    await orchestrator.execute_scan(scan_id, scanners=[DnsFake()])

    scan, findings = load(scan_id)
    assert scan.status is ScanStatus.CANCELLED
    assert findings == []


async def test_invalid_target_fails_scan(monkeypatch):
    async def block(_host: str) -> None:
        raise InvalidTarget("That host resolves to a private or reserved address.")

    monkeypatch.setattr(orchestrator, "assert_public_target", block)
    scan_id = make_scan()
    await orchestrator.execute_scan(scan_id, scanners=[DnsFake()])

    scan, _ = load(scan_id)
    assert scan.status is ScanStatus.FAILED
    assert "private" in (scan.error or "")


async def test_findings_are_capped(monkeypatch):
    monkeypatch.setattr(get_settings(), "max_findings_per_scan", 1)
    scan_id = make_scan()
    await orchestrator.execute_scan(scan_id, scanners=[DnsFake(), HttpFake()])

    scan, findings = load(scan_id)
    assert scan.status is ScanStatus.SUCCEEDED
    assert len(findings) == 1
    assert scan.findings_count == 1


def test_risk_score_is_bounded():
    scan_id = make_scan()
    with SessionLocal() as db:
        for severity in ("critical", "critical", "high"):
            db.add(
                Finding(
                    scan_id=scan_id,
                    category="tls",
                    severity=severity,
                    title="x",
                    detail="",
                    data={},
                )
            )
        db.commit()
    assert 0 <= orchestrator.risk_score(scan_id) <= 100
