from __future__ import annotations

import asyncio
import logging
import time
from collections.abc import Iterable

import httpx
from sqlalchemy import func, select

from ..config import get_settings
from ..db import SessionLocal, utcnow
from ..metrics import metrics
from ..models import SEVERITY_WEIGHT, Finding, Scan, ScanStatus
from ..scanners import FindingDraft, ScanContext, Scanner, default_scanners, draft, enabled
from ..scanners.base import ScannerError
from ..targets import InvalidTarget, assert_public_target, target_host

log = logging.getLogger(__name__)

MAX_ERROR_LENGTH = 500


def _update(scan_id: str, **fields) -> bool:
    with SessionLocal() as db:
        scan = db.get(Scan, scan_id)
        if scan is None:
            return False
        for key, value in fields.items():
            setattr(scan, key, value)
        db.commit()
        return True


def _cancel_requested(scan_id: str) -> bool:
    with SessionLocal() as db:
        scan = db.get(Scan, scan_id)
        if scan is None:
            return True
        return bool(scan.cancel_requested) or scan.status == ScanStatus.CANCELLED


def _persist(scan_id: str, findings: Iterable[FindingDraft], limit: int) -> int:
    if limit <= 0:
        return 0
    with SessionLocal() as db:
        stored = 0
        for item in findings:
            if stored >= limit:
                break
            db.add(
                Finding(
                    scan_id=scan_id,
                    category=item.category,
                    severity=item.severity,
                    title=item.title,
                    detail=item.detail,
                    data=item.data,
                )
            )
            stored += 1
        db.commit()
        return stored


def _count(scan_id: str) -> int:
    with SessionLocal() as db:
        return int(db.scalar(select(func.count(Finding.id)).where(Finding.scan_id == scan_id)) or 0)


def risk_score(scan_id: str) -> int:
    """Weighted posture score: worst finding per category, small volume penalty."""
    with SessionLocal() as db:
        rows = db.execute(
            select(Finding.category, Finding.severity, func.count(Finding.id))
            .where(Finding.scan_id == scan_id)
            .group_by(Finding.category, Finding.severity)
        ).all()

    by_category: dict[str, list[tuple[object, int]]] = {}
    for category, severity, count in rows:
        by_category.setdefault(category, []).append((severity, int(count)))

    score = 0.0
    for items in by_category.values():
        worst = max(SEVERITY_WEIGHT[severity] for severity, _ in items)
        volume = sum(count for _, count in items)
        score += worst + min(5, max(0, volume - 1))
    return min(100, round(score))


async def execute_scan(scan_id: str, scanners: list[Scanner] | None = None) -> None:
    """Run one scan end-to-end. Safe to call concurrently."""
    settings = get_settings()
    with SessionLocal() as db:
        scan = db.get(Scan, scan_id)
        if scan is None or scan.status.terminal:
            return
        target, kind, options = scan.target, scan.kind, dict(scan.options or {})
        scan.status = ScanStatus.RUNNING
        scan.started_at = scan.started_at or utcnow()
        scan.stage = "starting"
        db.commit()

    started = time.perf_counter()
    metrics.inc("tracepoint_scans_started_total")
    log.info("scan %s started for %s", scan_id, target)

    try:
        if kind in {"domain", "ip", "email"}:
            await assert_public_target(target_host(target, kind))

        async with httpx.AsyncClient(
            timeout=httpx.Timeout(settings.http_timeout_seconds),
            headers={"User-Agent": settings.user_agent, "Accept": "*/*"},
            follow_redirects=True,
            verify=True,
        ) as client:
            ctx = ScanContext(
                target=target, kind=kind, options=options, settings=settings, http=client
            )
            candidates = [item for item in (scanners or default_scanners()) if enabled(item, ctx)]
            total_weight = sum(item.weight for item in candidates) or 1
            completed = 0
            stored = 0
            scan_budget = (
                settings.username_scan_seconds
                if kind == "username"
                else settings.scan_timeout_seconds
            )
            deadline = time.monotonic() + scan_budget

            for scanner in candidates:
                if _cancel_requested(scan_id):
                    _update(
                        scan_id,
                        status=ScanStatus.CANCELLED,
                        stage="cancelled",
                        finished_at=utcnow(),
                        findings_count=_count(scan_id),
                    )
                    metrics.inc("tracepoint_scans_finished_total", {"status": "cancelled"})
                    return

                _update(
                    scan_id,
                    stage=scanner.label,
                    progress=round(completed / total_weight * 100),
                )

                remaining = deadline - time.monotonic()
                if remaining <= 0.5:
                    stored += _persist(
                        scan_id,
                        [
                            draft(
                                scanner.category,
                                "info",
                                "Scan time budget exhausted",
                                "Stopped before this scanner ran; the report contains "
                                "everything gathered so far.",
                            )
                        ],
                        settings.max_findings_per_scan - stored,
                    )
                    break

                try:
                    base_progress = completed / total_weight * 100
                    span = scanner.weight / total_weight * 100

                    def on_progress(
                        done: int,
                        total: int,
                        *,
                        _base=base_progress,
                        _span=span,
                        _label=scanner.label,
                    ) -> None:
                        _update(
                            scan_id,
                            stage=f"{_label} {done}/{total}",
                            progress=min(99, round(_base + _span * done / max(1, total))),
                        )

                    ctx.on_progress = on_progress
                    timeout_budget = min(
                        scanner.timeout_seconds or settings.scanner_timeout_seconds, remaining
                    )
                    found = await asyncio.wait_for(scanner.run(ctx), timeout=timeout_budget)
                except TimeoutError:
                    found = [
                        draft(
                            scanner.category,
                            "info",
                            f"{scanner.label} timed out",
                            f"Gave up after {timeout_budget:.0f}s.",
                        )
                    ]
                    metrics.inc("tracepoint_scanner_failures_total", {"scanner": scanner.key})
                except ScannerError as exc:
                    found = [
                        draft(
                            scanner.category,
                            "info",
                            f"{scanner.label} unavailable",
                            str(exc)[:MAX_ERROR_LENGTH],
                        )
                    ]
                    metrics.inc("tracepoint_scanner_failures_total", {"scanner": scanner.key})
                except Exception as exc:
                    log.exception("scanner %s crashed on %s", scanner.key, target)
                    found = [
                        draft(
                            scanner.category,
                            "info",
                            f"{scanner.label} failed",
                            "The scanner hit an unexpected error; the rest of the scan continued.",
                        )
                    ]
                    metrics.inc("tracepoint_scanner_failures_total", {"scanner": scanner.key})
                    log.debug("scanner crash detail: %s", exc)

                budget = settings.max_findings_per_scan - stored
                stored += _persist(scan_id, found, budget)
                completed += scanner.weight
                _update(
                    scan_id,
                    progress=round(completed / total_weight * 100),
                    findings_count=stored,
                )

        _update(
            scan_id,
            status=ScanStatus.SUCCEEDED,
            stage="complete",
            progress=100,
            risk_score=risk_score(scan_id),
            findings_count=_count(scan_id),
            finished_at=utcnow(),
        )
        metrics.inc("tracepoint_scans_finished_total", {"status": "succeeded"})
        metrics.observe("tracepoint_scan_duration_seconds", time.perf_counter() - started)
        log.info("scan %s finished in %.1fs", scan_id, time.perf_counter() - started)

    except InvalidTarget as exc:
        _update(
            scan_id,
            status=ScanStatus.FAILED,
            stage="blocked",
            error=str(exc)[:MAX_ERROR_LENGTH],
            finished_at=utcnow(),
        )
        metrics.inc("tracepoint_scans_finished_total", {"status": "failed"})
    except asyncio.CancelledError:
        _update(
            scan_id,
            status=ScanStatus.CANCELLED,
            stage="cancelled",
            finished_at=utcnow(),
        )
        raise
    except Exception as exc:
        log.exception("scan %s failed", scan_id)
        _update(
            scan_id,
            status=ScanStatus.FAILED,
            stage="error",
            error=f"{exc.__class__.__name__}: {exc}"[:MAX_ERROR_LENGTH],
            finished_at=utcnow(),
        )
        metrics.inc("tracepoint_scans_finished_total", {"status": "failed"})
