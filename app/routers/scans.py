from __future__ import annotations

import asyncio
import json
from typing import Literal

from fastapi import APIRouter, Depends, Query, Request, Response, status
from fastapi.responses import JSONResponse, PlainTextResponse, StreamingResponse
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from ..db import SessionLocal, get_db, utcnow
from ..errors import Problem
from ..metrics import metrics
from ..models import SEVERITY_ORDER, Finding, Scan, ScanStatus, User
from ..quotas import assert_can_create, count_active
from ..reporting import render_markdown
from ..schemas import FindingOut, ScanCreateIn, ScanDetailOut, ScanOut, ScanPageOut
from ..security import AuthContext, require_csrf
from ..targets import InvalidTarget, normalize_target

router = APIRouter(prefix="/api/v1/scans", tags=["Scans"])


def _owned(db: Session, user: User, scan_id: str) -> Scan:
    scan = db.get(Scan, scan_id)
    if scan is None or scan.user_id != user.id:
        raise Problem(
            status.HTTP_404_NOT_FOUND,
            "Scan not found",
            "That scan doesn't exist, or it belongs to another account.",
        )
    return scan


def _sorted_findings(findings: list[Finding]) -> list[Finding]:
    return sorted(
        findings,
        key=lambda item: (-SEVERITY_ORDER[item.severity], item.category, item.title),
    )


@router.post(
    "",
    response_model=ScanOut,
    status_code=status.HTTP_202_ACCEPTED,
    summary="Start a scan",
    responses={
        429: {"description": "Quota or concurrency limit"},
        422: {"description": "Bad target"},
    },
)
def create_scan(
    payload: ScanCreateIn,
    response: Response,
    auth: AuthContext = Depends(require_csrf),
    db: Session = Depends(get_db),
) -> ScanOut:
    user = auth.user
    try:
        target, kind = normalize_target(payload.target)
    except InvalidTarget as exc:
        raise Problem(
            status.HTTP_422_UNPROCESSABLE_ENTITY,
            "Invalid target",
            str(exc),
            type="https://tracepoint.dev/problems/invalid-target",
            extra={"errors": [{"field": "target", "message": str(exc)}]},
        ) from exc

    duplicate = db.scalar(
        select(Scan).where(
            Scan.user_id == user.id,
            Scan.target == target,
            Scan.status.in_([ScanStatus.QUEUED, ScanStatus.RUNNING]),
        )
    )
    if duplicate is not None:
        raise Problem(
            status.HTTP_409_CONFLICT,
            "Scan already in progress",
            f"{target} is already being scanned. Wait for scan {duplicate.id} to finish.",
            type="https://tracepoint.dev/problems/duplicate-scan",
        )

    usage = assert_can_create(db, user)
    if count_active(db, user) >= usage.concurrency:
        raise Problem(
            status.HTTP_429_TOO_MANY_REQUESTS,
            "Concurrency limit reached",
            f"Your plan runs {usage.concurrency} scan(s) at a time. "
            "Wait for the current one to finish.",
            type="https://tracepoint.dev/problems/concurrency",
        )

    scan = Scan(
        user_id=user.id,
        target=target,
        kind=kind,
        status=ScanStatus.QUEUED,
        options=payload.options.model_dump(),
    )
    db.add(scan)
    db.commit()
    db.refresh(scan)

    metrics.inc("tracepoint_scans_created_total")
    response.headers["Location"] = f"/api/v1/scans/{scan.id}"
    return ScanOut.model_validate(scan)


@router.get("", response_model=ScanPageOut, summary="List scans")
def list_scans(
    db: Session = Depends(get_db),
    auth: AuthContext = Depends(require_csrf),
    limit: int = Query(20, ge=1, le=100),
    offset: int = Query(0, ge=0, le=5000),
    state: Literal["queued", "running", "succeeded", "failed", "cancelled"] | None = Query(
        None, alias="status"
    ),
    search: str | None = Query(None, max_length=255),
) -> ScanPageOut:
    filters = [Scan.user_id == auth.user.id]
    if state:
        filters.append(Scan.status == ScanStatus(state))
    if search:
        filters.append(Scan.target.like(f"%{search.lower()}%"))

    total = db.scalar(select(func.count(Scan.id)).where(*filters)) or 0
    scans = db.scalars(
        select(Scan).where(*filters).order_by(Scan.created_at.desc()).limit(limit).offset(offset)
    ).all()
    return ScanPageOut(
        items=[ScanOut.model_validate(scan) for scan in scans],
        total=int(total),
        limit=limit,
        offset=offset,
    )


@router.get("/{scan_id}", response_model=ScanDetailOut, summary="Scan detail with findings")
def get_scan(
    scan_id: str,
    db: Session = Depends(get_db),
    auth: AuthContext = Depends(require_csrf),
) -> ScanDetailOut:
    scan = _owned(db, auth.user, scan_id)
    findings = _sorted_findings(db.scalars(select(Finding).where(Finding.scan_id == scan.id)).all())
    payload = ScanDetailOut.model_validate(scan)
    payload.findings = [FindingOut.model_validate(item) for item in findings]
    return payload


@router.get("/{scan_id}/findings", response_model=list[FindingOut], summary="Findings only")
def get_findings(
    scan_id: str,
    db: Session = Depends(get_db),
    auth: AuthContext = Depends(require_csrf),
) -> list[FindingOut]:
    scan = _owned(db, auth.user, scan_id)
    findings = _sorted_findings(db.scalars(select(Finding).where(Finding.scan_id == scan.id)).all())
    return [FindingOut.model_validate(item) for item in findings]


@router.post("/{scan_id}/cancel", response_model=ScanOut, summary="Cancel a scan")
def cancel_scan(
    scan_id: str,
    db: Session = Depends(get_db),
    auth: AuthContext = Depends(require_csrf),
) -> ScanOut:
    scan = _owned(db, auth.user, scan_id)
    if scan.status.terminal:
        raise Problem(status.HTTP_409_CONFLICT, "Scan already finished", "Nothing to cancel.")

    scan.cancel_requested = True
    if scan.status == ScanStatus.QUEUED:
        scan.status = ScanStatus.CANCELLED
        scan.stage = "cancelled"
        scan.finished_at = utcnow()
    db.commit()
    db.refresh(scan)
    return ScanOut.model_validate(scan)


@router.delete("/{scan_id}", status_code=status.HTTP_204_NO_CONTENT, summary="Delete a scan")
def delete_scan(
    scan_id: str,
    db: Session = Depends(get_db),
    auth: AuthContext = Depends(require_csrf),
) -> None:
    scan = _owned(db, auth.user, scan_id)
    db.delete(scan)
    db.commit()


@router.get("/{scan_id}/report", summary="Export the report")
def export_report(
    scan_id: str,
    format: Literal["md", "json"] = Query("md"),
    db: Session = Depends(get_db),
    auth: AuthContext = Depends(require_csrf),
):
    scan = _owned(db, auth.user, scan_id)
    findings = _sorted_findings(db.scalars(select(Finding).where(Finding.scan_id == scan.id)).all())

    if format == "json":
        return JSONResponse(
            ScanDetailOut(
                **ScanOut.model_validate(scan).model_dump(),
                findings=[FindingOut.model_validate(item) for item in findings],
            ).model_dump(mode="json")
        )

    markdown = render_markdown(scan, findings)
    return PlainTextResponse(
        markdown,
        media_type="text/markdown; charset=utf-8",
        headers={"Content-Disposition": f'attachment; filename="tracepoint-{scan.target}.md"'},
    )


@router.get("/{scan_id}/events", summary="Live progress (server-sent events)")
async def stream_events(
    scan_id: str,
    request: Request,
    db: Session = Depends(get_db),
    auth: AuthContext = Depends(require_csrf),
) -> StreamingResponse:
    _owned(db, auth.user, scan_id)

    async def generator():
        last_payload: str | None = None
        yield "retry: 3000\n\n"
        while True:
            if await request.is_disconnected():
                break
            with SessionLocal() as session:
                scan = session.get(Scan, scan_id)
                if scan is None:
                    break
                payload = {
                    "id": scan.id,
                    "status": scan.status.value,
                    "stage": scan.stage,
                    "progress": scan.progress,
                    "findings": scan.findings_count,
                    "risk_score": scan.risk_score,
                    "grade": scan.grade,
                    "error": scan.error,
                }
            data = json.dumps(payload)
            if data != last_payload:
                yield f"event: progress\ndata: {data}\n\n"
                last_payload = data
            if payload["status"] in ("succeeded", "failed", "cancelled"):
                yield f"event: done\ndata: {data}\n\n"
                break
            yield ": keep-alive\n\n"
            await asyncio.sleep(0.8)

    return StreamingResponse(
        generator(),
        media_type="text/event-stream",
        headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"},
    )
