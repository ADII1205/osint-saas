from __future__ import annotations

from fastapi import APIRouter, Depends, Request
from fastapi.responses import JSONResponse, PlainTextResponse
from sqlalchemy import text
from sqlalchemy.orm import Session

from .. import __version__
from ..config import get_settings
from ..db import get_db
from ..metrics import metrics
from ..quotas import PLAN_LIMITS
from ..scanners import default_scanners

router = APIRouter(tags=["System"])


@router.get("/healthz", summary="Liveness and dependency status")
def healthz(request: Request, db: Session = Depends(get_db)) -> JSONResponse:
    settings = get_settings()
    database = "ok"
    try:
        db.execute(text("SELECT 1"))
    except Exception:
        database = "degraded"

    worker = getattr(request.app.state, "worker", None)
    if worker is None:
        worker_state = "disabled"
    elif worker.running:
        worker_state = "running"
    else:
        worker_state = "stopped"

    healthy = database == "ok" and worker_state in ("running", "disabled")
    return JSONResponse(
        {
            "status": "ok" if healthy else "degraded",
            "version": __version__,
            "database": database,
            "worker": worker_state,
            "environment": settings.environment,
            "time": __import__("datetime").datetime.utcnow().isoformat() + "Z",
        },
        status_code=200 if healthy else 503,
    )


@router.get("/metrics", summary="Prometheus metrics")
def prometheus_metrics() -> PlainTextResponse:
    return PlainTextResponse(metrics.render(), media_type="text/plain; version=0.0.4")


@router.get("/api/v1/meta", summary="Product metadata and limits")
def meta() -> dict:
    settings = get_settings()
    return {
        "name": settings.app_name,
        "version": __version__,
        "environment": settings.environment,
        "signup_enabled": settings.signup_enabled,
        "plans": {plan.value: limits for plan, limits in PLAN_LIMITS.items()},
        "scanners": [scanner.key for scanner in default_scanners()],
    }
