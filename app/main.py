from __future__ import annotations

import logging
import secrets
import time
from contextlib import asynccontextmanager

from fastapi import FastAPI, Request
from fastapi.middleware.gzip import GZipMiddleware
from fastapi.staticfiles import StaticFiles

from . import __version__
from .config import get_settings
from .db import init_db
from .errors import register_error_handlers
from .metrics import metrics
from .routers import auth, keys, scans, system, ui
from .security import CSRF_COOKIE
from .services.worker import ScanWorker
from .templating import STATIC_DIR

CSP = (
    "default-src 'self'; "
    "img-src 'self' data: https://avatars.githubusercontent.com https://secure.gravatar.com "
    "https://www.gravatar.com; "
    "style-src 'self' 'unsafe-inline'; "
    "script-src 'self'; "
    "connect-src 'self'; "
    "font-src 'self'; "
    "frame-ancestors 'none'; "
    "base-uri 'self'; "
    "form-action 'self'"
)


def configure_logging() -> None:
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s %(levelname)-7s %(name)s | %(message)s",
        datefmt="%H:%M:%S",
    )
    logging.getLogger("httpx").setLevel(logging.WARNING)
    logging.getLogger("uvicorn.access").setLevel(logging.WARNING)


@asynccontextmanager
async def lifespan(app: FastAPI):
    settings = get_settings()
    init_db()
    worker: ScanWorker | None = None
    if settings.worker_enabled:
        worker = ScanWorker()
        await worker.start()
    app.state.worker = worker
    try:
        yield
    finally:
        if worker is not None:
            await worker.stop()


def create_app() -> FastAPI:
    settings = get_settings()
    configure_logging()

    app = FastAPI(
        title=f"{settings.app_name} API",
        version=__version__,
        description=(
            "Passive OSINT reconnaissance for domains you own. "
            "Create a scan, watch it stream, export the report."
        ),
        docs_url="/api/docs",
        redoc_url=None,
        openapi_url="/api/openapi.json",
        lifespan=lifespan,
        contact={"name": "Tracepoint", "url": "https://github.com/ADII1205/osint-saas"},
        license_info={"name": "MIT"},
    )
    app.add_middleware(GZipMiddleware, minimum_size=900)
    app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")

    @app.middleware("http")
    async def request_context(request: Request, call_next):
        request_id = request.headers.get("x-request-id") or secrets.token_hex(8)
        started = time.perf_counter()

        # The CSRF token must exist before the page renders, otherwise the hidden
        # form field is empty on a first visit. Resolve it here and issue it on
        # the way out.
        csrf_token = request.cookies.get(CSRF_COOKIE)
        issue_csrf = False
        if request.method == "GET" and not request.url.path.startswith("/static"):
            if not csrf_token:
                csrf_token = secrets.token_urlsafe(24)
                issue_csrf = True
            request.state.csrf_token = csrf_token

        response = await call_next(request)
        elapsed = time.perf_counter() - started

        route = request.scope.get("route")
        route_path = getattr(route, "path", "unmatched")
        metrics.inc(
            "tracepoint_http_requests_total",
            {"method": request.method, "route": route_path, "status": str(response.status_code)},
        )
        metrics.observe("tracepoint_http_request_duration_seconds", elapsed, {"route": route_path})

        response.headers["x-request-id"] = request_id
        response.headers["x-response-time"] = f"{elapsed * 1000:.1f}ms"
        response.headers.setdefault("x-content-type-options", "nosniff")
        response.headers.setdefault("referrer-policy", "strict-origin-when-cross-origin")
        if not request.url.path.startswith("/api") and response.headers.get(
            "content-type", ""
        ).startswith("text/html"):
            response.headers.setdefault("content-security-policy", CSP)
            response.headers.setdefault("x-frame-options", "DENY")

        if issue_csrf:
            response.set_cookie(
                CSRF_COOKIE,
                csrf_token,
                max_age=settings.access_token_ttl_minutes * 60,
                httponly=False,
                samesite="lax",
                secure=settings.cookie_secure,
                path="/",
            )
        return response

    register_error_handlers(app)

    app.include_router(system.router)
    app.include_router(auth.router)
    app.include_router(scans.router)
    app.include_router(keys.router)
    app.include_router(ui.router)
    return app


app = create_app()
