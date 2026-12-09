from __future__ import annotations

import hmac

from fastapi import APIRouter, Depends, Form, Request, status
from fastapi.responses import RedirectResponse
from pydantic import ValidationError
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from ..config import get_settings
from ..db import get_db, utcnow
from ..errors import Problem
from ..models import SEVERITY_ORDER, ApiKey, Finding, Scan, ScanStatus, User
from ..quotas import PLAN_LABELS, PLAN_LIMITS, assert_can_create, count_active, current_usage
from ..schemas import RegisterIn, ScanOptions
from ..security import (
    CSRF_COOKIE,
    clear_session,
    hash_password,
    issue_session,
    try_auth,
    verify_password,
)
from ..targets import InvalidTarget, normalize_target
from ..templating import templates

router = APIRouter(include_in_schema=False)

SEVERITIES = ("critical", "high", "medium", "low", "info")


# --------------------------------------------------------------------- helpers
def _optional_user(request: Request, db: Session) -> User | None:
    context = try_auth(request, db)
    return context.user if context else None


def _csrf_token(request: Request) -> str:
    return getattr(request.state, "csrf_token", "") or request.cookies.get(CSRF_COOKIE, "")


def _context(request: Request, user: User | None, **extra) -> dict:
    return {
        "request": request,
        "user": user,
        "csrf_token": _csrf_token(request),
        "signup_enabled": get_settings().signup_enabled,
        **extra,
    }


def _render(request: Request, name: str, user: User | None, *, status_code: int = 200, **extra):
    return templates.TemplateResponse(
        request=request,
        name=name,
        context=_context(request, user, **extra),
        status_code=status_code,
    )


def _check_csrf(request: Request, token: str) -> None:
    cookie = _csrf_token(request)
    if not cookie or not token or not hmac.compare_digest(cookie, token):
        raise Problem(
            status.HTTP_403_FORBIDDEN,
            "CSRF check failed",
            "Refresh the page and try again.",
        )


def _login_redirect(request: Request) -> RedirectResponse:
    return RedirectResponse(
        f"/login?next={request.url.path}", status_code=status.HTTP_303_SEE_OTHER
    )


# --------------------------------------------------------------------- marketing
@router.get("/")
def landing(request: Request, db: Session = Depends(get_db)):
    user = _optional_user(request, db)
    stats = {
        "scans": int(db.scalar(select(func.count(Scan.id))) or 0),
        "findings": int(db.scalar(select(func.count(Finding.id))) or 0),
        "domains": int(db.scalar(select(func.count(func.distinct(Scan.target)))) or 0),
    }
    return _render(
        request,
        "index.html",
        user,
        active="home",
        stats=stats,
        plans=PLAN_LIMITS,
        plan_labels=PLAN_LABELS,
    )


@router.get("/docs")
def docs_page(request: Request, db: Session = Depends(get_db)):
    return _render(request, "docs.html", _optional_user(request, db), active="docs")


@router.get("/status")
def status_page(request: Request, db: Session = Depends(get_db)):
    user = _optional_user(request, db)
    database_ok = True
    try:
        db.execute(select(1))
    except Exception:
        database_ok = False

    worker = getattr(request.app.state, "worker", None)
    queue_depth = int(
        db.scalar(select(func.count(Scan.id)).where(Scan.status == ScanStatus.QUEUED)) or 0
    )
    return _render(
        request,
        "status.html",
        user,
        active="status",
        database_ok=database_ok,
        worker=worker,
        queue_depth=queue_depth,
        started_at=getattr(request.app.state, "started_at", None),
        environment=get_settings().environment,
    )


# --------------------------------------------------------------------- auth pages
@router.get("/login")
def login_page(request: Request, db: Session = Depends(get_db)):
    user = _optional_user(request, db)
    if user:
        return RedirectResponse("/app", status_code=status.HTTP_303_SEE_OTHER)
    return _render(
        request,
        "login.html",
        None,
        active="login",
        error=None,
        next=request.query_params.get("next", "/app"),
    )


@router.get("/register")
def register_page(request: Request, db: Session = Depends(get_db)):
    user = _optional_user(request, db)
    if user:
        return RedirectResponse("/app", status_code=status.HTTP_303_SEE_OTHER)
    if not get_settings().signup_enabled:
        return _render(
            request, "login.html", None, active="login", error="Signups are closed.", next="/app"
        )
    return _render(request, "register.html", None, active="register", error=None)


@router.post("/auth/login")
def login_submit(
    request: Request,
    email: str = Form(...),
    password: str = Form(...),
    csrf: str = Form(""),
    next: str = Form("/app"),
    db: Session = Depends(get_db),
):
    _check_csrf(request, csrf)
    user = db.scalar(select(User).where(func.lower(User.email) == email.strip().lower()))
    if user is None or not verify_password(password, user.password_hash) or not user.is_active:
        return _render(
            request,
            "login.html",
            None,
            status_code=status.HTTP_401_UNAUTHORIZED,
            active="login",
            error="That email and password combination doesn't match an account.",
            next=next,
        )

    from ..security import create_access_token

    token, _ = create_access_token(user.id)
    destination = next if next.startswith("/") and not next.startswith("//") else "/app"
    response = RedirectResponse(destination, status_code=status.HTTP_303_SEE_OTHER)
    issue_session(response, token)
    user.last_login_at = utcnow()
    db.commit()
    return response


@router.post("/auth/register")
def register_submit(
    request: Request,
    email: str = Form(...),
    password: str = Form(...),
    display_name: str = Form(""),
    csrf: str = Form(""),
    db: Session = Depends(get_db),
):
    _check_csrf(request, csrf)
    try:
        payload = RegisterIn(email=email, password=password, display_name=display_name or None)
    except ValidationError as exc:
        message = exc.errors()[0]["msg"]
        return _render(
            request, "register.html", None, status_code=422, active="register", error=message
        )

    exists = db.scalar(select(User).where(func.lower(User.email) == str(payload.email).lower()))
    if exists:
        return _render(
            request,
            "register.html",
            None,
            status_code=status.HTTP_409_CONFLICT,
            active="register",
            error="That email is already registered. Sign in instead.",
        )

    user = User(
        email=str(payload.email).lower(),
        password_hash=hash_password(payload.password),
        display_name=(payload.display_name or str(payload.email).split("@")[0])[:80],
    )
    db.add(user)
    db.commit()
    db.refresh(user)

    from ..security import create_access_token

    token, _ = create_access_token(user.id)
    response = RedirectResponse("/app", status_code=status.HTTP_303_SEE_OTHER)
    issue_session(response, token)
    return response


@router.post("/auth/logout")
def logout(request: Request, csrf: str = Form("")):
    _check_csrf(request, csrf)
    response = RedirectResponse("/", status_code=status.HTTP_303_SEE_OTHER)
    clear_session(response)
    return response


# --------------------------------------------------------------------- app pages
@router.get("/app")
def dashboard(request: Request, db: Session = Depends(get_db), error: str | None = None):
    user = _optional_user(request, db)
    if user is None:
        return _login_redirect(request)

    usage = current_usage(db, user)
    scans = db.scalars(
        select(Scan).where(Scan.user_id == user.id).order_by(Scan.created_at.desc()).limit(8)
    ).all()
    severity_rows = db.execute(
        select(Finding.severity, func.count(Finding.id))
        .join(Scan, Finding.scan_id == Scan.id)
        .where(Scan.user_id == user.id)
        .group_by(Finding.severity)
    ).all()
    by_severity = {row[0].value: int(row[1]) for row in severity_rows}
    avg_risk = db.scalar(
        select(func.avg(Scan.risk_score)).where(
            Scan.user_id == user.id, Scan.risk_score.isnot(None)
        )
    )
    total_scans = int(db.scalar(select(func.count(Scan.id)).where(Scan.user_id == user.id)) or 0)
    active = count_active(db, user)

    return _render(
        request,
        "dashboard.html",
        user,
        active="dashboard",
        usage=usage,
        scans=scans,
        by_severity=by_severity,
        total_findings=sum(by_severity.values()),
        total_scans=total_scans,
        active_scans=active,
        avg_risk=round(float(avg_risk), 1) if avg_risk is not None else None,
        error=error,
        severities=SEVERITIES,
    )


@router.post("/app/scans")
def create_scan_form(
    request: Request,
    target: str = Form(...),
    csrf: str = Form(""),
    include_subdomains: str | None = Form(None),
    include_whois: str | None = Form(None),
    include_exposure_checks: str | None = Form(None),
    db: Session = Depends(get_db),
):
    user = _optional_user(request, db)
    if user is None:
        return _login_redirect(request)
    _check_csrf(request, csrf)

    try:
        host, kind = normalize_target(target)
    except InvalidTarget as exc:
        return RedirectResponse(
            f"/app?error={_quote(str(exc))}", status_code=status.HTTP_303_SEE_OTHER
        )

    duplicate = db.scalar(
        select(Scan).where(
            Scan.user_id == user.id,
            Scan.target == host,
            Scan.status.in_([ScanStatus.QUEUED, ScanStatus.RUNNING]),
        )
    )
    if duplicate is not None:
        return RedirectResponse(
            f"/app?error={_quote('That target is already being scanned.')}",
            status_code=status.HTTP_303_SEE_OTHER,
        )

    try:
        usage = assert_can_create(db, user)
    except Problem as exc:
        return RedirectResponse(
            f"/app?error={_quote(str(exc.detail))}", status_code=status.HTTP_303_SEE_OTHER
        )
    if count_active(db, user) >= usage.concurrency:
        return RedirectResponse(
            f"/app?error={_quote('Wait for your running scan to finish first.')}",
            status_code=status.HTTP_303_SEE_OTHER,
        )

    options = ScanOptions(
        include_subdomains=include_subdomains == "on",
        include_whois=include_whois == "on",
        include_exposure_checks=include_exposure_checks == "on",
    )
    scan = Scan(
        user_id=user.id,
        target=host,
        kind=kind,
        status=ScanStatus.QUEUED,
        options=options.model_dump(),
    )
    db.add(scan)
    db.commit()
    db.refresh(scan)
    return RedirectResponse(f"/app/scans/{scan.id}", status_code=status.HTTP_303_SEE_OTHER)


@router.get("/app/scans/{scan_id}")
def scan_page(request: Request, scan_id: str, db: Session = Depends(get_db)):
    user = _optional_user(request, db)
    if user is None:
        return _login_redirect(request)

    scan = db.get(Scan, scan_id)
    if scan is None or scan.user_id != user.id:
        return _render(request, "not_found.html", user, status_code=404, active="dashboard")

    findings = db.scalars(select(Finding).where(Finding.scan_id == scan.id)).all()
    identity = scan.kind in {"email", "username"}
    visible = findings
    if identity:
        # Identity reports should only list confirmed matches. Infrastructure
        # notes, unclaimed handles and blocked sites stay in the export.
        visible = [
            finding
            for finding in findings
            if isinstance(finding.data, dict)
            and (finding.data.get("profiles") or finding.data.get("accounts"))
        ]
    ordered = sorted(
        visible, key=lambda item: (-SEVERITY_ORDER[item.severity], item.category, item.title)
    )

    groups: list[dict] = []
    index: dict[str, dict] = {}
    for finding in ordered:
        group = index.get(finding.category)
        if group is None:
            group = {"category": finding.category, "findings": [], "worst": finding.severity}
            index[finding.category] = group
            groups.append(group)
        group["findings"].append(finding)

    counts = {severity: 0 for severity in SEVERITIES}
    for finding in findings:
        counts[finding.severity.value] += 1

    duration = None
    if scan.started_at and scan.finished_at:
        duration = round((scan.finished_at - scan.started_at).total_seconds(), 1)

    profiles_found = 0
    sites_checked = 0
    sites_blocked = 0
    accounts: dict[str, dict] = {}
    account_sites: set[str] = set()
    for finding in findings:
        data = finding.data or {}
        profiles = data.get("profiles")
        if isinstance(profiles, list):
            profiles_found = max(profiles_found, len(profiles))
        checked = data.get("checked")
        if isinstance(checked, int):
            sites_checked = max(sites_checked, checked)
        blocked = data.get("blocked")
        if isinstance(blocked, list):
            sites_blocked = max(sites_blocked, len(blocked))
        found = data.get("accounts")
        if isinstance(found, list):
            for account in found:
                if not isinstance(account, dict) or not account.get("url"):
                    continue
                key = f"{account.get('domain', '')}:{account.get('username', '')}"
                accounts[key] = account
                if account.get("domain"):
                    account_sites.add(str(account["domain"]))

    return _render(
        request,
        "scan_detail.html",
        user,
        active="dashboard",
        scan=scan,
        groups=groups,
        counts=counts,
        duration=duration,
        total=len(visible),
        hidden_total=len(findings) - len(visible) if identity else 0,
        identity=identity,
        profiles_found=profiles_found,
        sites_checked=sites_checked,
        sites_blocked=sites_blocked,
        accounts_found=len(accounts),
        sources_found=len(account_sites),
    )


@router.post("/app/scans/{scan_id}/cancel")
def cancel_scan_form(
    request: Request, scan_id: str, csrf: str = Form(""), db: Session = Depends(get_db)
):
    user = _optional_user(request, db)
    if user is None:
        return _login_redirect(request)
    _check_csrf(request, csrf)

    scan = db.get(Scan, scan_id)
    if scan and scan.user_id == user.id and not scan.status.terminal:
        scan.cancel_requested = True
        if scan.status == ScanStatus.QUEUED:
            scan.status = ScanStatus.CANCELLED
            scan.stage = "cancelled"
            scan.finished_at = utcnow()
        db.commit()
    return RedirectResponse(f"/app/scans/{scan_id}", status_code=status.HTTP_303_SEE_OTHER)


@router.get("/app/keys")
def keys_page(request: Request, db: Session = Depends(get_db)):
    user = _optional_user(request, db)
    if user is None:
        return _login_redirect(request)

    keys = db.scalars(
        select(ApiKey).where(ApiKey.user_id == user.id).order_by(ApiKey.created_at.desc())
    ).all()
    active_keys = [key for key in keys if key.active]
    return _render(
        request,
        "keys.html",
        user,
        active="keys",
        keys=keys,
        active_count=len(active_keys),
        key_limit=PLAN_LIMITS[user.plan]["api_keys"],
        new_key=None,
    )


@router.post("/app/keys")
def create_key_form(
    request: Request,
    name: str = Form(...),
    csrf: str = Form(""),
    db: Session = Depends(get_db),
):
    from ..security import generate_api_key

    user = _optional_user(request, db)
    if user is None:
        return _login_redirect(request)
    _check_csrf(request, csrf)

    keys = db.scalars(select(ApiKey).where(ApiKey.user_id == user.id)).all()
    active = [key for key in keys if key.active]
    limit = PLAN_LIMITS[user.plan]["api_keys"]
    new_key = None
    error = None

    if len(active) >= limit:
        error = f"Your plan allows {limit} active keys. Revoke one first."
    else:
        raw, prefix, hashed = generate_api_key()
        key = ApiKey(
            user_id=user.id,
            name=name.strip()[:80] or "Untitled key",
            prefix=prefix,
            key_hash=hashed,
        )
        db.add(key)
        db.commit()
        db.refresh(key)
        keys = db.scalars(
            select(ApiKey).where(ApiKey.user_id == user.id).order_by(ApiKey.created_at.desc())
        ).all()
        active = [item for item in keys if item.active]
        new_key = raw

    return _render(
        request,
        "keys.html",
        user,
        active="keys",
        keys=keys,
        active_count=len(active),
        key_limit=limit,
        new_key=new_key,
        error=error,
    )


@router.post("/app/keys/{key_id}/revoke")
def revoke_key_form(
    request: Request, key_id: str, csrf: str = Form(""), db: Session = Depends(get_db)
):
    user = _optional_user(request, db)
    if user is None:
        return _login_redirect(request)
    _check_csrf(request, csrf)

    key = db.get(ApiKey, key_id)
    if key and key.user_id == user.id and key.revoked_at is None:
        key.revoked_at = utcnow()
        db.commit()
    return RedirectResponse("/app/keys", status_code=status.HTTP_303_SEE_OTHER)


@router.get("/{path:path}")
def not_found(request: Request, path: str, db: Session = Depends(get_db)):
    if path.startswith("api/"):
        raise Problem(status.HTTP_404_NOT_FOUND, "Not found", "No such endpoint.")
    return _render(
        request, "not_found.html", _optional_user(request, db), status_code=404, active=""
    )


def _quote(value: str) -> str:
    from urllib.parse import quote

    return quote(value)
