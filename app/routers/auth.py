from __future__ import annotations

from fastapi import APIRouter, Depends, status
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from ..config import get_settings
from ..db import get_db, utcnow
from ..errors import Problem
from ..metrics import metrics
from ..models import User
from ..quotas import current_usage
from ..schemas import LoginIn, RegisterIn, TokenOut, UsageOut, UserOut
from ..security import (
    create_access_token,
    get_current_user,
    hash_password,
    rate_limit_auth,
    verify_password,
)

router = APIRouter(prefix="/api/v1/auth", tags=["Authentication"])


def _token_response(user: User) -> TokenOut:
    settings = get_settings()
    token, _ = create_access_token(user.id)
    return TokenOut(
        access_token=token,
        expires_in=settings.access_token_ttl_minutes * 60,
        user=UserOut.model_validate(user),
    )


@router.post(
    "/register",
    response_model=TokenOut,
    status_code=status.HTTP_201_CREATED,
    summary="Create an account",
    dependencies=[Depends(rate_limit_auth)],
)
def register(payload: RegisterIn, db: Session = Depends(get_db)) -> TokenOut:
    settings = get_settings()
    if not settings.signup_enabled:
        raise Problem(
            status.HTTP_403_FORBIDDEN,
            "Signups are closed",
            "Ask an administrator for an invite.",
        )

    email = str(payload.email).lower()
    existing = db.scalar(select(User).where(func.lower(User.email) == email))
    if existing:
        raise Problem(
            status.HTTP_409_CONFLICT,
            "Email already registered",
            "Sign in instead, or use a different address.",
            type="https://tracepoint.dev/problems/duplicate-email",
        )

    user = User(
        email=email,
        password_hash=hash_password(payload.password),
        display_name=(payload.display_name or email.split("@")[0])[:80],
    )
    db.add(user)
    db.commit()
    db.refresh(user)
    metrics.inc("tracepoint_signups_total")
    return _token_response(user)


@router.post(
    "/login",
    response_model=TokenOut,
    summary="Exchange credentials for a bearer token",
    dependencies=[Depends(rate_limit_auth)],
)
def login(payload: LoginIn, db: Session = Depends(get_db)) -> TokenOut:
    email = str(payload.email).lower()
    user = db.scalar(select(User).where(func.lower(User.email) == email))
    if user is None or not verify_password(payload.password, user.password_hash):
        metrics.inc("tracepoint_login_failures_total")
        raise Problem(
            status.HTTP_401_UNAUTHORIZED,
            "Invalid credentials",
            "That email and password combination doesn't match an account.",
            headers={"WWW-Authenticate": "Bearer"},
            type="https://tracepoint.dev/problems/invalid-credentials",
        )
    if not user.is_active:
        raise Problem(status.HTTP_403_FORBIDDEN, "Account disabled", "Contact support.")

    user.last_login_at = utcnow()
    db.commit()
    return _token_response(user)


@router.get("/me", response_model=UserOut, summary="Current account")
def me(user: User = Depends(get_current_user)) -> UserOut:
    return UserOut.model_validate(user)


@router.get("/me/usage", response_model=UsageOut, summary="Current plan usage")
def usage(user: User = Depends(get_current_user), db: Session = Depends(get_db)) -> UsageOut:
    current = current_usage(db, user)
    return UsageOut(
        plan=current.plan,
        scans_used=current.scans_used,
        scans_limit=current.scans_limit,
        concurrency=current.concurrency,
        period_start=current.period_start.isoformat() + "Z",
        period_end=current.period_end.isoformat() + "Z",
    )
