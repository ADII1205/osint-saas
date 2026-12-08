from __future__ import annotations

import base64
import hashlib
import hmac
import secrets
import time
from collections import defaultdict, deque
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Literal

import jwt
from fastapi import Depends, Request, Response, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from .config import get_settings
from .db import get_db, utcnow
from .errors import Problem
from .models import ApiKey, User

ALGORITHM = "HS256"
ISSUER = "tracepoint"
API_KEY_PREFIX = "tp_live_"
SESSION_COOKIE = "tp_session"
CSRF_COOKIE = "tp_csrf"

_SCRYPT_N = 2**14
_SCRYPT_R = 8
_SCRYPT_P = 1


# ------------------------------------------------------------------ passwords
def _b64(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).decode().rstrip("=")


def _unb64(value: str) -> bytes:
    return base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))


def hash_password(password: str) -> str:
    salt = secrets.token_bytes(16)
    derived = hashlib.scrypt(
        password.encode("utf-8"), salt=salt, n=_SCRYPT_N, r=_SCRYPT_R, p=_SCRYPT_P, dklen=32
    )
    return f"scrypt${_SCRYPT_N}${_SCRYPT_R}${_SCRYPT_P}${_b64(salt)}${_b64(derived)}"


def verify_password(password: str, encoded: str) -> bool:
    try:
        scheme, n, r, p, salt, digest = encoded.split("$")
        if scheme != "scrypt":
            return False
        derived = hashlib.scrypt(
            password.encode("utf-8"),
            salt=_unb64(salt),
            n=int(n),
            r=int(r),
            p=int(p),
            dklen=32,
        )
    except (ValueError, TypeError):
        return False
    return hmac.compare_digest(derived, _unb64(digest))


# ------------------------------------------------------------------ tokens
def create_access_token(user_id: str) -> tuple[str, datetime]:
    settings = get_settings()
    expires_at = datetime.now(UTC) + timedelta(minutes=settings.access_token_ttl_minutes)
    payload = {
        "sub": user_id,
        "iss": ISSUER,
        "iat": int(time.time()),
        "exp": expires_at,
        "jti": secrets.token_hex(8),
    }
    token = jwt.encode(payload, settings.secret_key, algorithm=ALGORITHM)
    return token, expires_at


def decode_access_token(token: str) -> str | None:
    settings = get_settings()
    try:
        payload = jwt.decode(
            token,
            settings.secret_key,
            algorithms=[ALGORITHM],
            issuer=ISSUER,
            options={"require": ["exp", "sub"]},
        )
    except jwt.PyJWTError:
        return None
    subject = payload.get("sub")
    return subject if isinstance(subject, str) else None


# ------------------------------------------------------------------ api keys
def generate_api_key() -> tuple[str, str, str]:
    """Returns (full_key, prefix, sha256_hash). The full key is shown once."""
    raw = API_KEY_PREFIX + secrets.token_urlsafe(32)
    return raw, raw[:16], hash_api_key(raw)


def hash_api_key(raw: str) -> str:
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


# ------------------------------------------------------------------ auth context
@dataclass(slots=True)
class AuthContext:
    user: User
    via: Literal["jwt", "api_key", "cookie"]
    api_key: ApiKey | None = None


def _load_user(db: Session, user_id: str) -> User | None:
    return db.get(User, user_id)


def _from_api_key(db: Session, raw_key: str) -> AuthContext | None:
    key = db.scalar(select(ApiKey).where(ApiKey.key_hash == hash_api_key(raw_key)))
    if key is None or not key.active:
        return None
    user = key.user
    if not user.is_active:
        return None
    now = utcnow()
    if key.last_used_at is None or (now - key.last_used_at).total_seconds() > 60:
        key.last_used_at = now
        db.commit()
    return AuthContext(user=user, via="api_key", api_key=key)


def try_auth(request: Request, db: Session) -> AuthContext | None:
    """Best-effort authentication; returns None instead of raising."""
    header = request.headers.get("authorization", "")
    if header.lower().startswith("bearer "):
        user_id = decode_access_token(header[7:].strip())
        if user_id:
            user = _load_user(db, user_id)
            if user and user.is_active:
                return AuthContext(user=user, via="jwt")

    api_key = request.headers.get("x-api-key")
    if api_key:
        context = _from_api_key(db, api_key.strip())
        if context:
            return context

    cookie = request.cookies.get(SESSION_COOKIE)
    if cookie:
        user_id = decode_access_token(cookie)
        if user_id:
            user = _load_user(db, user_id)
            if user and user.is_active:
                return AuthContext(user=user, via="cookie")

    return None


def get_auth(request: Request, db: Session = Depends(get_db)) -> AuthContext:
    context = try_auth(request, db)
    if context is not None:
        return context

    raise Problem(
        status.HTTP_401_UNAUTHORIZED,
        "Not authenticated",
        "Provide a bearer token, an X-API-Key header, or sign in.",
        headers={"WWW-Authenticate": "Bearer"},
        type="https://tracepoint.dev/problems/unauthenticated",
    )


def get_current_user(auth: AuthContext = Depends(get_auth)) -> User:
    return auth.user


def require_csrf(request: Request, auth: AuthContext = Depends(get_auth)) -> AuthContext:
    """Cookie-authenticated mutations must echo the CSRF token.

    Bearer tokens and API keys are not ambient credentials, so they are exempt.
    """
    if auth.via == "cookie" and request.method not in ("GET", "HEAD", "OPTIONS"):
        sent = request.headers.get("x-csrf-token", "")
        expected = request.cookies.get(CSRF_COOKIE, "")
        if not sent or not expected or not hmac.compare_digest(sent, expected):
            raise Problem(
                status.HTTP_403_FORBIDDEN,
                "CSRF check failed",
                "Refresh the page and try again.",
                type="https://tracepoint.dev/problems/csrf",
            )
    return auth


# ------------------------------------------------------------------ cookies
def issue_session(response: Response, token: str) -> str:
    settings = get_settings()
    csrf_token = secrets.token_urlsafe(24)
    max_age = settings.access_token_ttl_minutes * 60
    response.set_cookie(
        SESSION_COOKIE,
        token,
        max_age=max_age,
        httponly=True,
        samesite="lax",
        secure=settings.cookie_secure,
        path="/",
    )
    response.set_cookie(
        CSRF_COOKIE,
        csrf_token,
        max_age=max_age,
        httponly=False,
        samesite="lax",
        secure=settings.cookie_secure,
        path="/",
    )
    return csrf_token


def clear_session(response: Response) -> None:
    response.delete_cookie(SESSION_COOKIE, path="/")
    response.delete_cookie(CSRF_COOKIE, path="/")


# ------------------------------------------------------------------ rate limiting
class SlidingWindowLimiter:
    """Tiny in-process limiter for auth endpoints.

    Single-node only by design; a multi-node deploy swaps this for Redis.
    """

    def __init__(self) -> None:
        self._hits: dict[str, deque[float]] = defaultdict(deque)

    def allow(self, key: str, limit: int, window_seconds: float) -> tuple[bool, float]:
        now = time.monotonic()
        hits = self._hits[key]
        while hits and now - hits[0] > window_seconds:
            hits.popleft()
        if len(hits) >= limit:
            return False, window_seconds - (now - hits[0])
        hits.append(now)
        return True, 0.0


auth_limiter = SlidingWindowLimiter()


def rate_limit_auth(request: Request) -> None:
    client = request.client.host if request.client else "unknown"
    allowed, retry_after = auth_limiter.allow(f"auth:{client}", limit=12, window_seconds=60)
    if not allowed:
        raise Problem(
            status.HTTP_429_TOO_MANY_REQUESTS,
            "Too many attempts",
            "Slow down and try again in a few moments.",
            headers={"Retry-After": str(max(1, int(retry_after)))},
            type="https://tracepoint.dev/problems/rate-limited",
        )
