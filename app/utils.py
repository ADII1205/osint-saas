from __future__ import annotations

import re
from datetime import UTC, datetime


def to_iso(value: datetime | None) -> str | None:
    if value is None:
        return None
    if value.tzinfo is None:
        value = value.replace(tzinfo=UTC)
    return value.astimezone(UTC).isoformat(timespec="seconds").replace("+00:00", "Z")


def humanize(value: datetime | None, *, now: datetime | None = None) -> str:
    if value is None:
        return "—"
    if value.tzinfo is None:
        value = value.replace(tzinfo=UTC)
    now = now or datetime.now(UTC)
    delta = (now - value).total_seconds()
    if delta < 0:
        return "just now"
    for limit, unit, suffix in (
        (60, 1, "s"),
        (3600, 60, "m"),
        (86400, 3600, "h"),
        (604800, 86400, "d"),
    ):
        if delta < limit:
            return f"{int(delta // unit) or 1}{suffix} ago"
    return value.strftime("%d %b %Y")


_SLUG_RE = re.compile(r"[^a-z0-9]+")


def slugify(value: str) -> str:
    return _SLUG_RE.sub("-", value.lower()).strip("-")


def truncate(value: str, length: int = 120) -> str:
    value = value.strip()
    return value if len(value) <= length else value[: length - 1] + "…"


def mask(value: str, visible: int = 6) -> str:
    if len(value) <= visible:
        return value
    return value[:visible] + "•" * min(12, len(value) - visible)
