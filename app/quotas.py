from __future__ import annotations

from calendar import monthrange
from dataclasses import dataclass
from datetime import UTC, datetime

from fastapi import status
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from .errors import Problem
from .models import Plan, Scan, ScanStatus, User

PLAN_LIMITS: dict[Plan, dict[str, int]] = {
    Plan.FREE: {"scans_per_month": 25, "concurrency": 1, "api_keys": 2},
    Plan.PRO: {"scans_per_month": 300, "concurrency": 4, "api_keys": 10},
    Plan.TEAM: {"scans_per_month": 2000, "concurrency": 10, "api_keys": 50},
}

PLAN_LABELS = {Plan.FREE: "Free", Plan.PRO: "Pro", Plan.TEAM: "Team"}


@dataclass(slots=True)
class Usage:
    plan: Plan
    scans_used: int
    scans_limit: int
    concurrency: int
    period_start: datetime
    period_end: datetime

    @property
    def remaining(self) -> int:
        return max(0, self.scans_limit - self.scans_used)


def month_bounds(now: datetime | None = None) -> tuple[datetime, datetime]:
    now = now or datetime.now(UTC).replace(tzinfo=None)
    start = now.replace(day=1, hour=0, minute=0, second=0, microsecond=0)
    end = start.replace(day=monthrange(start.year, start.month)[1], hour=23, minute=59, second=59)
    return start, end


def current_usage(db: Session, user: User) -> Usage:
    start, end = month_bounds()
    used = db.scalar(
        select(func.count(Scan.id)).where(
            Scan.user_id == user.id,
            Scan.created_at >= start,
            Scan.created_at <= end,
        )
    )
    limits = PLAN_LIMITS[user.plan]
    return Usage(
        plan=user.plan,
        scans_used=int(used or 0),
        scans_limit=limits["scans_per_month"],
        concurrency=limits["concurrency"],
        period_start=start,
        period_end=end,
    )


def assert_can_create(db: Session, user: User) -> Usage:
    usage = current_usage(db, user)
    if usage.scans_used >= usage.scans_limit:
        raise Problem(
            status.HTTP_429_TOO_MANY_REQUESTS,
            "Monthly scan limit reached",
            f"Your {PLAN_LABELS[user.plan]} plan includes {usage.scans_limit} scans per month. "
            "Upgrade or wait for the next billing period.",
            type="https://tracepoint.dev/problems/quota",
            extra={
                "plan": user.plan.value,
                "scans_used": usage.scans_used,
                "scans_limit": usage.scans_limit,
                "period_end": usage.period_end.isoformat() + "Z",
            },
        )
    return usage


def count_active(db: Session, user: User) -> int:
    return int(
        db.scalar(
            select(func.count(Scan.id)).where(
                Scan.user_id == user.id,
                Scan.status.in_([ScanStatus.QUEUED, ScanStatus.RUNNING]),
            )
        )
        or 0
    )
