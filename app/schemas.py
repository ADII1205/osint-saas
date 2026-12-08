from __future__ import annotations

from datetime import datetime
from typing import Any

from pydantic import BaseModel, ConfigDict, EmailStr, Field, field_validator

from .models import Plan, ScanStatus, Severity
from .utils import to_iso


class ORMModel(BaseModel):
    model_config = ConfigDict(from_attributes=True)


# --------------------------------------------------------------- auth
class RegisterIn(BaseModel):
    email: EmailStr
    password: str = Field(min_length=10, max_length=128)
    display_name: str | None = Field(default=None, max_length=80)

    @field_validator("password")
    @classmethod
    def _strength(cls, value: str) -> str:
        if value.lower() in {"password12", "1234567890", "qwertyuiop"}:
            raise ValueError("choose a less common password")
        if value.isdigit() or value.isalpha():
            raise ValueError("mix letters, numbers or symbols")
        return value


class LoginIn(BaseModel):
    email: EmailStr
    password: str = Field(min_length=1, max_length=128)


class UserOut(ORMModel):
    id: str
    email: EmailStr
    display_name: str
    plan: Plan
    is_active: bool
    created_at: datetime

    @field_validator("created_at", mode="before")
    @classmethod
    def _dt(cls, value: Any) -> Any:
        return value


class TokenOut(BaseModel):
    access_token: str
    token_type: str = "bearer"
    expires_in: int
    user: UserOut


class UsageOut(BaseModel):
    plan: Plan
    scans_used: int
    scans_limit: int
    concurrency: int
    period_start: str
    period_end: str


# --------------------------------------------------------------- scans
class ScanOptions(BaseModel):
    include_subdomains: bool = True
    include_whois: bool = True
    include_exposure_checks: bool = True
    include_tls: bool = True
    include_breach_checks: bool = True


class ScanCreateIn(BaseModel):
    target: str = Field(min_length=3, max_length=255)
    options: ScanOptions = Field(default_factory=ScanOptions)


class FindingOut(ORMModel):
    id: str
    category: str
    severity: Severity
    title: str
    detail: str
    data: dict[str, Any]
    created_at: datetime


class ScanOut(ORMModel):
    id: str
    target: str
    kind: str
    status: ScanStatus
    stage: str
    progress: int
    options: dict[str, Any]
    risk_score: int | None
    grade: str
    findings_count: int
    error: str | None
    created_at: datetime
    started_at: datetime | None
    finished_at: datetime | None


class ScanDetailOut(ScanOut):
    findings: list[FindingOut] = Field(default_factory=list)


class ScanPageOut(BaseModel):
    items: list[ScanOut]
    total: int
    limit: int
    offset: int


# --------------------------------------------------------------- api keys
class KeyCreateIn(BaseModel):
    name: str = Field(min_length=2, max_length=80)


class KeyOut(ORMModel):
    id: str
    name: str
    prefix: str
    created_at: datetime
    last_used_at: datetime | None
    revoked_at: datetime | None


class KeyCreatedOut(KeyOut):
    key: str


# --------------------------------------------------------------- system
class MetaOut(BaseModel):
    name: str
    version: str
    environment: str
    signup_enabled: bool
    plans: dict[str, dict[str, int]]
    scanners: list[str]


class HealthOut(BaseModel):
    status: str
    version: str
    database: str
    worker: str
    time: str


def iso(value: datetime | None) -> str | None:
    return to_iso(value)
