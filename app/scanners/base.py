from __future__ import annotations

from abc import ABC, abstractmethod
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any

import httpx
from pydantic import BaseModel, Field

from ..config import Settings
from ..models import Severity


class FindingDraft(BaseModel):
    """A finding produced by a scanner, before it is persisted."""

    category: str
    severity: Severity
    title: str
    detail: str = ""
    data: dict[str, Any] = Field(default_factory=dict)


def draft(
    category: str,
    severity: str | Severity,
    title: str,
    detail: str = "",
    **data: Any,
) -> FindingDraft:
    return FindingDraft(
        category=category, severity=Severity(severity), title=title, detail=detail, data=data
    )


@dataclass(slots=True)
class ScanContext:
    target: str
    kind: str
    options: dict[str, Any]
    settings: Settings
    http: httpx.AsyncClient
    notes: dict[str, Any] = field(default_factory=dict)
    on_progress: Callable[[int, int], None] | None = None

    @property
    def url(self) -> str:
        return f"https://{self.target}"


class ScannerError(RuntimeError):
    """Raised when a scanner could not complete (network, parse, timeout)."""


class Scanner(ABC):
    key: str = "scanner"
    label: str = "Scanner"
    category: str = "general"
    weight: int = 10
    # Target kinds this scanner can reason about. Domain scanners are not run
    # against email addresses or social handles, and vice versa.
    kinds: tuple[str, ...] = ("domain", "ip")
    # Override when a scanner legitimately needs longer than the global budget.
    timeout_seconds: float | None = None

    def supports(self, ctx: ScanContext) -> bool:
        return ctx.kind in self.kinds

    @abstractmethod
    async def run(self, ctx: ScanContext) -> list[FindingDraft]: ...
