from __future__ import annotations

import asyncio
import json
import time
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import quote

import httpx

from ..config import get_settings
from .base import FindingDraft, ScanContext, Scanner, ScannerError, draft

CATALOG_PATH = Path(__file__).resolve().parent.parent / "data" / "username_sites.json"

# Sites where an unclaimed handle is a genuine impersonation risk.
HIGH_VALUE = {
    "GitHub",
    "GitLab",
    "npm",
    "PyPI",
    "YouTube",
    "Twitch",
    "Mastodon",
    "Bluesky",
    "Keybase",
    "Steam",
}

MAX_TEXT_BYTES = 96_000


@dataclass(frozen=True, slots=True)
class Site:
    name: str
    url: str
    category: str = "general"
    not_found_text: str = ""
    # 0 means "decide from the body text"; otherwise a status code that means
    # the handle does not exist on this site.
    not_found_status: int = 404


def _as_status(value: object) -> int:
    try:
        status = int(value)  # type: ignore[arg-type]
    except (TypeError, ValueError):
        return 404
    return 0 if 200 <= status < 300 else status


def load_catalog(path: Path | None = None) -> list[Site]:
    """Load our compact schema or a WhatsMyName-style catalog.

    Our schema uses ``url``/``not_found_text``. WhatsMyName exports use
    ``uri_check`` with ``{account}``, ``e_string`` and ``e_code``. Both are
    accepted so a downloaded wmn-data.json can be dropped in unchanged.
    """
    target = path or CATALOG_PATH
    try:
        payload = json.loads(target.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise ScannerError(
            f"Username catalog could not be read ({exc.__class__.__name__})."
        ) from exc

    sites: list[Site] = []
    seen: set[str] = set()
    for row in payload.get("sites", []) if isinstance(payload, dict) else []:
        if not isinstance(row, dict):
            continue
        name = str(row.get("name", "")).strip()
        url = str(row.get("url") or row.get("uri_check") or "").strip()
        url = url.replace("{account}", "{username}")
        if not name or "{username}" not in url or name.lower() in seen:
            continue
        seen.add(name.lower())
        sites.append(
            Site(
                name=name,
                url=url,
                category=str(row.get("category") or row.get("cat") or "general"),
                not_found_text=str(row.get("not_found_text") or row.get("e_string") or ""),
                not_found_status=_as_status(row.get("e_code", 404)),
            )
        )
    if not sites:
        raise ScannerError("The username catalog is empty.")
    return sites


class UsernameScanner(Scanner):
    key = "username"
    label = "Username footprint"
    category = "username"
    weight = 30
    kinds = ("username",)
    # Many small public requests; keep the overall budget modest.
    timeout_seconds = 75.0

    def __init__(self, sites: list[Site] | None = None) -> None:
        self._sites = sites

    def supports(self, ctx: ScanContext) -> bool:
        return ctx.kind == "username"

    def catalog(self) -> list[Site]:
        if self._sites is not None:
            return self._sites
        custom = get_settings().username_sites_path.strip()
        return load_catalog(Path(custom) if custom else None)

    async def run(self, ctx: ScanContext) -> list[FindingDraft]:
        settings = ctx.settings
        sites = self.catalog()[: max(1, settings.username_max_sites)]
        handle = ctx.target
        deadline = time.monotonic() + self.timeout_seconds - 8

        matches: list[dict[str, str]] = []
        blocked: list[str] = []
        failed: list[str] = []
        checked = 0
        semaphore = asyncio.Semaphore(max(1, settings.username_concurrency))

        async def probe(site: Site) -> None:
            nonlocal checked
            if time.monotonic() >= deadline:
                return
            checked += 1
            url = site.url.format(username=quote(handle))
            async with semaphore:
                try:
                    async with ctx.http.stream(
                        "GET",
                        url,
                        timeout=settings.username_site_timeout_seconds,
                        headers={"Accept": "text/html,application/json;q=0.9,*/*;q=0.5"},
                    ) as response:
                        status = response.status_code
                        body = b""
                        if site.not_found_text and status == 200:
                            body = await response.aread()
                except (httpx.HTTPError, TimeoutError):
                    failed.append(site.name)
                    return

            if (
                site.not_found_text
                and site.not_found_text.lower()
                in body[:MAX_TEXT_BYTES].decode("utf-8", "ignore").lower()
            ):
                return
            if status in (404, 410) or (site.not_found_status and status == site.not_found_status):
                return
            if status in (401, 403, 418, 429, 451):
                blocked.append(site.name)
                return
            if 200 <= status < 300:
                matches.append({"site": site.name, "url": url, "category": site.category})
            elif status >= 500:
                failed.append(site.name)

        await asyncio.gather(*(probe(site) for site in sites))

        matches.sort(key=lambda item: item["site"].lower())

        findings: list[FindingDraft] = []
        if matches:
            findings.append(
                draft(
                    "username",
                    "info",
                    f"Public profiles found on {len(matches)} site(s)",
                    "Each link was resolved successfully from its public profile page.",
                    handle=handle,
                    checked=checked,
                    profiles=matches,
                )
            )
        else:
            findings.append(
                draft(
                    "username",
                    "info",
                    "No public profiles found",
                    "Either the handle is unused or the sites declined automated checks.",
                    handle=handle,
                    checked=checked,
                    blocked=blocked,
                )
            )

        if blocked:
            findings.append(
                draft(
                    "username",
                    "info",
                    f"{len(blocked)} site(s) blocked automated checks",
                    "These sites rate-limit or fingerprint bots, so they were not "
                    "counted either way.",
                    blocked=blocked,
                )
            )

        found_names = {match["site"] for match in matches}
        unclaimed = sorted(name for name in HIGH_VALUE if name not in found_names)
        if len(unclaimed) >= 3:
            findings.append(
                draft(
                    "username",
                    "low",
                    f"Handle unclaimed on {len(unclaimed)} high-value site(s)",
                    "An unused handle on a major platform is an impersonation risk; "
                    "register it if the name matters to you.",
                    sites=unclaimed,
                )
            )

        ctx.notes["username_matches"] = matches[:100]
        return findings
