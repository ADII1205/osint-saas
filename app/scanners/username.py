from __future__ import annotations

import asyncio
import json
import time
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import quote, urlparse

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

MAX_TEXT_BYTES = 128_000


@dataclass(frozen=True, slots=True)
class Site:
    name: str
    url: str
    category: str = "general"
    not_found_text: str = ""
    not_found_texts: tuple[str, ...] = ()
    presence_texts: tuple[str, ...] = ()
    rank: int = 10**9
    # 0 means "decide from the body text"; otherwise a status code that means
    # the handle does not exist on this site.
    not_found_status: int = 404

    def absences(self) -> tuple[str, ...]:
        if self.not_found_texts:
            return self.not_found_texts
        return (self.not_found_text,) if self.not_found_text else ()


def _as_status(value: object) -> int:
    try:
        status = int(value)  # type: ignore[arg-type]
    except (TypeError, ValueError):
        return 404
    return 0 if 200 <= status < 300 else status


def _texts(value: object) -> tuple[str, ...]:
    if isinstance(value, str):
        value = [value]
    if not isinstance(value, list):
        return ()
    return tuple(str(item).strip() for item in value if str(item).strip())


def load_catalog(path: Path | None = None) -> list[Site]:
    """Load our compact schema, WhatsMyName or Maigret-style catalogs.

    Our schema uses ``url``/``not_found_text``. WhatsMyName exports use
    ``uri_check`` with ``{account}``, ``e_string`` and ``e_code``. Maigret
    exports use ``checkType``, ``absenceStrs`` and ``presenseStrs``. All are
    accepted so a downloaded catalog can be dropped in unchanged.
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
    raw_sites = payload.get("sites", []) if isinstance(payload, dict) else []
    if isinstance(raw_sites, dict):
        rows = [{"name": name, **row} for name, row in raw_sites.items() if isinstance(row, dict)]
    else:
        rows = raw_sites if isinstance(raw_sites, list) else []

    for row in rows:
        if not isinstance(row, dict):
            continue
        name = str(row.get("name", "")).strip()
        url = str(row.get("url") or row.get("uri_check") or "").strip()
        url = url.replace("{account}", "{username}")
        if not name or "{username}" not in url or name.lower() in seen:
            continue
        seen.add(name.lower())

        absences = _texts(row.get("not_found_texts")) or _texts(row.get("absenceStrs"))
        if not absences:
            absences = _texts(row.get("not_found_text") or row.get("e_string"))
        presence = _texts(row.get("presence_texts")) or _texts(row.get("presenseStrs"))

        not_found_status = row.get("not_found_status", row.get("e_code"))
        if not_found_status is None:
            # Maigret "message" checks decide from the body text, not the status.
            not_found_status = 0 if row.get("checkType") == "message" else 404

        rank = row.get("rank", row.get("alexaRank", 10**9))
        try:
            rank = int(rank) if rank else 10**9
        except (TypeError, ValueError):
            rank = 10**9

        sites.append(
            Site(
                name=name,
                url=url,
                category=str(row.get("category") or row.get("cat") or "general"),
                not_found_text=absences[0] if absences else "",
                not_found_texts=absences,
                presence_texts=presence,
                rank=rank,
                not_found_status=_as_status(not_found_status),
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
    # 1,000+ sites at bounded concurrency; the orchestrator gives username
    # scans a longer overall budget than domain scans.
    timeout_seconds = 175.0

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
        deadline = time.monotonic() + self.timeout_seconds - 5

        matches: list[dict[str, str]] = []
        blocked: list[str] = []
        failed: list[str] = []
        checked = 0
        done = 0
        semaphore = asyncio.Semaphore(max(1, settings.username_concurrency))

        async def probe(site: Site) -> None:
            nonlocal checked, done
            if time.monotonic() >= deadline:
                return
            checked += 1
            try:
                url = site.url.format(username=quote(handle))
                absences = site.absences()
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
                            if (absences or site.presence_texts) and 200 <= status < 300:
                                body = await response.aread()
                    except (httpx.HTTPError, TimeoutError):
                        failed.append(site.name)
                        return

                if status in (404, 410) or (
                    site.not_found_status and status == site.not_found_status
                ):
                    return

                if 200 <= status < 300:
                    text = body[:MAX_TEXT_BYTES].decode("utf-8", "ignore").lower()
                    if any(item.lower() in text for item in absences):
                        return
                    if site.presence_texts and not any(
                        item.lower() in text for item in site.presence_texts
                    ):
                        return
                    matches.append(
                        {
                            "site": site.name,
                            "url": url,
                            "category": site.category,
                            "domain": urlparse(url).netloc.removeprefix("www."),
                            "rank": site.rank,
                        }
                    )
                elif status in (401, 403, 418, 429, 451):
                    blocked.append(site.name)
                elif status >= 500:
                    failed.append(site.name)
            finally:
                done += 1
                if ctx.on_progress and (done % 25 == 0 or done == len(sites)):
                    ctx.on_progress(done, len(sites))

        await asyncio.gather(*(probe(site) for site in sites))

        # Highest-traffic sites first; users recognise GitHub/Reddit long before
        # page 900 of the catalog.
        matches.sort(key=lambda item: (item["rank"], item["site"].lower()))

        findings: list[FindingDraft] = []
        if matches:
            findings.append(
                draft(
                    "username",
                    "info",
                    f"Public profiles found on {len(matches)} of {checked} sites",
                    "Each link below resolved to a public profile page. Sites that "
                    "block automated checks are listed separately and counted as unknown.",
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
