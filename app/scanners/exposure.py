from __future__ import annotations

import secrets

import httpx

from .base import FindingDraft, ScanContext, Scanner, draft
from .http import fetch

# path -> (severity, title, marker bytes required in the body)
CHECKS: list[tuple[str, str, str, bytes]] = [
    ("/.git/config", "critical", "Exposed .git directory", b"repositoryformatversion"),
    ("/.env", "critical", "Exposed .env file", b""),
    ("/server-status", "high", "Apache server-status exposed", b"Apache Server Status"),
    ("/phpinfo.php", "high", "phpinfo() exposed", b"PHP Version"),
    ("/.DS_Store", "low", ".DS_Store exposed", b"Bud1"),
    ("/backup.zip", "high", "Backup archive exposed", b"PK\x03\x04"),
    ("/config.json", "medium", "Config file exposed", b"{"),
]

INTERESTING = ["/robots.txt", "/sitemap.xml", "/.well-known/security.txt"]


def _looks_like_env(body: bytes) -> bool:
    text = body.decode("utf-8", "replace")
    if "<html" in text.lower():
        return False
    keys = [line for line in text.splitlines() if "=" in line and line.split("=", 1)[0].isupper()]
    return len(keys) >= 2


def _similar(a: bytes, b: bytes) -> bool:
    """Cheap soft-404 check: same status-length shape and body prefix."""
    if not a or not b:
        return False
    if abs(len(a) - len(b)) > 64:
        return False
    return a[:256] == b[:256]


class ExposureScanner(Scanner):
    key = "exposure"
    label = "Exposure checks"
    category = "exposure"
    weight = 22
    kinds = ("domain", "ip")

    async def run(self, ctx: ScanContext) -> list[FindingDraft]:
        findings: list[FindingDraft] = []

        baseline_body = b""
        baseline_status = 0
        try:
            baseline = await fetch(
                ctx, f"https://{ctx.target}/tp-{secrets.token_hex(6)}", timeout=8
            )
            baseline_body, baseline_status = baseline.body, baseline.status
        except httpx.HTTPError:
            pass

        checked = 0
        for path, severity, title, marker in CHECKS:
            try:
                result = await fetch(ctx, f"https://{ctx.target}{path}", timeout=8)
            except httpx.HTTPError:
                continue
            checked += 1

            if result.status != 200:
                continue
            if baseline_status == 200 and _similar(result.body, baseline_body):
                continue  # soft 404 / catch-all route

            if path == "/.env":
                hit = _looks_like_env(result.body)
            elif marker:
                hit = marker in result.body
            else:
                hit = True

            if hit:
                findings.append(
                    draft(
                        "exposure",
                        severity,
                        title,
                        f"GET {path} returned 200 with matching content. Remove it "
                        "from the web root and rotate any secrets it contained.",
                        path=path,
                        status=result.status,
                        size=len(result.body),
                    )
                )

        for path in INTERESTING:
            try:
                result = await fetch(ctx, f"https://{ctx.target}{path}", timeout=8)
            except httpx.HTTPError:
                continue
            checked += 1
            if result.status == 200 and not (
                baseline_status == 200 and _similar(result.body, baseline_body)
            ):
                findings.append(
                    draft(
                        "exposure",
                        "info",
                        f"{path} is published",
                        "Public meta files are normal, but review them for accidental disclosure.",
                        path=path,
                        size=len(result.body),
                    )
                )

        findings.append(
            draft(
                "exposure",
                "info",
                f"Checked {checked} well-known paths",
                "Sensitive files (.git, .env, backups, debug endpoints) should never be served.",
                checked=checked,
            )
        )
        return findings
