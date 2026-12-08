from __future__ import annotations

import re
import time
from dataclasses import dataclass, field

import httpx

from .base import FindingDraft, ScanContext, Scanner, ScannerError, draft

SECURITY_HEADERS: list[tuple[str, str, str, str]] = [
    (
        "strict-transport-security",
        "medium",
        "HSTS is not enabled",
        "Without Strict-Transport-Security, first visits can be downgraded to plain HTTP.",
    ),
    (
        "content-security-policy",
        "low",
        "No Content-Security-Policy",
        "CSP is the main defence against cross-site scripting and injected third-party scripts.",
    ),
    (
        "x-content-type-options",
        "low",
        "No X-Content-Type-Options",
        "Browsers may sniff content types, which enables some drive-by attacks.",
    ),
    (
        "x-frame-options",
        "low",
        "Clickjacking protection missing",
        "Set X-Frame-Options or a frame-ancestors CSP directive.",
    ),
    (
        "referrer-policy",
        "low",
        "No Referrer-Policy",
        "Full URLs can leak to third parties through the Referer header.",
    ),
    (
        "permissions-policy",
        "info",
        "No Permissions-Policy",
        "Camera, geolocation and similar features are unrestricted by default.",
    ),
]

VERSION_RE = re.compile(r"\d+\.\d+(?:\.\d+)?")


@dataclass(slots=True)
class HttpResult:
    url: str
    scheme: str
    status: int
    headers: dict[str, str] = field(default_factory=dict)
    set_cookies: list[str] = field(default_factory=list)
    body: bytes = b""
    elapsed_ms: int = 0
    history: list[str] = field(default_factory=list)


async def fetch(ctx: ScanContext, url: str, *, timeout: float | None = None) -> HttpResult:  # noqa: ASYNC109
    started = time.perf_counter()
    limit = 262_144
    async with ctx.http.stream("GET", url, follow_redirects=True, timeout=timeout) as response:
        body = bytearray()
        async for chunk in response.aiter_bytes():
            body.extend(chunk)
            if len(body) >= limit:
                break
        return HttpResult(
            url=str(response.url),
            scheme=response.url.scheme,
            status=response.status_code,
            headers={key.lower(): value for key, value in response.headers.items()},
            set_cookies=response.headers.get_list("set-cookie"),
            body=bytes(body[:limit]),
            elapsed_ms=int((time.perf_counter() - started) * 1000),
            history=[str(item.url) for item in response.history],
        )


class HttpScanner(Scanner):
    key = "http"
    label = "HTTP posture"
    category = "http"
    weight = 12
    kinds = ("domain", "ip")

    async def run(self, ctx: ScanContext) -> list[FindingDraft]:
        findings: list[FindingDraft] = []
        result: HttpResult | None = None
        https_error: str | None = None

        try:
            result = await fetch(ctx, f"https://{ctx.target}")
        except httpx.HTTPError as exc:
            https_error = exc.__class__.__name__

        if result is None:
            try:
                result = await fetch(ctx, f"http://{ctx.target}")
            except httpx.HTTPError as exc:
                raise ScannerError(
                    f"No HTTP response (https: {https_error}, http: {exc.__class__.__name__})."
                ) from exc
            findings.append(
                draft(
                    "http",
                    "medium",
                    "Served over plain HTTP",
                    "The site answers on port 80 without an HTTPS upgrade, so traffic "
                    "can be read or modified.",
                    url=result.url,
                )
            )
        elif result.scheme == "http":
            findings.append(
                draft(
                    "http",
                    "medium",
                    "No HTTPS redirect",
                    "The final response is plain HTTP even though a TLS listener exists.",
                    final_url=result.url,
                )
            )

        ctx.notes["http"] = {
            "status": result.status,
            "final_url": result.url,
            "server": result.headers.get("server"),
            "elapsed_ms": result.elapsed_ms,
        }

        if result.status >= 500:
            severity = "medium"
        elif result.status >= 400:
            severity = "low"
        else:
            severity = "info"
        findings.append(
            draft(
                "http",
                severity,
                f"HTTP {result.status} in {result.elapsed_ms} ms",
                f"Final URL: {result.url}",
                status=result.status,
                elapsed_ms=result.elapsed_ms,
                redirects=result.history,
            )
        )

        for header, severity, title, detail in SECURITY_HEADERS:
            if header not in result.headers:
                hint = ""
                if header == "x-frame-options" and "frame-ancestors" in result.headers.get(
                    "content-security-policy", ""
                ):
                    continue
                findings.append(draft("http", severity, title, detail + hint, header=header))

        hsts = result.headers.get("strict-transport-security", "")
        max_age = re.search(r"max-age\s*=\s*(\d+)", hsts)
        if max_age and int(max_age.group(1)) < 15_552_000:
            findings.append(
                draft(
                    "http",
                    "low",
                    "HSTS max-age is short",
                    "Use at least 15552000 seconds (180 days) to make HSTS effective.",
                    value=hsts,
                )
            )

        server = result.headers.get("server", "")
        powered_by = result.headers.get("x-powered-by", "")
        for header_name, value in (("server", server), ("x-powered-by", powered_by)):
            if value and VERSION_RE.search(value):
                findings.append(
                    draft(
                        "http",
                        "low",
                        f"Version disclosed in {header_name}",
                        "Exact versions help attackers match known CVEs. Trim the banner.",
                        header=header_name,
                        value=value,
                    )
                )

        for cookie in result.set_cookies:
            lower = cookie.lower()
            name = cookie.split("=", 1)[0].strip()
            missing = []
            if "secure" not in lower:
                missing.append("Secure")
            if "httponly" not in lower:
                missing.append("HttpOnly")
            if "samesite" not in lower:
                missing.append("SameSite")
            if missing:
                findings.append(
                    draft(
                        "http",
                        "medium" if "Secure" in missing else "low",
                        f"Cookie '{name}' missing {', '.join(missing)}",
                        "Session cookies should be Secure, HttpOnly and SameSite=Lax or Strict.",
                        cookie=name,
                        missing=missing,
                    )
                )

        return findings
