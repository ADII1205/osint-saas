from __future__ import annotations

import re

import httpx

from .base import FindingDraft, ScanContext, Scanner, ScannerError, draft

# header name -> (display name, kind)
HEADER_SIGNATURES: dict[str, tuple[str, str]] = {
    "cf-ray": ("Cloudflare", "cdn"),
    "x-vercel-id": ("Vercel", "hosting"),
    "x-amz-cf-id": ("Amazon CloudFront", "cdn"),
    "x-azure-ref": ("Azure Front Door", "cdn"),
    "x-fastly-request-id": ("Fastly", "cdn"),
    "x-github-request-id": ("GitHub Pages", "hosting"),
    "x-aspnet-version": ("ASP.NET", "framework"),
    "x-drupal-cache": ("Drupal", "cms"),
    "x-shopify-stage": ("Shopify", "platform"),
    "x-wp-total": ("WordPress", "cms"),
    "x-nextjs-cache": ("Next.js", "framework"),
    "x-nuxt": ("Nuxt", "framework"),
    "x-powered-by": ("", ""),  # handled separately
}

# needle in body -> (display name, kind)
BODY_SIGNATURES: list[tuple[str, str, str]] = [
    ("wp-content", "WordPress", "cms"),
    ("wp-includes", "WordPress", "cms"),
    ("/sites/default/files", "Drupal", "cms"),
    ("cdn.shopify.com", "Shopify", "platform"),
    ("__NEXT_DATA__", "Next.js", "framework"),
    ("/_next/static", "Next.js", "framework"),
    ("__nuxt", "Nuxt", "framework"),
    ("ng-version=", "Angular", "framework"),
    ("data-reactroot", "React", "framework"),
    ("__VUE__", "Vue.js", "framework"),
    ("googletagmanager.com/gtag/js", "Google Analytics", "analytics"),
    ("connect.facebook.net", "Meta Pixel", "analytics"),
    ("hs-scripts.com", "HubSpot", "marketing"),
    ("static.hotjar.com", "Hotjar", "analytics"),
    ("sentry.io", "Sentry", "observability"),
    ("cdn.jsdelivr.net", "jsDelivr", "infrastructure"),
]

VERSION_RE = re.compile(r"\d+\.\d+(?:\.\d+)?")
SERVER_HINTS = [
    (r"\bnginx\b", "nginx"),
    (r"\bapache\b", "Apache"),
    (r"\bcloudflare\b", "Cloudflare"),
    (r"\blitespeed\b", "LiteSpeed"),
    (r"\biis\b", "Microsoft IIS"),
    (r"\bopenresty\b", "OpenResty"),
]


class TechScanner(Scanner):
    key = "tech"
    label = "Technology fingerprint"
    category = "tech"
    weight = 8
    kinds = ("domain", "ip")

    async def run(self, ctx: ScanContext) -> list[FindingDraft]:
        try:
            async with ctx.http.stream(
                "GET", f"https://{ctx.target}", follow_redirects=True
            ) as response:
                body = bytearray()
                async for chunk in response.aiter_bytes():
                    body.extend(chunk)
                    if len(body) >= 131_072:
                        break
                headers = {key.lower(): value for key, value in response.headers.items()}
                final_status = response.status_code
        except httpx.HTTPError:
            raise ScannerError("Could not fetch the homepage for fingerprinting.") from None

        text = bytes(body).decode("utf-8", "replace")
        detected: dict[str, dict[str, str]] = {}
        evidence: list[str] = []

        for header, (name, kind) in HEADER_SIGNATURES.items():
            if not name or header not in headers:
                continue
            detected[name] = {"kind": kind, "evidence": f"header:{header}"}
            evidence.append(f"{header}: {headers[header]}")

        powered_by = headers.get("x-powered-by", "")
        for token in [part.strip() for part in powered_by.split(",") if part.strip()]:
            detected.setdefault(token, {"kind": "framework", "evidence": "header:x-powered-by"})

        server = headers.get("server", "")
        for pattern, name in SERVER_HINTS:
            if re.search(pattern, server, re.IGNORECASE):
                detected.setdefault(name, {"kind": "server", "evidence": f"server: {server}"})
                break

        lowered = text.lower()
        for needle, name, kind in BODY_SIGNATURES:
            if needle.lower() in lowered:
                detected.setdefault(name, {"kind": kind, "evidence": f"body:{needle}"})

        if not detected:
            return [
                draft(
                    "tech",
                    "info",
                    "No known technologies fingerprinted",
                    "Nothing matched the signature set; the stack may be custom or behind a proxy.",
                    status=final_status,
                )
            ]

        findings = [
            draft(
                "tech",
                "info",
                f"Detected {len(detected)} technolog{'y' if len(detected) == 1 else 'ies'}",
                ", ".join(sorted(detected)),
                technologies=[{"name": name, **meta} for name, meta in sorted(detected.items())],
            )
        ]
        ctx.notes["tech"] = sorted(detected)

        leaked_versions = {
            name: value
            for name, value in {"server": server, "x-powered-by": powered_by}.items()
            if value and VERSION_RE.search(value)
        }
        if leaked_versions:
            findings.append(
                draft(
                    "tech",
                    "low",
                    "Exact software versions visible",
                    "Banner information makes it trivial to look up matching vulnerabilities.",
                    banners=leaked_versions,
                )
            )

        return findings
