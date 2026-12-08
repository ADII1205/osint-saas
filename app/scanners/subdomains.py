from __future__ import annotations

import httpx

from .base import FindingDraft, ScanContext, Scanner, ScannerError, draft

SENSITIVE_HINTS = (
    "admin",
    "dev",
    "staging",
    "stage",
    "test",
    "qa",
    "jenkins",
    "gitlab",
    "vpn",
    "internal",
    "intranet",
    "backup",
    "old",
    "legacy",
    "db",
    "mysql",
    "grafana",
    "kibana",
    "jira",
)

MAX_NAMES = 5000


def _collect(values: list[str], target: str) -> tuple[set[str], int]:
    names: set[str] = set()
    wildcards = 0
    for raw in values:
        candidate = str(raw).strip().lower()
        if candidate.startswith("*."):
            wildcards += 1
            candidate = candidate[2:]
        candidate = candidate.rstrip(".")
        if not candidate or candidate == target:
            continue
        if not candidate.endswith(f".{target}"):
            continue
        names.add(candidate)
        if len(names) >= MAX_NAMES:
            break
    return names, wildcards


class SubdomainScanner(Scanner):
    key = "subdomains"
    label = "Certificate transparency"
    category = "subdomain"
    weight = 32
    kinds = ("domain",)
    # Two public CT endpoints; the second is a fallback when the first is slow.
    timeout_seconds = 45.0

    async def _crt_sh(self, ctx: ScanContext) -> tuple[set[str], int]:
        response = await ctx.http.get(
            "https://crt.sh/",
            params={"q": f"%.{ctx.target}", "output": "json"},
            timeout=20.0,
        )
        response.raise_for_status()
        rows = response.json()
        values = [
            line
            for row in rows
            if isinstance(rows, list)
            for line in str(row.get("name_value", "")).splitlines()
        ]
        return _collect(values, ctx.target)

    async def _cert_spotter(self, ctx: ScanContext) -> tuple[set[str], int]:
        response = await ctx.http.get(
            "https://api.certspotter.com/v1/issuances",
            params={
                "domain": ctx.target,
                "include_subdomains": "true",
                "expand": "dns_names",
            },
            timeout=20.0,
        )
        response.raise_for_status()
        rows = response.json()
        values = [
            name for row in rows if isinstance(rows, list) for name in row.get("dns_names", [])
        ]
        return _collect(values, ctx.target)

    async def run(self, ctx: ScanContext) -> list[FindingDraft]:
        names: set[str] = set()
        wildcards = 0
        source: str | None = None
        errors: list[str] = []

        for label, fetcher in (("crt.sh", self._crt_sh), ("Cert Spotter", self._cert_spotter)):
            try:
                names, wildcards = await fetcher(ctx)
            except (httpx.HTTPError, ValueError) as exc:
                errors.append(f"{label}: {exc.__class__.__name__}")
                continue
            source = label
            break

        if source is None:
            detail = "; ".join(errors)
            raise ScannerError(f"Certificate-transparency lookup failed ({detail}).")

        if not names:
            return [
                draft(
                    "subdomain",
                    "info",
                    "No certificate-transparency subdomains",
                    "Nothing was published for this domain in public CT logs.",
                    source=source,
                )
            ]

        ordered = sorted(names)
        ctx.notes["subdomains"] = ordered[:200]

        findings = [
            draft(
                "subdomain",
                "info",
                f"{len(ordered)} subdomain(s) in certificate transparency",
                "Every certificate issued for the domain is public record.",
                count=len(ordered),
                source=source,
                sample=ordered[:40],
            )
        ]

        sensitive = [
            name for name in ordered if any(hint in name.split(".")[0] for hint in SENSITIVE_HINTS)
        ]
        if sensitive:
            findings.append(
                draft(
                    "subdomain",
                    "low",
                    f"{len(sensitive)} potentially sensitive hostname(s)",
                    "Names like admin, staging or jenkins hint at environments that "
                    "are often less hardened.",
                    hostnames=sensitive[:40],
                )
            )

        findings.append(
            draft(
                "subdomain",
                "info",
                "Attack surface inventory",
                "Each hostname is a candidate worth verifying; wildcards were filtered out.",
                source=source,
                wildcard_count=wildcards,
            )
        )
        return findings
