from __future__ import annotations

import re
from typing import Any

import dns.asyncresolver
import dns.exception
import dns.resolver

from .base import FindingDraft, ScanContext, Scanner, ScannerError, draft


class DnsScanner(Scanner):
    key = "dns"
    label = "DNS records"
    category = "dns"
    weight = 8
    kinds = ("domain",)

    RECORD_TYPES = ("A", "AAAA", "MX", "NS", "TXT", "SOA", "CAA")

    async def run(self, ctx: ScanContext) -> list[FindingDraft]:
        resolver = dns.asyncresolver.Resolver()
        resolver.timeout = 4.0
        resolver.lifetime = 8.0

        findings: list[FindingDraft] = []
        records: dict[str, list[str]] = {}

        for record_type in self.RECORD_TYPES:
            try:
                answer = await resolver.resolve(ctx.target, record_type, raise_on_no_answer=False)
            except dns.exception.DNSException:
                continue
            if answer.rrset is None:
                continue
            records[record_type] = [rdata.to_text().strip('"') for rdata in answer]

        if not records:
            findings.append(
                draft(
                    "dns",
                    "high",
                    "No DNS records found",
                    "The domain does not resolve. It may be parked, expired, or DNS may be down.",
                )
            )
            return findings

        summary = {key: values[:6] for key, values in records.items()}
        findings.append(
            draft(
                "dns",
                "info",
                f"Resolved {len(records)} record type(s)",
                "Public DNS answers collected passively from the authoritatives.",
                records=summary,
            )
        )
        ctx.notes["dns"] = summary
        ctx.notes["primary_ip"] = (records.get("A") or ["—"])[0]

        txt_records = records.get("TXT", [])
        spf = next((value for value in txt_records if "v=spf1" in value.lower()), None)
        if spf is None:
            findings.append(
                draft(
                    "dns",
                    "medium",
                    "No SPF record",
                    "Without SPF, anyone can send mail claiming to be this domain. "
                    "Spoofing is easy.",
                    record="_spf",
                )
            )
        else:
            findings.append(
                draft(
                    "dns",
                    "info",
                    "SPF record present",
                    "Sender Policy Framework is configured.",
                    value=spf,
                )
            )
            if spf.strip().lower().endswith("+all"):
                findings.append(
                    draft(
                        "dns",
                        "high",
                        "SPF allows any sender (+all)",
                        "The policy authorises every server on the internet to send mail "
                        "as this domain.",
                        value=spf,
                    )
                )
            elif "-all" not in spf and "~all" not in spf:
                findings.append(
                    draft(
                        "dns",
                        "low",
                        "SPF has no enforcement qualifier",
                        "The record does not end in -all or ~all, so failing senders "
                        "are not clearly rejected.",
                        value=spf,
                    )
                )

        dmarc = await self._dmarc(resolver, ctx.target)
        if dmarc is None:
            findings.append(
                draft(
                    "dns",
                    "medium",
                    "No DMARC policy",
                    "DMARC ties SPF and DKIM together and tells receivers what to do "
                    "with spoofed mail.",
                    record="_dmarc",
                )
            )
        else:
            policy = re.search(r"\bp\s*=\s*(none|quarantine|reject)", dmarc, re.IGNORECASE)
            mode = policy.group(1).lower() if policy else "unknown"
            severity = {"none": "low", "quarantine": "info", "reject": "info"}.get(mode, "low")
            findings.append(
                draft(
                    "dns",
                    severity,
                    f"DMARC policy: {mode}",
                    "p=none only monitors; quarantine or reject actually blocks spoofed mail.",
                    value=dmarc,
                    policy=mode,
                )
            )

        if "CAA" not in records:
            findings.append(
                draft(
                    "dns",
                    "info",
                    "No CAA records",
                    "Any certificate authority may issue certificates for this domain.",
                )
            )

        if len(records.get("NS", [])) == 1:
            findings.append(
                draft(
                    "dns",
                    "low",
                    "Single nameserver",
                    "One nameserver is a single point of failure for DNS availability.",
                )
            )

        return findings

    @staticmethod
    async def _dmarc(resolver: dns.asyncresolver.Resolver, target: str) -> str | None:
        try:
            answer = await resolver.resolve(f"_dmarc.{target}", "TXT", raise_on_no_answer=False)
        except dns.exception.DNSException:
            return None
        if answer.rrset is None:
            return None
        for record in answer:
            text = record.to_text().strip('"')
            if "v=dmarc1" in text.lower():
                return text
        return None


def _first(values: list[Any] | None) -> str:
    return values[0] if values else "—"


class ReverseDnsScanner(Scanner):
    """PTR lookup for IP targets."""

    key = "ptr"
    label = "Reverse DNS"
    category = "dns"
    weight = 8
    kinds = ("domain", "ip")

    async def run(self, ctx: ScanContext) -> list[FindingDraft]:
        from dns import reversename

        try:
            reversed_name = reversename.from_address(ctx.target)
            answer = await dns.asyncresolver.resolve(reversed_name, "PTR")
        except Exception as exc:
            raise ScannerError(f"PTR lookup failed: {exc}") from exc
        names = [record.to_text().rstrip(".") for record in answer]
        if not names:
            return []
        ctx.notes["ptr"] = names
        return [
            draft(
                "dns",
                "info",
                f"PTR record: {names[0]}",
                "Reverse DNS name for the address.",
                names=names,
            )
        ]
