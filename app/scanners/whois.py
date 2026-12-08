from __future__ import annotations

import asyncio
import contextlib
import re
from datetime import UTC, datetime

from .base import FindingDraft, ScanContext, Scanner, ScannerError, draft

DATE_FORMATS = (
    "%Y-%m-%dT%H:%M:%SZ",
    "%Y-%m-%dT%H:%M:%S.%fZ",
    "%Y-%m-%dT%H:%M:%S%z",
    "%Y-%m-%d %H:%M:%S",
    "%Y-%m-%d",
    "%Y.%m.%d",
    "%d-%b-%Y",
    "%d.%m.%Y",
    "%Y/%m/%d",
)

FIELD_ALIASES = {
    "registrar": ("Registrar", "Sponsoring Registrar", "registrar name", "organisation"),
    "created": (
        "Creation Date",
        "Created Date",
        "Created On",
        "Registered On",
        "Registration Time",
        "created",
    ),
    "expires": (
        "Registry Expiry Date",
        "Registrar Registration Expiration Date",
        "Expiry Date",
        "Expiration Date",
        "expires",
    ),
    "updated": ("Updated Date", "Last Updated On", "Last Modified", "last-modified"),
    "status": ("Domain Status", "Status", "status"),
    "org": ("Registrant Organization", "Registrant Organisation", "Registrant", "organisation"),
    "country": ("Registrant Country", "country"),
    "nameservers": ("Name Server", "Name Servers", "nserver"),
}

# IANA does not always return a referral (reserved domains, some ccTLDs), so
# keep a small registry map as a fallback.
REGISTRY_SERVERS = {
    "com": "whois.verisign-grs.com",
    "net": "whois.verisign-grs.com",
    "org": "whois.pir.org",
    "io": "whois.nic.io",
    "co": "whois.nic.co",
    "dev": "whois.nic.google",
    "app": "whois.nic.google",
    "xyz": "whois.nic.xyz",
    "info": "whois.afilias.net",
    "biz": "whois.biz",
    "me": "whois.nic.me",
    "uk": "whois.nic.uk",
    "de": "whois.denic.de",
    "fr": "whois.nic.fr",
    "nl": "whois.domain-registry.nl",
    "eu": "whois.eu",
    "au": "whois.auda.org.au",
    "ca": "whois.cira.ca",
    "jp": "whois.jprs.jp",
}


async def _query(server: str, query: str, timeout: float = 8.0) -> str:  # noqa: ASYNC109
    try:
        reader, writer = await asyncio.wait_for(asyncio.open_connection(server, 43), timeout)
    except (OSError, TimeoutError) as exc:
        raise ScannerError(f"Could not reach {server}:43") from exc
    try:
        writer.write(f"{query}\r\n".encode())
        await writer.drain()
        chunks = bytearray()
        while len(chunks) < 200_000:
            chunk = await asyncio.wait_for(reader.read(8192), timeout)
            if not chunk:
                break
            chunks.extend(chunk)
        return chunks.decode("utf-8", "replace")
    finally:
        writer.close()
        with contextlib.suppress(OSError):
            await writer.wait_closed()


def _parse(text: str) -> dict[str, list[str]]:
    fields: dict[str, list[str]] = {}
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith(("%", "#", ";", ">>>")):
            continue
        match = re.match(r"^([A-Za-z][A-Za-z0-9 /_.-]{1,40}?)\s*:\s*(.+)$", line)
        if not match:
            continue
        key, value = match.group(1).strip(), match.group(2).strip()
        if value.lower() in {"", "redacted for privacy", "not disclosed", "redacted"}:
            continue
        fields.setdefault(key.lower(), []).append(value)
    return fields


def _pick(fields: dict[str, list[str]], aliases: tuple[str, ...]) -> str | None:
    for alias in aliases:
        values = fields.get(alias.lower())
        if values:
            return values[0]
    return None


def _parse_date(value: str | None) -> datetime | None:
    if not value:
        return None
    cleaned = re.sub(r"\s*\(.*?\)\s*$", "", value).strip()
    cleaned = cleaned.replace("Z", "Z")  # keep ISO Z
    for fmt in DATE_FORMATS:
        try:
            parsed = datetime.strptime(cleaned, fmt)
        except ValueError:
            continue
        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=UTC)
        return parsed
    return None


class WhoisScanner(Scanner):
    key = "whois"
    label = "WHOIS registration"
    category = "whois"
    weight = 8
    kinds = ("domain",)

    async def run(self, ctx: ScanContext) -> list[FindingDraft]:
        tld = ctx.target.rsplit(".", 1)[-1].lower()
        try:
            root = await _query("whois.iana.org", ctx.target, timeout=8)
        except ScannerError:
            root = ""
        refer = re.search(r"(?im)^refer:\s*(\S+)\s*$", root)
        server = refer.group(1).strip() if refer else REGISTRY_SERVERS.get(tld)

        text = root
        if server:
            try:
                text = await _query(server, ctx.target, timeout=10)
            except ScannerError:
                text = root

        fields = _parse(text)
        registrar_server = _pick(fields, ("registrar whois server",))
        if registrar_server and registrar_server.lower() != (server or "").lower():
            try:
                extra = _parse(await _query(registrar_server, ctx.target, timeout=8))
            except ScannerError:
                extra = {}
            if extra:
                # Registry data wins on conflicts; the registrar fills the gaps.
                merged = dict(extra)
                merged.update(fields)
                fields = merged

        if not fields:
            raise ScannerError("The registry returned no parsable WHOIS fields.")

        registrar = _pick(fields, FIELD_ALIASES["registrar"])
        created = _parse_date(_pick(fields, FIELD_ALIASES["created"]))
        expires = _parse_date(_pick(fields, FIELD_ALIASES["expires"]))
        nameservers = fields.get("name server", []) + fields.get("name servers", [])
        statuses = fields.get("domain status", []) + fields.get("status", [])
        statuses = [status.split()[0] for status in statuses if status.split()]
        org = _pick(fields, FIELD_ALIASES["org"])
        country = _pick(fields, FIELD_ALIASES["country"])
        updated = _parse_date(_pick(fields, FIELD_ALIASES["updated"]))

        now = datetime.now(UTC)
        findings: list[FindingDraft] = []

        findings.append(
            draft(
                "whois",
                "info",
                f"Registered with {registrar}" if registrar else "WHOIS record retrieved",
                "Public registration data from the authoritative registry.",
                registrar=registrar,
                created=created.date().isoformat() if created else None,
                expires=expires.date().isoformat() if expires else None,
                updated=updated.date().isoformat() if updated else None,
                nameservers=nameservers[:8],
                statuses=statuses[:8],
                org=org,
                country=country,
            )
        )

        if created:
            age_days = (now - created).days
            if age_days <= 60:
                findings.append(
                    draft(
                        "whois",
                        "medium",
                        f"Domain registered {age_days} day(s) ago",
                        "Very new domains are strongly correlated with phishing and "
                        "scam infrastructure.",
                        age_days=age_days,
                        created=created.date().isoformat(),
                    )
                )
            elif age_days <= 365:
                findings.append(
                    draft(
                        "whois",
                        "low",
                        f"Domain is under a year old ({age_days} days)",
                        "Young domains warrant extra scrutiny before users are asked "
                        "to trust them.",
                        age_days=age_days,
                    )
                )
            else:
                findings.append(
                    draft(
                        "whois",
                        "info",
                        f"Domain age: {age_days // 365} year(s)",
                        "Established registration age is a positive trust signal.",
                        age_days=age_days,
                    )
                )

        if expires:
            days_left = (expires - now).days
            if days_left <= 45:
                findings.append(
                    draft(
                        "whois",
                        "medium",
                        f"Registration expires in {days_left} day(s)",
                        "An expired domain can be snapped up by someone else.",
                        expires=expires.date().isoformat(),
                    )
                )

        if any("clienttransferprohibited" in status.lower() for status in statuses):
            findings.append(
                draft(
                    "whois",
                    "info",
                    "Transfer lock enabled",
                    "The registrar has locked the domain against unauthorised transfers.",
                )
            )

        return findings
