from __future__ import annotations

import hashlib
from typing import Any

import dns.asyncresolver
import dns.exception
import httpx

from .base import FindingDraft, ScanContext, Scanner, draft

DISPOSABLE_DOMAINS = {
    "10minutemail.com",
    "20minutemail.com",
    "discard.email",
    "dispostable.com",
    "emailondeck.com",
    "fakeinbox.com",
    "getairmail.com",
    "getnada.com",
    "guerrillamail.com",
    "guerrillamail.net",
    "inboxkitten.com",
    "mailcatch.com",
    "maildrop.cc",
    "mailinator.com",
    "mailnesia.com",
    "mintemail.com",
    "mohmal.com",
    "sharklasers.com",
    "spam4.me",
    "temp-mail.org",
    "tempmail.com",
    "tempmailo.com",
    "tempr.email",
    "throwawaymail.com",
    "trashmail.com",
    "yopmail.com",
}

ROLE_ADDRESSES = {
    "abuse",
    "admin",
    "administrator",
    "billing",
    "careers",
    "contact",
    "donotreply",
    "help",
    "hello",
    "info",
    "it",
    "jobs",
    "legal",
    "marketing",
    "noc",
    "no-reply",
    "noreply",
    "office",
    "postmaster",
    "press",
    "privacy",
    "root",
    "sales",
    "security",
    "support",
    "team",
    "webmaster",
}

PROVIDER_PATTERNS = (
    ("Google Workspace", ("google.com", "googlemail.com", "gmail.com")),
    ("Microsoft 365", ("outlook.com", "protection.outlook.com")),
    ("Proofpoint", ("pphosted.com",)),
    ("Mimecast", ("mimecast.com",)),
    ("Zoho Mail", ("zoho.com",)),
    ("Fastmail", ("messagingengine.com",)),
)

GRAVATAR_AVATAR = "https://www.gravatar.com/avatar/{hash}?d=404&s=1"
GRAVATAR_PROFILE = "https://gravatar.com/{hash}.json"
GITHUB_COMMITS = "https://api.github.com/search/commits"
HIBP_BREACHES = "https://haveibeenpwned.com/api/v3/breachedaccount/{email}"
HUNTER_VERIFY = "https://api.hunter.io/v2/email-verifier"


def _short(value: str | None, limit: int = 400) -> str:
    return (value or "")[:limit]


def _md5(value: str) -> str:
    return hashlib.md5(value.encode("utf-8"), usedforsecurity=False).hexdigest()


class EmailScanner(Scanner):
    key = "email"
    label = "Email intelligence"
    category = "email"
    weight = 18
    kinds = ("email",)
    timeout_seconds = 40.0

    def supports(self, ctx: ScanContext) -> bool:
        return ctx.kind == "email"

    async def run(self, ctx: ScanContext) -> list[FindingDraft]:
        local, _, domain = ctx.target.partition("@")
        findings: list[FindingDraft] = []

        mx_records, provider = await self._mail_routing(domain)
        findings.append(
            draft(
                "email",
                "high" if not mx_records else "info",
                "Domain has no MX records"
                if not mx_records
                else f"Mail is handled by {provider or 'the domain itself'}",
                "Without MX records the domain cannot receive email at all."
                if not mx_records
                else "MX records are the public routing table for inbound mail.",
                domain=domain,
                provider=provider,
                mx=[{"preference": pref, "host": host} for pref, host in mx_records[:10]],
            )
        )

        spf, dmarc_policy = await self._mail_policy(domain)
        if not spf:
            findings.append(
                draft(
                    "email",
                    "medium",
                    "Domain has no SPF record",
                    "Anyone can send mail claiming to be this domain.",
                    domain=domain,
                )
            )
        if dmarc_policy is None:
            findings.append(
                draft(
                    "email",
                    "medium",
                    "Domain has no DMARC policy",
                    "Receivers get no instruction for spoofed mail from this domain.",
                    domain=domain,
                )
            )
        elif dmarc_policy == "none":
            findings.append(
                draft(
                    "email",
                    "low",
                    "DMARC monitors but does not enforce",
                    "p=none only reports spoofing; it does not block it.",
                    domain=domain,
                )
            )

        if domain in DISPOSABLE_DOMAINS:
            findings.append(
                draft(
                    "email",
                    "medium",
                    "Disposable email domain",
                    "The address belongs to a throwaway provider; it can vanish without notice.",
                    domain=domain,
                )
            )

        if local in ROLE_ADDRESSES:
            findings.append(
                draft(
                    "email",
                    "low",
                    f"Role address ({local}@)",
                    "Shared inboxes such as this are common phishing targets and "
                    "rarely have a single accountable owner.",
                    local=local,
                )
            )

        findings.extend(await self._gravatar(ctx))
        findings.extend(await self._github(ctx))
        if ctx.options.get("include_breach_checks", True):
            findings.extend(await self._breaches(ctx))
            findings.extend(await self._hunter(ctx))

        linked = any(finding.data.get("accounts") for finding in findings)
        if not linked:
            findings.append(
                draft(
                    "email",
                    "info",
                    "No public accounts linked to this email",
                    "Checked Gravatar and public GitHub commit metadata. Services that "
                    "only expose registration through a login form are not enumerated.",
                )
            )

        if not any(finding.severity.value in {"high", "medium", "low"} for finding in findings):
            findings.append(
                draft(
                    "email",
                    "info",
                    "Email passes public checks",
                    "Routing, policy and identity checks found no public issues.",
                )
            )

        ctx.notes["email"] = {"domain": domain, "provider": provider}
        return findings

    # ------------------------------------------------------------------ DNS
    async def _resolver(self) -> dns.asyncresolver.Resolver:
        resolver = dns.asyncresolver.Resolver()
        resolver.timeout = 4.0
        resolver.lifetime = 8.0
        return resolver

    async def _mail_routing(self, domain: str) -> tuple[list[tuple[int, str]], str | None]:
        resolver = await self._resolver()
        try:
            answer = await resolver.resolve(domain, "MX", raise_on_no_answer=False)
        except dns.exception.DNSException:
            return [], None

        records: list[tuple[int, str]] = []
        if answer is not None and answer.rrset is not None:
            for rdata in answer:
                records.append(
                    (int(rdata.preference), rdata.exchange.to_text().rstrip(".").lower())
                )
        records.sort()

        provider = None
        joined = " ".join(host for _, host in records)
        for label, markers in PROVIDER_PATTERNS:
            if any(marker in joined for marker in markers):
                provider = label
                break
        return records, provider

    async def _mail_policy(self, domain: str) -> tuple[str | None, str | None]:
        resolver = await self._resolver()
        spf = None
        try:
            txt = await resolver.resolve(domain, "TXT", raise_on_no_answer=False)
            for rdata in txt if txt is not None and txt.rrset is not None else []:
                value = rdata.to_text().strip('"')
                if value.lower().startswith("v=spf1"):
                    spf = value
                    break
        except dns.exception.DNSException:
            pass

        policy = None
        try:
            dmarc = await resolver.resolve(f"_dmarc.{domain}", "TXT", raise_on_no_answer=False)
            for rdata in dmarc if dmarc is not None and dmarc.rrset is not None else []:
                value = rdata.to_text().strip('"')
                if value.lower().startswith("v=dmarc1"):
                    marker = "p="
                    index = value.lower().find(marker)
                    if index != -1:
                        policy = value[index + len(marker) :].split(";")[0].strip().lower()
                    else:
                        policy = "none"
                    break
        except dns.exception.DNSException:
            pass

        return spf, policy

    # -------------------------------------------------------------- gravatar
    async def _gravatar(self, ctx: ScanContext) -> list[FindingDraft]:
        if not ctx.settings.email_check_gravatar:
            return []

        digest = _md5(ctx.target)
        try:
            avatar = await ctx.http.get(
                GRAVATAR_AVATAR.format(hash=digest), timeout=8.0, follow_redirects=True
            )
        except (httpx.HTTPError, TimeoutError):
            return []
        if avatar.status_code != 200:
            return [
                draft(
                    "email",
                    "info",
                    "No public Gravatar profile",
                    "The address has no avatar attached to it.",
                )
            ]

        findings = [
            draft(
                "email",
                "info",
                "Public Gravatar profile found",
                "Gravatar profiles are public by design and often link other accounts.",
                gravatar_url=f"https://gravatar.com/{digest}",
            )
        ]

        try:
            profile = await ctx.http.get(GRAVATAR_PROFILE.format(hash=digest), timeout=8.0)
            profile.raise_for_status()
            entry = profile.json().get("entry", [{}])[0]
        except (httpx.HTTPError, ValueError, KeyError, IndexError, TypeError):
            return findings

        accounts = [
            {
                "domain": str(account.get("domain", ""))[:80],
                "username": str(account.get("username", ""))[:80],
                "url": str(account.get("url", ""))[:300],
            }
            for account in entry.get("accounts", [])
            if isinstance(account, dict)
        ][:25]

        findings[0] = draft(
            "email",
            "info",
            "Public Gravatar profile found",
            "Gravatar profiles are public by design and often link other accounts.",
            gravatar_url=f"https://gravatar.com/{digest}",
            display_name=_short(entry.get("displayName"), 120),
            about_me=_short(entry.get("aboutMe")),
            accounts=accounts,
        )
        if accounts:
            findings.append(
                draft(
                    "email",
                    "info",
                    f"Gravatar links {len(accounts)} other account(s)",
                    "These links are published by the address owner on Gravatar.",
                    accounts=accounts,
                )
            )
        return findings

    # ----------------------------------------------------------------- GitHub
    async def _github(self, ctx: ScanContext) -> list[FindingDraft]:
        if not ctx.settings.email_check_github:
            return []
        try:
            response = await ctx.http.get(
                GITHUB_COMMITS,
                params={"q": f"author-email:{ctx.target}", "per_page": 20},
                headers={"Accept": "application/vnd.github+json"},
                timeout=10.0,
            )
        except (httpx.HTTPError, TimeoutError):
            return []

        if response.status_code != 200:
            return []

        try:
            items = response.json().get("items", [])
        except (ValueError, AttributeError):
            return []
        if not isinstance(items, list):
            return []

        accounts: dict[str, dict[str, str]] = {}
        for item in items:
            if not isinstance(item, dict):
                continue
            author = item.get("author") or {}
            login = str(author.get("login") or "").strip()
            if not login or login in accounts:
                continue
            commit_author = (item.get("commit") or {}).get("author") or {}
            accounts[login] = {
                "domain": "github.com",
                "username": login,
                "name": str(commit_author.get("name") or "")[:120],
                "url": f"https://github.com/{login}",
                "avatar": str(author.get("avatar_url") or "")[:300],
            }

        if not accounts:
            return []

        values = list(accounts.values())[:10]
        noun = "account" if len(values) == 1 else "accounts"
        return [
            draft(
                "email",
                "info",
                f"GitHub linked {len(values)} {noun} to this email",
                "Public commit metadata on GitHub lists this address as the author email.",
                source="github",
                accounts=values,
            )
        ]

    # ------------------------------------------------------------------- HIBP
    async def _breaches(self, ctx: ScanContext) -> list[FindingDraft]:
        settings = ctx.settings
        if not settings.hibp_api_key:
            return []
        try:
            response = await ctx.http.get(
                HIBP_BREACHES.format(email=ctx.target),
                headers={
                    "hibp-api-key": settings.hibp_api_key,
                    "user-agent": settings.user_agent,
                },
                timeout=10.0,
            )
        except (httpx.HTTPError, TimeoutError):
            return []

        if response.status_code == 404:
            return [
                draft(
                    "email",
                    "info",
                    "No known data breaches",
                    "Have I Been Pwned has no record for this address.",
                    source="haveibeenpwned",
                )
            ]
        if response.status_code != 200:
            return []

        try:
            breaches = response.json()
        except ValueError:
            return []

        entries = [
            {
                "name": str(item.get("Name", ""))[:100],
                "date": str(item.get("BreachDate", ""))[:20],
                "accounts": int(item.get("PwnCount", 0)),
                "data": [str(value)[:40] for value in item.get("DataClasses", [])][:10],
            }
            for item in breaches
            if isinstance(item, dict)
        ][:25]
        passwords = any(
            "password" in value.lower() for entry in entries for value in entry.get("data", [])
        )
        return [
            draft(
                "email",
                "high" if passwords else "medium",
                f"Email appears in {len(entries)} known breach(es)",
                "Change the password anywhere it was reused and enable 2FA.",
                source="haveibeenpwned",
                breaches=entries,
            )
        ]

    # ------------------------------------------------------------------ Hunter
    async def _hunter(self, ctx: ScanContext) -> list[FindingDraft]:
        settings = ctx.settings
        if not settings.hunter_api_key:
            return []
        try:
            response = await ctx.http.get(
                HUNTER_VERIFY,
                params={"email": ctx.target, "api_key": settings.hunter_api_key},
                timeout=10.0,
            )
            response.raise_for_status()
            data: dict[str, Any] = response.json().get("data", {})
        except (httpx.HTTPError, ValueError, AttributeError):
            return []

        result = str(data.get("result", "unknown"))
        if result not in {"deliverable", "undeliverable", "risky", "unknown"}:
            return []
        return [
            draft(
                "email",
                "info",
                f"Deliverability check: {result}",
                "Third-party SMTP verification, not a guarantee that a human reads it.",
                source="hunter",
                result=result,
                score=data.get("score"),
                disposable=bool(data.get("disposable")),
                webmail=bool(data.get("webmail")),
                accept_all=bool(data.get("accept_all")),
            )
        ]
