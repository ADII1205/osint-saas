from __future__ import annotations

import ipaddress
import re

import dns.asyncresolver

from .config import get_settings

# A conservative hostname pattern: labels of 1-63 chars, at least one dot, alpha TLD.
_DOMAIN_RE = re.compile(
    r"^(?=.{4,255}$)(?!-)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+(?:[a-z]{2,63})$"
)

# Local parts we accept before the @. Deliberately strict: no quoted locals.
_EMAIL_LOCAL_RE = re.compile(r"^[a-z0-9!#$%&'*+/=?^_`{|}~-]+(?:\.[a-z0-9!#$%&'*+/=?^_`{|}~-]+)*$")

# Platform handles: letters, digits, dot, dash, underscore; 1-39 chars.
_USERNAME_RE = re.compile(r"^[a-z0-9](?:[a-z0-9._-]{0,37}[a-z0-9])?$")

_BLOCKED_HOSTNAMES = {
    "localhost",
    "localhost.localdomain",
    "ip6-localhost",
    "metadata.google.internal",
    "instance-data",
    "metadata",
}


class InvalidTarget(ValueError):
    """Raised when a scan target is malformed or points somewhere unsafe."""


def _normalize_domain(value: str) -> str:
    try:
        ascii_value = value.encode("idna").decode("ascii")
    except UnicodeError as exc:
        raise InvalidTarget("That international domain can't be encoded.") from exc
    if not _DOMAIN_RE.match(ascii_value):
        raise InvalidTarget("That doesn't look like a domain name (example.com).")
    return ascii_value


def normalize_target(raw: str) -> tuple[str, str]:
    """Returns (target, kind) where kind is domain, ip, email or username."""
    value = (raw or "").strip().lower()
    if not value:
        raise InvalidTarget("Enter a domain, IP address, email or @handle.")
    if "://" in value:
        raise InvalidTarget("Pass a bare hostname, not a URL (drop https://).")
    if any(ch in value for ch in "/?# \t\r\n"):
        raise InvalidTarget("That contains characters a target can't have.")

    if value.startswith("@"):
        handle = value[1:].lstrip("@")
        if not _USERNAME_RE.match(handle):
            raise InvalidTarget("Handles are 1-39 letters, digits, dots, dashes or underscores.")
        return handle, "username"

    if "@" in value:
        local, _, domain = value.partition("@")
        if not local or len(local) > 64 or not _EMAIL_LOCAL_RE.match(local):
            raise InvalidTarget("That email local part isn't valid.")
        return f"{local}@{_normalize_domain(domain)}", "email"

    value = value.rstrip(".")
    if any(ch in value for ch in "@"):
        raise InvalidTarget("That contains characters a hostname can't have.")

    try:
        address = ipaddress.ip_address(value)
    except ValueError:
        pass
    else:
        if not address.is_global and not get_settings().allow_private_targets:
            raise InvalidTarget("That IP is not publicly routable.")
        return str(address), "ip"

    return _normalize_domain(value), "domain"


def target_host(target: str, kind: str) -> str:
    """The host that has to pass the SSRF guard for this target kind."""
    if kind == "email":
        return target.rpartition("@")[2]
    return target


async def assert_public_target(host: str) -> None:
    """SSRF guard: refuse targets that resolve to private or reserved space."""
    settings = get_settings()
    if settings.allow_private_targets:
        return
    if host in _BLOCKED_HOSTNAMES:
        raise InvalidTarget("That host is not allowed.")

    addresses: list[str] = []
    try:
        addresses.append(str(ipaddress.ip_address(host)))
    except ValueError:
        resolver = dns.asyncresolver.Resolver()
        resolver.lifetime = 4.0
        try:
            answers = await resolver.resolve(host, "A")
            addresses.extend(record.address for record in answers)
        except Exception:
            return
        try:
            answers6 = await resolver.resolve(host, "AAAA")
            addresses.extend(record.address for record in answers6)
        except Exception:
            pass

    for address in addresses:
        ip = ipaddress.ip_address(address)
        if not ip.is_global:
            raise InvalidTarget("That host resolves to a private or reserved address.")
