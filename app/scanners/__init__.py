from __future__ import annotations

from .base import FindingDraft, ScanContext, Scanner, ScannerError, draft
from .dns import DnsScanner, ReverseDnsScanner
from .email import EmailScanner
from .exposure import ExposureScanner
from .http import HttpScanner
from .subdomains import SubdomainScanner
from .tech import TechScanner
from .tls import TlsScanner
from .username import UsernameScanner
from .whois import WhoisScanner

__all__ = [
    "FindingDraft",
    "ScanContext",
    "Scanner",
    "ScannerError",
    "default_scanners",
    "draft",
]

# Scan options that turn individual scanners off.
OPTION_FLAGS = {
    "whois": "include_whois",
    "subdomains": "include_subdomains",
    "exposure": "include_exposure_checks",
    "tls": "include_tls",
}


def default_scanners() -> list[Scanner]:
    """Ordered cheapest-first so the UI fills in quickly."""
    return [
        DnsScanner(),
        ReverseDnsScanner(),
        TlsScanner(),
        HttpScanner(),
        TechScanner(),
        ExposureScanner(),
        WhoisScanner(),
        SubdomainScanner(),
        EmailScanner(),
        UsernameScanner(),
    ]


def enabled(scanner: Scanner, ctx: ScanContext) -> bool:
    if not scanner.supports(ctx):
        return False
    flag = OPTION_FLAGS.get(scanner.key)
    return bool(ctx.options.get(flag, True)) if flag else True
