from __future__ import annotations

import asyncio
import contextlib
import ssl
from datetime import UTC, datetime

import certifi
from cryptography import x509
from cryptography.x509.oid import NameOID

from .base import FindingDraft, ScanContext, Scanner, ScannerError, draft

WEAK_CIPHER_MARKERS = ("RC4", "3DES", "DES-CBC3", "NULL", "EXPORT")
WEAK_VERSIONS = {"SSLv3", "TLSv1", "TLSv1.1"}


async def _handshake(host: str, *, verify: bool, timeout: float):  # noqa: ASYNC109
    # Python's default trust store is empty on some Windows builds; certifi
    # ships a current Mozilla bundle and is already installed via httpx.
    try:
        context = ssl.create_default_context(cafile=certifi.where())
    except (OSError, ssl.SSLError):
        context = ssl.create_default_context()
    if not verify:
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
    _reader, writer = await asyncio.wait_for(
        asyncio.open_connection(host, 443, ssl=context, server_hostname=host), timeout
    )
    try:
        ssl_object = writer.get_extra_info("ssl_object")
        der = ssl_object.getpeercert(binary_form=True)
        return der, ssl_object.version(), ssl_object.cipher()
    finally:
        writer.close()
        with contextlib.suppress(ssl.SSLError, OSError):
            await writer.wait_closed()


class TlsScanner(Scanner):
    key = "tls"
    label = "TLS certificate"
    category = "tls"
    weight = 10

    async def run(self, ctx: ScanContext) -> list[FindingDraft]:
        findings: list[FindingDraft] = []
        timeout = min(ctx.settings.scanner_timeout_seconds, 15.0)

        der = None
        version = cipher = None
        try:
            der, version, cipher = await _handshake(ctx.target, verify=True, timeout=timeout)
        except ssl.SSLCertVerificationError as exc:
            findings.append(
                draft(
                    "tls",
                    "high",
                    "Invalid certificate chain",
                    f"Browsers will warn visitors: {exc.verify_message or exc.reason}.",
                )
            )
            try:
                der, version, cipher = await _handshake(ctx.target, verify=False, timeout=timeout)
            except Exception as retry_exc:
                raise ScannerError(f"TLS endpoint unreachable: {retry_exc}") from retry_exc
        except (TimeoutError, OSError) as exc:
            raise ScannerError(f"No TLS endpoint on port 443 ({exc.__class__.__name__}).") from exc

        if der is None:
            raise ScannerError("TLS handshake produced no certificate.")

        try:
            cert = x509.load_der_x509_certificate(der)
        except ValueError as exc:
            raise ScannerError("Could not parse the presented certificate.") from exc

        not_after = cert.not_valid_after_utc
        days_left = (not_after - datetime.now(UTC)).days
        issuer = _name(cert.issuer)
        subject = _name(cert.subject)
        self_signed = cert.issuer == cert.subject
        sans = _san(cert)

        ctx.notes["tls"] = {
            "issuer": issuer,
            "subject": subject,
            "not_after": not_after.isoformat(),
            "sans": sans[:30],
            "version": version,
        }

        if days_left < 0:
            findings.append(
                draft(
                    "tls",
                    "critical",
                    "Certificate expired",
                    f"The certificate expired {abs(days_left)} day(s) ago; "
                    "every visitor sees a warning.",
                    expires=not_after.isoformat(),
                )
            )
        elif days_left <= 14:
            findings.append(
                draft(
                    "tls",
                    "high",
                    f"Certificate expires in {days_left} day(s)",
                    "Renew now; automation may already be failing.",
                    expires=not_after.isoformat(),
                )
            )
        elif days_left <= 30:
            findings.append(
                draft(
                    "tls",
                    "medium",
                    f"Certificate expires in {days_left} days",
                    "Schedule a renewal before expiry.",
                    expires=not_after.isoformat(),
                )
            )
        else:
            findings.append(
                draft(
                    "tls",
                    "info",
                    f"Certificate valid for {days_left} days",
                    f"Issued by {issuer}.",
                    expires=not_after.isoformat(),
                    issuer=issuer,
                    subject=subject,
                    sans=sans[:30],
                    version=version,
                )
            )

        if self_signed:
            findings.append(
                draft(
                    "tls",
                    "medium",
                    "Self-signed certificate",
                    "No public CA vouches for this certificate, so clients cannot "
                    "verify authenticity.",
                )
            )

        if version in WEAK_VERSIONS:
            findings.append(
                draft(
                    "tls",
                    "medium",
                    f"Obsolete TLS version ({version})",
                    "TLS 1.2 or newer is the floor for a public service.",
                )
            )

        cipher_name = cipher[0] if cipher else ""
        if any(marker in cipher_name.upper() for marker in WEAK_CIPHER_MARKERS):
            findings.append(
                draft(
                    "tls",
                    "medium",
                    f"Weak cipher negotiated ({cipher_name})",
                    "Prefer AEAD ciphers.",
                )
            )

        return findings

    def supports(self, ctx: ScanContext) -> bool:
        return ctx.kind in self.kinds and bool(ctx.options.get("include_tls", True))


def _name(name: x509.Name) -> str:
    org = name.get_attributes_for_oid(NameOID.ORGANIZATION_NAME)
    common = name.get_attributes_for_oid(NameOID.COMMON_NAME)
    if org and common:
        return f"{org[0].value} ({common[0].value})"
    if common:
        return common[0].value
    return name.rfc4514_string()


def _san(cert: x509.Certificate) -> list[str]:
    try:
        extension = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName)
    except x509.ExtensionNotFound:
        return []
    return extension.value.get_values_for_type(x509.DNSName)
