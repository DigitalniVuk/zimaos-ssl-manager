"""X.509 PEM certificate inspection using python-cryptography (no openssl CLI needed)."""

from __future__ import annotations

import logging
from datetime import datetime, timezone
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.x509.oid import ExtensionOID, NameOID
from pydantic import BaseModel

logger = logging.getLogger(__name__)

_STAGING_MARKERS = (
    "staging",
    "fake le",
    "(stg)",
    "pretend pear",
    "artificial apricot",
    "counterfeit cashew",
    "pebble",
)


class CertInfo(BaseModel):
    """Parsed X.509 certificate metadata."""

    subject: str
    issuer: str
    sans: list[str]
    not_before: str
    not_after: str
    days_remaining: int
    is_self_signed: bool
    is_staging: bool
    is_expired: bool
    fingerprint_sha256: str
    serial_number: str


def _get_name_attr(name: x509.Name, oid: x509.ObjectIdentifier) -> str | None:
    attrs = name.get_attributes_for_oid(oid)
    if attrs:
        val = attrs[0].value
        if isinstance(val, bytes):
            return val.decode("utf-8", errors="replace")
        return str(val)
    return None


def _format_subject(name: x509.Name) -> str:
    cn = _get_name_attr(name, NameOID.COMMON_NAME)
    if cn:
        return cn
    org = _get_name_attr(name, NameOID.ORGANIZATION_NAME)
    if org:
        return org
    return name.rfc4514_string() or "Unknown"


def _format_issuer(name: x509.Name) -> str:
    cn = _get_name_attr(name, NameOID.COMMON_NAME)
    org = _get_name_attr(name, NameOID.ORGANIZATION_NAME)
    if org and cn and org.lower() != cn.lower():
        return f"{org} ({cn})"
    if cn:
        return cn
    if org:
        return org
    return name.rfc4514_string() or "Unknown"


def _is_staging_issuer(issuer: x509.Name, formatted: str) -> bool:
    haystack = f"{formatted} {issuer.rfc4514_string()}".lower()
    return any(marker in haystack for marker in _STAGING_MARKERS)


def _extract_dns_sans(cert: x509.Certificate) -> list[str]:
    seen: set[str] = set()
    sans: list[str] = []
    try:
        ext = cert.extensions.get_extension_for_oid(ExtensionOID.SUBJECT_ALTERNATIVE_NAME)
        dns_names = ext.value.get_values_for_type(x509.DNSName)
        for name in dns_names:
            if name not in seen:
                seen.add(name)
                sans.append(name)
    except x509.ExtensionNotFound:
        pass
    return sans


def _cert_utc_bounds(cert: x509.Certificate) -> tuple[datetime, datetime]:
    if hasattr(cert, "not_valid_before_utc"):
        not_before = cert.not_valid_before_utc
        not_after = cert.not_valid_after_utc
    else:
        not_before = cert.not_valid_before.replace(tzinfo=timezone.utc)
        not_after = cert.not_valid_after.replace(tzinfo=timezone.utc)
    return not_before, not_after


def inspect_pem_bytes(pem_bytes: bytes, now: datetime | None = None) -> CertInfo:
    """Parse a PEM-encoded X.509 certificate (leaf cert if fullchain bundle)."""
    cert = x509.load_pem_x509_certificate(pem_bytes)
    current = now or datetime.now(timezone.utc)
    if current.tzinfo is None:
        current = current.replace(tzinfo=timezone.utc)

    not_before, not_after = _cert_utc_bounds(cert)
    delta = not_after - current
    days_remaining = delta.days
    is_expired = current >= not_after

    subject_str = _format_subject(cert.subject)
    issuer_str = _format_issuer(cert.issuer)
    is_self_signed = cert.issuer == cert.subject
    is_staging = _is_staging_issuer(cert.issuer, issuer_str)

    fp_bytes = cert.fingerprint(hashes.SHA256())
    fingerprint = ":".join(f"{b:02X}" for b in fp_bytes)
    serial_hex = format(cert.serial_number, "X")

    return CertInfo(
        subject=subject_str,
        issuer=issuer_str,
        sans=_extract_dns_sans(cert),
        not_before=not_before.isoformat().replace("+00:00", "Z"),
        not_after=not_after.isoformat().replace("+00:00", "Z"),
        days_remaining=days_remaining,
        is_self_signed=is_self_signed,
        is_staging=is_staging,
        is_expired=is_expired,
        fingerprint_sha256=fingerprint,
        serial_number=serial_hex,
    )


def inspect_cert_file(path: Path | str, now: datetime | None = None) -> CertInfo | None:
    """Inspect a PEM certificate file on disk, returning None if absent or unreadable."""
    cert_path = Path(path)
    if not cert_path.is_file():
        return None
    try:
        return inspect_pem_bytes(cert_path.read_bytes(), now=now)
    except Exception as exc:
        logger.warning("Failed to parse certificate at %s: %s", cert_path, exc)
        return None


def validate_key_matches_cert(cert_pem: bytes, key_pem: bytes) -> bool:
    """Return True if the private key matches the leaf certificate's public key."""
    try:
        cert = x509.load_pem_x509_certificate(cert_pem)
        key = serialization.load_pem_private_key(key_pem, password=None)
        cert_pub = cert.public_key().public_bytes(
            serialization.Encoding.DER,
            serialization.PublicFormat.SubjectPublicKeyInfo,
        )
        key_pub = key.public_key().public_bytes(
            serialization.Encoding.DER,
            serialization.PublicFormat.SubjectPublicKeyInfo,
        )
        return cert_pub == key_pub
    except Exception:
        return False
