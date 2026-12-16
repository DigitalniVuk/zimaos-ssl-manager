"""Shared pytest fixtures and real X.509 certificate generators for ZimaOS SSL Manager."""

from __future__ import annotations

import sys
from datetime import datetime, timedelta, timezone
from functools import lru_cache
from pathlib import Path
from typing import Any, Callable

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID
from fastapi.testclient import TestClient

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

SAMPLE_WATCHDOG_COMPOSE = """name: telegram-watchdog
services:
  telegram-watchdog:
    container_name: telegram-watchdog
    image: ghcr.io/digitalnivuk/zimaos-telegram-watchdog:latest
    ports:
      - target: 8765
        published: "8765"
        protocol: tcp
x-casaos:
  main: telegram-watchdog
  store_app_id: telegram-watchdog
  title:
    en_US: Telegram Watchdog
  port_map: "8765"
  scheme: http
"""

SAMPLE_DISPATCHARR_COMPOSE = """name: dispatcharr
services:
  dispatcharr:
    container_name: dispatcharr
    image: ghcr.io/dispatcharr/dispatcharr:latest
    ports:
      - "9191:9191/tcp"
x-casaos:
  main: dispatcharr
  store_app_id: dispatcharr
  title:
    en_US: Dispatcharr
  port_map: "9191"
  scheme: http
"""

SAMPLE_SSL_MANAGER_COMPOSE = """name: ssl-manager
services:
  ssl-manager:
    container_name: ssl-manager
    image: ghcr.io/digitalnivuk/zimaos-ssl-manager:latest
    network_mode: host
    ports:
      - "8780:8780/tcp"
x-casaos:
  main: ssl-manager
  store_app_id: ssl-manager
  title:
    en_US: SSL Manager
  port_map: "8780"
  scheme: http
"""


@lru_cache(maxsize=4)
def _get_test_ca(staging: bool) -> tuple[ec.EllipticCurvePrivateKey, x509.Name, bytes]:
    """Create a cached synthetic Let's Encrypt-like CA key/name/cert for fast tests."""
    ca_key = ec.generate_private_key(ec.SECP256R1())
    if staging:
        ca_name = x509.Name(
            [
                x509.NameAttribute(NameOID.COUNTRY_NAME, "US"),
                x509.NameAttribute(NameOID.ORGANIZATION_NAME, "(STAGING) Let's Encrypt"),
                x509.NameAttribute(
                    NameOID.COMMON_NAME, "(STAGING) Artificial Apricot R3"
                ),
            ]
        )
    else:
        ca_name = x509.Name(
            [
                x509.NameAttribute(NameOID.COUNTRY_NAME, "US"),
                x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Let's Encrypt"),
                x509.NameAttribute(NameOID.COMMON_NAME, "R11"),
            ]
        )

    now = datetime.now(timezone.utc)
    ca_cert = (
        x509.CertificateBuilder()
        .subject_name(ca_name)
        .issuer_name(ca_name)
        .public_key(ca_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(days=365))
        .not_valid_after(now + timedelta(days=3650))
        .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
        .sign(ca_key, hashes.SHA256())
    )
    ca_pem = ca_cert.public_bytes(serialization.Encoding.PEM)
    return ca_key, ca_name, ca_pem


def generate_test_cert(
    *,
    domain: str = "peric-net.duckdns.org",
    wildcard: bool = True,
    sans: list[str] | None = None,
    self_signed: bool = False,
    staging: bool = False,
    valid_days: int = 89,
    include_chain: bool = False,
    now: datetime | None = None,
) -> tuple[bytes, bytes]:
    """Generate a real X.509 PEM certificate (or fullchain) and matching EC private key.

    Returns ``(cert_pem, key_pem)``.
    """
    current = now or datetime.now(timezone.utc)
    if current.tzinfo is None:
        current = current.replace(tzinfo=timezone.utc)

    leaf_key = ec.generate_private_key(ec.SECP256R1())
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, domain)])

    if sans is None:
        resolved_sans = [domain]
        if wildcard and not domain.startswith("*."):
            resolved_sans.append(f"*.{domain}")
    else:
        resolved_sans = list(sans)

    if valid_days >= 0:
        not_before = current - timedelta(hours=1)
        # Add 12 hours so delta.days reliably equals valid_days during test execution.
        not_after = current + timedelta(days=valid_days, hours=12)
    else:
        not_after = current + timedelta(days=valid_days)
        not_before = not_after - timedelta(days=90)

    if self_signed:
        issuer = subject
        signing_key = leaf_key
        ca_pem = b""
    else:
        signing_key, issuer, ca_pem = _get_test_ca(staging=staging)

    builder = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(leaf_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(not_before)
        .not_valid_after(not_after)
        .add_extension(
            x509.BasicConstraints(ca=self_signed, path_length=None), critical=True
        )
    )
    if resolved_sans:
        builder = builder.add_extension(
            x509.SubjectAlternativeName([x509.DNSName(name) for name in resolved_sans]),
            critical=False,
        )

    cert = builder.sign(signing_key, hashes.SHA256())
    cert_pem = cert.public_bytes(serialization.Encoding.PEM)
    if include_chain and ca_pem:
        cert_pem = cert_pem + ca_pem

    key_pem = leaf_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )
    return cert_pem, key_pem


@pytest.fixture
def cert_factory() -> Callable[..., tuple[bytes, bytes]]:
    """Return helper for generating real X.509 PEM cert/key pairs."""
    return generate_test_cert


@pytest.fixture
def isolated_env(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> dict[str, Any]:
    """Create isolated CONFIG_DIR, CERTS_DIR, ZIMAOS_SSL_DIR, and ZIMAOS_APPS_DIR."""
    config_dir = tmp_path / "config"
    certs_dir = tmp_path / "certs"
    zimaos_ssl_dir = tmp_path / "zimaos-ssl"
    zimaos_apps_dir = tmp_path / "zimaos-apps"

    config_dir.mkdir(parents=True, exist_ok=True)
    certs_dir.mkdir(parents=True, exist_ok=True)
    zimaos_ssl_dir.mkdir(parents=True, exist_ok=True)
    zimaos_apps_dir.mkdir(parents=True, exist_ok=True)

    # Pre-seed fake ZimaOS SSL directory with a real self-signed certificate.
    orig_cert_pem, orig_key_pem = generate_test_cert(
        domain="zimaos.local",
        wildcard=False,
        sans=["zimaos.local", "localhost"],
        self_signed=True,
        valid_days=365,
    )
    (zimaos_ssl_dir / "zimaos.local.fullchain.pem").write_bytes(orig_cert_pem)
    (zimaos_ssl_dir / "zimaos.local.key.pem").write_bytes(orig_key_pem)

    # Pre-seed fake ZimaOS apps directory with sample compose files.
    watchdog_dir = zimaos_apps_dir / "telegram-watchdog"
    watchdog_dir.mkdir(parents=True, exist_ok=True)
    (watchdog_dir / "docker-compose.yml").write_text(
        SAMPLE_WATCHDOG_COMPOSE, encoding="utf-8"
    )

    dispatcharr_dir = zimaos_apps_dir / "dispatcharr"
    dispatcharr_dir.mkdir(parents=True, exist_ok=True)
    (dispatcharr_dir / "docker-compose.yml").write_text(
        SAMPLE_DISPATCHARR_COMPOSE, encoding="utf-8"
    )

    ssl_mgr_dir = zimaos_apps_dir / "ssl-manager"
    ssl_mgr_dir.mkdir(parents=True, exist_ok=True)
    (ssl_mgr_dir / "docker-compose.yml").write_text(
        SAMPLE_SSL_MANAGER_COMPOSE, encoding="utf-8"
    )

    monkeypatch.setenv("CONFIG_DIR", str(config_dir))
    monkeypatch.setenv("CERTS_DIR", str(certs_dir))
    monkeypatch.setenv("ZIMAOS_SSL_DIR", str(zimaos_ssl_dir))
    monkeypatch.setenv("ZIMAOS_APPS_DIR", str(zimaos_apps_dir))
    monkeypatch.setenv("DOCKER_SOCKET", str(tmp_path / "nonexistent-docker.sock"))
    monkeypatch.setenv("CADDY_MANAGED", "0")
    monkeypatch.setenv("APP_PORT", "8780")

    return {
        "root": tmp_path,
        "config_dir": config_dir,
        "certs_dir": certs_dir,
        "zimaos_ssl_dir": zimaos_ssl_dir,
        "zimaos_apps_dir": zimaos_apps_dir,
        "orig_self_signed_cert": orig_cert_pem,
        "orig_self_signed_key": orig_key_pem,
    }


@pytest.fixture
def test_client(isolated_env: dict[str, Any]) -> Any:
    """Create a FastAPI TestClient bound to an isolated temporary environment."""
    from app.main import create_app

    app = create_app(
        config_dir=isolated_env["config_dir"],
        start_background_tasks=False,
    )
    with TestClient(app) as client:
        yield client
