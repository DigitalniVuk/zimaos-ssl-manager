"""Tests for X.509 cert inspection, ZimaOS SSL sync, and ACME lego manager."""

from __future__ import annotations

import asyncio
import json
import stat
from pathlib import Path
from typing import Any, Callable

import pytest

from app import acme_manager
from app.acme_manager import (
    LETSENCRYPT_PROD_URL,
    LETSENCRYPT_STAGING_URL,
    AcmeManager,
    build_lego_command,
    export_live_certs,
    get_lego_cert_paths,
    get_lego_state_dir,
    get_live_cert_paths,
)
from app.cert_inspector import (
    inspect_cert_file,
    inspect_pem_bytes,
    validate_key_matches_cert,
)
from app.config import AcmeConfig
from app.zimaos_sync import (
    BACKUP_DIR_NAME,
    RELOAD_TRIGGER_NAME,
    ZIMAOS_FULLCHAIN_NAME,
    ZIMAOS_PRIVKEY_NAME,
    get_zimaos_cert_status,
    sync_certs_to_zimaos,
)


# ---------------------------------------------------------------------------
# cert_inspector tests
# ---------------------------------------------------------------------------


def test_cert_inspector_self_signed(cert_factory: Callable[..., tuple[bytes, bytes]]) -> None:
    cert_pem, key_pem = cert_factory(
        domain="zimaos.local",
        wildcard=False,
        sans=["zimaos.local", "localhost"],
        self_signed=True,
        valid_days=365,
    )
    info = inspect_pem_bytes(cert_pem)
    assert info.subject == "zimaos.local"
    assert info.is_self_signed is True
    assert info.is_staging is False
    assert info.is_expired is False
    assert info.days_remaining == 365
    assert info.sans == ["zimaos.local", "localhost"]
    assert ":" in info.fingerprint_sha256
    assert info.serial_number
    assert validate_key_matches_cert(cert_pem, key_pem) is True


def test_cert_inspector_prod_and_staging_wildcard(
    cert_factory: Callable[..., tuple[bytes, bytes]],
) -> None:
    prod_pem, prod_key = cert_factory(
        domain="peric-net.duckdns.org",
        wildcard=True,
        staging=False,
        valid_days=89,
        include_chain=True,
    )
    prod_info = inspect_pem_bytes(prod_pem)
    assert prod_info.subject == "peric-net.duckdns.org"
    assert prod_info.sans == ["peric-net.duckdns.org", "*.peric-net.duckdns.org"]
    assert prod_info.is_self_signed is False
    assert prod_info.is_staging is False
    assert prod_info.is_expired is False
    assert prod_info.days_remaining == 89
    assert "Let's Encrypt" in prod_info.issuer

    stg_pem, stg_key = cert_factory(
        domain="peric-net.duckdns.org",
        wildcard=True,
        staging=True,
        valid_days=89,
        include_chain=True,
    )
    stg_info = inspect_pem_bytes(stg_pem)
    assert stg_info.is_self_signed is False
    assert stg_info.is_staging is True
    assert stg_info.is_expired is False
    assert stg_info.sans == ["peric-net.duckdns.org", "*.peric-net.duckdns.org"]

    # Cross-key mismatch should be detected.
    assert validate_key_matches_cert(prod_pem, stg_key) is False
    assert validate_key_matches_cert(prod_pem, prod_key) is True


def test_cert_inspector_expired_and_near_expiry(
    tmp_path: Path, cert_factory: Callable[..., tuple[bytes, bytes]]
) -> None:
    expired_pem, _ = cert_factory(
        domain="peric-net.duckdns.org",
        wildcard=True,
        valid_days=-5,
    )
    expired_info = inspect_pem_bytes(expired_pem)
    assert expired_info.is_expired is True
    assert expired_info.days_remaining <= -5

    near_pem, _ = cert_factory(
        domain="peric-net.duckdns.org",
        wildcard=True,
        valid_days=14,
    )
    cert_file = tmp_path / "near.pem"
    cert_file.write_bytes(near_pem)
    near_info = inspect_cert_file(cert_file)
    assert near_info is not None
    assert near_info.is_expired is False
    assert near_info.days_remaining == 14

    # Missing or corrupt files return None cleanly.
    assert inspect_cert_file(tmp_path / "does-not-exist.pem") is None
    bad_file = tmp_path / "corrupt.pem"
    bad_file.write_text("NOT A PEM CERT", encoding="utf-8")
    assert inspect_cert_file(bad_file) is None


# ---------------------------------------------------------------------------
# zimaos_sync tests
# ---------------------------------------------------------------------------


def test_zimaos_sync_backs_up_once_and_triggers_reload(
    isolated_env: dict[str, Any],
    cert_factory: Callable[..., tuple[bytes, bytes]],
) -> None:
    domain = "peric-net.duckdns.org"
    certs_dir: Path = isolated_env["certs_dir"]
    zimaos_ssl_dir: Path = isolated_env["zimaos_ssl_dir"]
    orig_cert_bytes: bytes = isolated_env["orig_self_signed_cert"]
    orig_key_bytes: bytes = isolated_env["orig_self_signed_key"]

    # Before sync: ZimaOS SSL dir has pre-seeded self-signed cert.
    pre_status = get_zimaos_cert_status(zimaos_ssl_dir)
    assert pre_status is not None
    assert pre_status.is_self_signed is True

    # Export first wildcard Let's Encrypt cert into CERTS_DIR/live/<domain>/
    cert1_pem, key1_pem = cert_factory(
        domain=domain, wildcard=True, staging=False, valid_days=85, include_chain=True
    )
    export_live_certs(domain, cert1_pem, key1_pem, certs_dir=certs_dir)

    res1 = sync_certs_to_zimaos(
        domain,
        certs_dir=certs_dir,
        zimaos_ssl_dir=zimaos_ssl_dir,
        zimaos_ssl_port=8443,
        proxy_enabled=True,
    )
    assert res1.ok is True
    assert res1.synced is True
    assert res1.backed_up is True
    assert res1.reload_triggered is True

    # Verify original self-signed backup exists and matches pre-seeded bytes exactly.
    backup_dir = zimaos_ssl_dir / BACKUP_DIR_NAME
    assert (backup_dir / ZIMAOS_FULLCHAIN_NAME).read_bytes() == orig_cert_bytes
    assert (backup_dir / ZIMAOS_PRIVKEY_NAME).read_bytes() == orig_key_bytes

    # Verify target cert and key files and permissions.
    z_fullchain = zimaos_ssl_dir / ZIMAOS_FULLCHAIN_NAME
    z_key = zimaos_ssl_dir / ZIMAOS_PRIVKEY_NAME
    d_fullchain = zimaos_ssl_dir / f"{domain}.fullchain.pem"
    d_key = zimaos_ssl_dir / f"{domain}.key.pem"

    assert z_fullchain.read_bytes() == cert1_pem
    assert z_key.read_bytes() == key1_pem
    assert d_fullchain.read_bytes() == cert1_pem
    assert d_key.read_bytes() == key1_pem
    assert stat.S_IMODE(z_fullchain.stat().st_mode) == 0o644
    assert stat.S_IMODE(z_key.stat().st_mode) == 0o600

    # Verify .reload-trigger JSON metadata.
    trigger_path = certs_dir / RELOAD_TRIGGER_NAME
    assert trigger_path.is_file()
    trigger_data = json.loads(trigger_path.read_text(encoding="utf-8"))
    assert trigger_data["domain"] == domain
    assert trigger_data["zimaos_ssl_port"] == 8443
    assert trigger_data["proxy_enabled"] is True
    assert trigger_data["updated_at"].endswith("Z")

    # Verify ZimaOS cert status now reports the Let's Encrypt wildcard cert.
    post_status = get_zimaos_cert_status(zimaos_ssl_dir)
    assert post_status is not None
    assert post_status.is_self_signed is False
    assert "*.peric-net.duckdns.org" in post_status.sans

    # Second sync with a renewed cert must NOT overwrite .backup-selfsigned/.
    cert2_pem, key2_pem = cert_factory(
        domain=domain, wildcard=True, staging=False, valid_days=89, include_chain=True
    )
    export_live_certs(domain, cert2_pem, key2_pem, certs_dir=certs_dir)

    res2 = sync_certs_to_zimaos(
        domain,
        certs_dir=certs_dir,
        zimaos_ssl_dir=zimaos_ssl_dir,
        zimaos_ssl_port=8443,
        proxy_enabled=True,
    )
    assert res2.ok is True
    assert res2.synced is True
    assert res2.backed_up is False  # Never overwrite original self-signed backup!
    assert z_fullchain.read_bytes() == cert2_pem
    assert z_key.read_bytes() == key2_pem
    assert (backup_dir / ZIMAOS_FULLCHAIN_NAME).read_bytes() == orig_cert_bytes
    assert (backup_dir / ZIMAOS_PRIVKEY_NAME).read_bytes() == orig_key_bytes


def test_zimaos_sync_missing_certs_fails_gracefully(isolated_env: dict[str, Any]) -> None:
    res = sync_certs_to_zimaos(
        "peric-net.duckdns.org",
        certs_dir=isolated_env["certs_dir"],
        zimaos_ssl_dir=isolated_env["zimaos_ssl_dir"],
    )
    assert res.ok is False
    assert res.synced is False
    assert res.error


# ---------------------------------------------------------------------------
# acme_manager tests
# ---------------------------------------------------------------------------


def test_build_lego_command_duckdns_staging_and_prod(tmp_path: Path) -> None:
    token = "super-secret-duckdns-token-12345"
    cfg = AcmeConfig(
        provider="duckdns",
        domain="peric-net.duckdns.org",
        include_wildcard=True,
        email="admin@example.com",
        dns_token=token,
        staging=True,
        propagation_seconds=45,
    )

    argv_stg, env_stg = build_lego_command(
        cfg, lego_dir=tmp_path / "stg", action="run", staging=True
    )
    assert "--dns" in argv_stg
    assert argv_stg[argv_stg.index("--dns") + 1] == "duckdns"
    assert "--server" in argv_stg
    assert argv_stg[argv_stg.index("--server") + 1] == LETSENCRYPT_STAGING_URL
    assert "--dns.resolvers" in argv_stg
    assert "--dns.propagation.wait" in argv_stg
    assert argv_stg[argv_stg.index("--dns.propagation.wait") + 1] == "45s"

    # Both apex and wildcard domains must be passed via -d; lego v5 puts 'run' before flags.
    domain_args = [
        argv_stg[i + 1] for i, a in enumerate(argv_stg) if a == "-d"
    ]
    assert domain_args == ["peric-net.duckdns.org", "*.peric-net.duckdns.org"]
    assert "run" in argv_stg
    assert argv_stg.index("run") < argv_stg.index("--accept-tos")

    # Secret token MUST be passed via env, NEVER in argv!
    assert env_stg["DUCKDNS_TOKEN"] == token
    assert all(token not in arg for arg in argv_stg)

    # Production URL when staging=False.
    argv_prod, env_prod = build_lego_command(
        cfg, lego_dir=tmp_path / "prod", action="run", staging=False
    )
    assert argv_prod[argv_prod.index("--server") + 1] == LETSENCRYPT_PROD_URL
    assert env_prod["DUCKDNS_TOKEN"] == token
    assert all(token not in arg for arg in argv_prod)


def test_build_lego_command_cloudflare_and_http01(tmp_path: Path) -> None:
    cf_token = "cf-secret-token-987654"
    cf_cfg = AcmeConfig(
        provider="cloudflare",
        domain="example.com",
        include_wildcard=True,
        email="ops@example.com",
        dns_token=cf_token,
    )
    argv_cf, env_cf = build_lego_command(cf_cfg, lego_dir=tmp_path / "cf")
    assert argv_cf[argv_cf.index("--dns") + 1] == "cloudflare"
    assert env_cf["CF_DNS_API_TOKEN"] == cf_token
    assert all(cf_token not in arg for arg in argv_cf)

    http_cfg = AcmeConfig(
        provider="http01",
        domain="example.com",
        include_wildcard=True,
        email="ops@example.com",
        dns_token="",
    )
    argv_http, env_http = build_lego_command(http_cfg, lego_dir=tmp_path / "http")
    assert "--http" in argv_http
    assert "--dns" not in argv_http
    domain_args = [argv_http[i + 1] for i, a in enumerate(argv_http) if a == "-d"]
    assert domain_args == ["example.com"]
    assert env_http == {}


@pytest.mark.asyncio
async def test_acme_manager_issue_mocks_lego_redacts_token_and_exports_pems(
    isolated_env: dict[str, Any],
    cert_factory: Callable[..., tuple[bytes, bytes]],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    secret_token = "duckdns-very-secret-token-9999"
    domain = "peric-net.duckdns.org"
    config_dir: Path = isolated_env["config_dir"]
    certs_dir: Path = isolated_env["certs_dir"]

    generated_cert, generated_key = cert_factory(
        domain=domain, wildcard=True, staging=True, valid_days=89, include_chain=True
    )

    captured: dict[str, Any] = {}

    class _FakeProc:
        returncode = 0

        async def communicate(self) -> tuple[bytes, bytes]:
            # Intentionally echo the token in stdout/stderr to verify redaction.
            return (
                f"Obtained cert for {domain} using token {secret_token}\n".encode(),
                f"debug DUCKDNS_TOKEN={secret_token}\n".encode(),
            )

        def kill(self) -> None:
            pass

        async def wait(self) -> int:
            return 0

    async def _fake_exec(*argv: str, **kwargs: Any) -> _FakeProc:
        captured["argv"] = list(argv)
        captured["env"] = dict(kwargs.get("env") or {})
        lego_path = Path(argv[argv.index("--path") + 1])
        crt_path, key_path = get_lego_cert_paths(lego_path, domain)
        crt_path.parent.mkdir(parents=True, exist_ok=True)
        crt_path.write_bytes(generated_cert)
        key_path.write_bytes(generated_key)
        return _FakeProc()

    monkeypatch.setattr(asyncio, "create_subprocess_exec", _fake_exec)

    mgr = AcmeManager(config_dir=config_dir, certs_dir=certs_dir)
    cfg = AcmeConfig(
        provider="duckdns",
        domain=domain,
        include_wildcard=True,
        email="owner@example.com",
        dns_token=secret_token,
        staging=True,
    )

    res = await mgr.issue_certificate(cfg)
    assert res.ok is True
    assert res.action == "issue"
    assert res.staging is True
    assert res.cert is not None
    assert res.cert.is_staging is True
    assert "*.peric-net.duckdns.org" in res.cert.sans

    # Verify CLI invocation & env isolation.
    argv = captured["argv"]
    env = captured["env"]
    assert "--dns" in argv and argv[argv.index("--dns") + 1] == "duckdns"
    assert LETSENCRYPT_STAGING_URL in argv
    assert "peric-net.duckdns.org" in argv
    assert "*.peric-net.duckdns.org" in argv
    assert env["DUCKDNS_TOKEN"] == secret_token
    assert all(secret_token not in a for a in argv)

    # Verify secret token is redacted from logs.
    assert secret_token not in res.log
    assert "[REDACTED]" in res.log

    # Verify exported live PEMs & file modes.
    live_fullchain, live_privkey = get_live_cert_paths(domain, certs_dir=certs_dir)
    assert live_fullchain.read_bytes() == generated_cert
    assert live_privkey.read_bytes() == generated_key
    assert stat.S_IMODE(live_fullchain.stat().st_mode) == 0o644
    assert stat.S_IMODE(live_privkey.stat().st_mode) == 0o600


@pytest.mark.asyncio
async def test_acme_manager_check_and_renew_if_due(
    isolated_env: dict[str, Any],
    cert_factory: Callable[..., tuple[bytes, bytes]],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    domain = "peric-net.duckdns.org"
    config_dir: Path = isolated_env["config_dir"]
    certs_dir: Path = isolated_env["certs_dir"]
    mgr = AcmeManager(config_dir=config_dir, certs_dir=certs_dir)
    cfg = AcmeConfig(
        provider="duckdns",
        domain=domain,
        include_wildcard=True,
        email="owner@example.com",
        dns_token="duckdns-token-check-renew",
        staging=False,
        renew_before_days=30,
    )

    invocations: list[list[str]] = []
    renewed_cert, renewed_key = cert_factory(
        domain=domain, wildcard=True, staging=False, valid_days=89
    )

    class _FakeProc:
        returncode = 0

        async def communicate(self) -> tuple[bytes, bytes]:
            return (b"renewed successfully\n", b"")

        def kill(self) -> None:
            pass

        async def wait(self) -> int:
            return 0

    async def _fake_exec(*argv: str, **kwargs: Any) -> _FakeProc:
        invocations.append(list(argv))
        lego_path = Path(argv[argv.index("--path") + 1])
        crt_path, key_path = get_lego_cert_paths(lego_path, domain)
        crt_path.parent.mkdir(parents=True, exist_ok=True)
        crt_path.write_bytes(renewed_cert)
        key_path.write_bytes(renewed_key)
        return _FakeProc()

    monkeypatch.setattr(asyncio, "create_subprocess_exec", _fake_exec)

    # 1) >30 days remaining -> skips renewal without running lego.
    fresh_cert, fresh_key = cert_factory(
        domain=domain, wildcard=True, staging=False, valid_days=60
    )
    export_live_certs(domain, fresh_cert, fresh_key, certs_dir=certs_dir)

    skip_res = await mgr.check_and_renew_if_due(cfg)
    assert skip_res.ok is True
    assert skip_res.action == "skip"
    assert skip_res.renewed is False
    assert len(invocations) == 0

    # 2) <=30 days remaining -> triggers renewal via lego.
    expiring_cert, expiring_key = cert_factory(
        domain=domain, wildcard=True, staging=False, valid_days=20
    )
    export_live_certs(domain, expiring_cert, expiring_key, certs_dir=certs_dir)

    # Seed existing lego state so action becomes "renew".
    lego_dir = get_lego_state_dir(staging=False, config_dir=config_dir)
    crt_state, key_state = get_lego_cert_paths(lego_dir, domain)
    crt_state.parent.mkdir(parents=True, exist_ok=True)
    crt_state.write_bytes(expiring_cert)
    key_state.write_bytes(expiring_key)

    renew_res = await mgr.check_and_renew_if_due(cfg)
    assert renew_res.ok is True
    assert renew_res.action == "renew"
    assert renew_res.renewed is True
    assert len(invocations) == 1
    assert "run" in invocations[0]
    assert "--renew-days" in invocations[0]
    assert invocations[0][invocations[0].index("--renew-days") + 1] == "30"
    assert renew_res.cert is not None
    assert renew_res.cert.days_remaining == 89

    # 3) >30 days remaining with force=True -> renews anyway with --renew-force.
    force_res = await mgr.check_and_renew_if_due(cfg, force=True)
    assert force_res.ok is True
    assert force_res.renewed is True
    assert len(invocations) == 2
    assert "--renew-force" in invocations[1]


@pytest.mark.asyncio
async def test_acme_manager_redacts_token_on_lego_failure(
    isolated_env: dict[str, Any],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    secret_token = "duckdns-failure-secret-xyz"
    mgr = AcmeManager(
        config_dir=isolated_env["config_dir"],
        certs_dir=isolated_env["certs_dir"],
    )
    cfg = AcmeConfig(
        provider="duckdns",
        domain="peric-net.duckdns.org",
        email="owner@example.com",
        dns_token=secret_token,
        staging=True,
    )

    class _FailProc:
        returncode = 1

        async def communicate(self) -> tuple[bytes, bytes]:
            return (b"", f"duckdns API error for token={secret_token}\n".encode())

        def kill(self) -> None:
            pass

        async def wait(self) -> int:
            return 1

    async def _fake_fail(*argv: str, **kwargs: Any) -> _FailProc:
        return _FailProc()

    monkeypatch.setattr(asyncio, "create_subprocess_exec", _fake_fail)

    res = await mgr.issue_certificate(cfg)
    assert res.ok is False
    assert secret_token not in res.log
    assert res.error is not None and secret_token not in res.error
    assert "[REDACTED]" in res.error
    assert acme_manager.validate_acme_config(cfg) is None
