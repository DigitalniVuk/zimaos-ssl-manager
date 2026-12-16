"""ACME Let's Encrypt certificate manager powered by the lego CLI."""

from __future__ import annotations

import asyncio
import logging
import os
import shlex
from pathlib import Path
from typing import Any, Literal

from pydantic import BaseModel

from app.cert_inspector import CertInfo, inspect_cert_file
from app.config import (
    AcmeConfig,
    atomic_write_bytes,
    get_certs_dir,
    get_config_dir,
    get_lego_bin,
    is_valid_domain,
    redact_secrets,
    sanitize_domain,
)

logger = logging.getLogger(__name__)

LETSENCRYPT_PROD_URL = "https://acme-v02.api.letsencrypt.org/directory"
LETSENCRYPT_STAGING_URL = "https://acme-staging-v02.api.letsencrypt.org/directory"
DEFAULT_DNS_RESOLVER = "1.1.1.1:53"
DEFAULT_LEGO_TIMEOUT = 300

DNS_PROVIDERS: dict[str, dict[str, Any]] = {
    "duckdns": {
        "label": "DuckDNS (DNS-01)",
        "challenge": "dns-01",
        "lego_dns": "duckdns",
        "token_env": "DUCKDNS_TOKEN",
        "supports_wildcard": True,
    },
    "cloudflare": {
        "label": "Cloudflare (DNS-01)",
        "challenge": "dns-01",
        "lego_dns": "cloudflare",
        "token_env": "CF_DNS_API_TOKEN",
        "supports_wildcard": True,
    },
    "http01": {
        "label": "HTTP-01 (Port 80)",
        "challenge": "http-01",
        "lego_dns": None,
        "token_env": None,
        "supports_wildcard": False,
    },
}


class AcmeResult(BaseModel):
    """Structured result of an ACME issue/renew/check operation."""

    ok: bool
    action: Literal["issue", "renew", "skip"]
    staging: bool
    domain: str
    renewed: bool = False
    cert: CertInfo | None = None
    fullchain_path: str | None = None
    privkey_path: str | None = None
    log: str = ""
    error: str | None = None


def get_live_cert_paths(
    domain: str, certs_dir: Path | str | None = None
) -> tuple[Path, Path]:
    """Return (fullchain.pem, privkey.pem) paths under CERTS_DIR/live/<domain>/."""
    base = get_certs_dir(certs_dir)
    clean = sanitize_domain(domain)
    live_dir = base / "live" / clean
    return live_dir / "fullchain.pem", live_dir / "privkey.pem"


def get_lego_state_dir(
    staging: bool, config_dir: Path | str | None = None
) -> Path:
    """Return isolated lego state directory separated by staging vs production."""
    base = get_config_dir(config_dir)
    env_name = "staging" if staging else "production"
    return base / "lego" / env_name


def get_lego_cert_paths(lego_dir: Path, domain: str) -> tuple[Path, Path]:
    """Return expected lego certificate and key paths for a domain."""
    clean = sanitize_domain(domain)
    sanitized = clean.replace("*", "_")
    certs_subdir = lego_dir / "certificates"
    return certs_subdir / f"{sanitized}.crt", certs_subdir / f"{sanitized}.key"


def export_live_certs(
    domain: str,
    fullchain_pem: bytes,
    privkey_pem: bytes,
    certs_dir: Path | str | None = None,
) -> tuple[Path, Path]:
    """Atomically write active PEM certs into CERTS_DIR/live/<domain>/."""
    fullchain_path, privkey_path = get_live_cert_paths(domain, certs_dir=certs_dir)
    atomic_write_bytes(fullchain_path, fullchain_pem, mode=0o644)
    atomic_write_bytes(privkey_path, privkey_pem, mode=0o600)
    return fullchain_path, privkey_path


def validate_acme_config(acme: AcmeConfig) -> str | None:
    """Validate ACME configuration prior to invoking lego. Returns error string or None."""
    if not is_valid_domain(acme.domain):
        return f"Invalid domain name: {acme.domain!r}"
    if not acme.email or "@" not in acme.email or "." not in acme.email.split("@", 1)[-1]:
        return "A valid ACME contact email address is required."
    provider = DNS_PROVIDERS.get(acme.provider)
    if not provider:
        return f"Unsupported ACME provider: {acme.provider!r}"
    if provider["token_env"] and not acme.dns_token.strip():
        return f"DNS API token is required for provider '{acme.provider}'."
    return None


def build_lego_command(
    acme: AcmeConfig,
    *,
    lego_dir: Path,
    action: Literal["run", "renew"] = "run",
    staging: bool | None = None,
    force: bool = False,
    lego_bin: str | None = None,
) -> tuple[list[str], dict[str, str]]:
    """Build lego argv and secret-bearing extra environment variables.

    Secrets (such as DUCKDNS_TOKEN or CF_DNS_API_TOKEN) are NEVER placed in argv.
    """
    use_staging = acme.staging if staging is None else staging
    domain = sanitize_domain(acme.domain)
    provider = DNS_PROVIDERS[acme.provider]
    server_url = LETSENCRYPT_STAGING_URL if use_staging else LETSENCRYPT_PROD_URL

    argv: list[str] = [
        get_lego_bin(lego_bin),
        "--log.format",
        "text",
        "run",
        "--accept-tos",
        "--path",
        str(lego_dir),
        "--email",
        acme.email.strip(),
        "--server",
        server_url,
        "--force-cert-domains",
        "--no-random-sleep",
    ]

    extra_env: dict[str, str] = {}

    if provider["challenge"] == "dns-01":
        argv.extend(["--dns", provider["lego_dns"]])
        argv.extend(["--dns.resolvers", DEFAULT_DNS_RESOLVER])
        if acme.propagation_seconds > 0:
            argv.extend(["--dns.propagation.wait", f"{acme.propagation_seconds}s"])

        token_env = provider["token_env"]
        if token_env:
            extra_env[token_env] = acme.dns_token.strip()

        timeout_sec = str(max(120, acme.propagation_seconds * 2))
        if acme.provider == "duckdns":
            extra_env["DUCKDNS_PROPAGATION_TIMEOUT"] = timeout_sec
            extra_env["DUCKDNS_POLLING_INTERVAL"] = "5"
            extra_env["DUCKDNS_SEQUENCE_INTERVAL"] = str(
                max(30, min(60, acme.propagation_seconds or 60))
            )
        elif acme.provider == "cloudflare":
            extra_env["CLOUDFLARE_PROPAGATION_TIMEOUT"] = timeout_sec
            extra_env["CLOUDFLARE_POLLING_INTERVAL"] = "5"
    else:
        argv.append("--http")

    argv.extend(["-d", domain])
    if acme.include_wildcard and provider["supports_wildcard"]:
        argv.extend(["-d", f"*.{domain}"])

    if action == "renew":
        argv.extend(["--renew-days", str(acme.renew_before_days)])
    if force:
        argv.append("--renew-force")

    return argv, extra_env


class AcmeManager:
    """Async manager for certificate issuance, renewal, and export via lego."""

    def __init__(
        self,
        *,
        config_dir: Path | str | None = None,
        certs_dir: Path | str | None = None,
        lego_bin: str | None = None,
        timeout_seconds: int = DEFAULT_LEGO_TIMEOUT,
    ) -> None:
        self._config_dir = Path(config_dir) if config_dir is not None else None
        self._certs_dir = Path(certs_dir) if certs_dir is not None else None
        self._lego_bin = lego_bin
        self.timeout_seconds = timeout_seconds

    def _resolve_config_dir(self) -> Path:
        return get_config_dir(self._config_dir)

    def _resolve_certs_dir(self) -> Path:
        return get_certs_dir(self._certs_dir)

    def get_active_cert(self, domain: str) -> CertInfo | None:
        """Inspect the currently exported live certificate for domain."""
        fullchain_path, _ = get_live_cert_paths(domain, certs_dir=self._resolve_certs_dir())
        return inspect_cert_file(fullchain_path)

    async def _run_lego(
        self,
        acme: AcmeConfig,
        *,
        action: Literal["run", "renew"],
        staging: bool,
        force: bool = False,
    ) -> AcmeResult:
        domain = sanitize_domain(acme.domain)
        result_action: Literal["issue", "renew"] = "renew" if action == "renew" else "issue"

        validation_err = validate_acme_config(acme)
        if validation_err:
            return AcmeResult(
                ok=False,
                action=result_action,
                staging=staging,
                domain=domain,
                error=validation_err,
            )

        lego_dir = get_lego_state_dir(staging, config_dir=self._resolve_config_dir())
        lego_dir.mkdir(parents=True, exist_ok=True)
        try:
            os.chmod(lego_dir, 0o700)
        except OSError:
            pass

        argv, extra_env = build_lego_command(
            acme,
            lego_dir=lego_dir,
            action=action,
            staging=staging,
            force=force,
            lego_bin=self._lego_bin,
        )

        proc_env = os.environ.copy()
        proc_env.update(extra_env)

        secrets = [acme.dns_token]
        safe_cmd = redact_secrets(" ".join(shlex.quote(arg) for arg in argv), secrets)

        try:
            proc = await asyncio.create_subprocess_exec(
                *argv,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
                env=proc_env,
            )
        except FileNotFoundError:
            err_msg = f"lego binary not found at {argv[0]}"
            return AcmeResult(
                ok=False,
                action=result_action,
                staging=staging,
                domain=domain,
                log=f"$ {safe_cmd}\n{err_msg}",
                error=err_msg,
            )
        except Exception as exc:
            err_msg = redact_secrets(f"Failed to launch lego: {exc}", secrets)
            return AcmeResult(
                ok=False,
                action=result_action,
                staging=staging,
                domain=domain,
                log=f"$ {safe_cmd}\n{err_msg}",
                error=err_msg,
            )

        try:
            stdout_b, stderr_b = await asyncio.wait_for(
                proc.communicate(), timeout=self.timeout_seconds
            )
        except asyncio.TimeoutError:
            try:
                proc.kill()
                await proc.wait()
            except Exception:
                pass
            err_msg = f"lego timed out after {self.timeout_seconds}s"
            return AcmeResult(
                ok=False,
                action=result_action,
                staging=staging,
                domain=domain,
                log=f"$ {safe_cmd}\n{err_msg}",
                error=err_msg,
            )

        stdout_text = stdout_b.decode("utf-8", errors="replace") if stdout_b else ""
        stderr_text = stderr_b.decode("utf-8", errors="replace") if stderr_b else ""
        combined_raw = "\n".join(
            part for part in (f"$ {safe_cmd}", stdout_text.strip(), stderr_text.strip()) if part
        )
        combined_log = redact_secrets(combined_raw, secrets)

        if proc.returncode != 0:
            err_tail = (stderr_text or stdout_text).strip().splitlines()
            summary_err = err_tail[-1] if err_tail else f"lego exited with code {proc.returncode}"
            return AcmeResult(
                ok=False,
                action=result_action,
                staging=staging,
                domain=domain,
                log=combined_log,
                error=redact_secrets(summary_err, secrets),
            )

        crt_path, key_path = get_lego_cert_paths(lego_dir, domain)
        if not crt_path.is_file() or not key_path.is_file():
            err_msg = f"lego succeeded but expected cert files were not found in {crt_path.parent}"
            return AcmeResult(
                ok=False,
                action=result_action,
                staging=staging,
                domain=domain,
                log=combined_log,
                error=err_msg,
            )

        fullchain_path, privkey_path = export_live_certs(
            domain,
            crt_path.read_bytes(),
            key_path.read_bytes(),
            certs_dir=self._resolve_certs_dir(),
        )
        cert_info = inspect_cert_file(fullchain_path)

        return AcmeResult(
            ok=True,
            action=result_action,
            staging=staging,
            domain=domain,
            renewed=True,
            cert=cert_info,
            fullchain_path=str(fullchain_path),
            privkey_path=str(privkey_path),
            log=combined_log,
            error=None,
        )

    async def issue_certificate(
        self,
        acme: AcmeConfig,
        *,
        force: bool = False,
        staging: bool | None = None,
    ) -> AcmeResult:
        """Issue (or re-issue) a certificate via lego and export live PEM files."""
        use_staging = acme.staging if staging is None else staging
        return await self._run_lego(
            acme, action="run", staging=use_staging, force=force
        )

    async def renew_certificate(
        self,
        acme: AcmeConfig,
        *,
        force: bool = False,
        staging: bool | None = None,
    ) -> AcmeResult:
        """Renew an existing certificate via lego (falls back to run if not yet in lego state)."""
        use_staging = acme.staging if staging is None else staging
        lego_dir = get_lego_state_dir(use_staging, config_dir=self._resolve_config_dir())
        crt_path, _ = get_lego_cert_paths(lego_dir, acme.domain)
        action: Literal["run", "renew"] = "renew" if crt_path.is_file() else "run"
        return await self._run_lego(
            acme, action=action, staging=use_staging, force=force
        )

    async def check_and_renew_if_due(
        self,
        acme: AcmeConfig,
        *,
        force: bool = False,
        staging: bool | None = None,
    ) -> AcmeResult:
        """Inspect active certificate and renew only if missing, expired, or <= renew_before_days."""
        use_staging = acme.staging if staging is None else staging
        domain = sanitize_domain(acme.domain)
        certs_dir = self._resolve_certs_dir()
        fullchain_path, privkey_path = get_live_cert_paths(domain, certs_dir=certs_dir)
        active = inspect_cert_file(fullchain_path)

        if (
            not force
            and active is not None
            and not active.is_expired
            and active.days_remaining > acme.renew_before_days
        ):
            msg = (
                f"Certificate for {domain} is valid for {active.days_remaining} days "
                f"(renewal threshold <= {acme.renew_before_days} days); skipping renewal."
            )
            return AcmeResult(
                ok=True,
                action="skip",
                staging=use_staging,
                domain=domain,
                renewed=False,
                cert=active,
                fullchain_path=str(fullchain_path),
                privkey_path=str(privkey_path),
                log=msg,
                error=None,
            )

        return await self.renew_certificate(acme, force=force, staging=use_staging)


async def issue_certificate(
    acme: AcmeConfig,
    *,
    force: bool = False,
    staging: bool | None = None,
    config_dir: Path | str | None = None,
    certs_dir: Path | str | None = None,
    lego_bin: str | None = None,
) -> AcmeResult:
    """Convenience wrapper around AcmeManager.issue_certificate."""
    mgr = AcmeManager(config_dir=config_dir, certs_dir=certs_dir, lego_bin=lego_bin)
    return await mgr.issue_certificate(acme, force=force, staging=staging)


async def renew_certificate(
    acme: AcmeConfig,
    *,
    force: bool = False,
    staging: bool | None = None,
    config_dir: Path | str | None = None,
    certs_dir: Path | str | None = None,
    lego_bin: str | None = None,
) -> AcmeResult:
    """Convenience wrapper around AcmeManager.renew_certificate."""
    mgr = AcmeManager(config_dir=config_dir, certs_dir=certs_dir, lego_bin=lego_bin)
    return await mgr.renew_certificate(acme, force=force, staging=staging)


async def check_and_renew_if_due(
    acme: AcmeConfig,
    *,
    force: bool = False,
    staging: bool | None = None,
    config_dir: Path | str | None = None,
    certs_dir: Path | str | None = None,
    lego_bin: str | None = None,
) -> AcmeResult:
    """Convenience wrapper around AcmeManager.check_and_renew_if_due."""
    mgr = AcmeManager(config_dir=config_dir, certs_dir=certs_dir, lego_bin=lego_bin)
    return await mgr.check_and_renew_if_due(acme, force=force, staging=staging)
