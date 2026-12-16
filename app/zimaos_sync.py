"""System-wide ZimaOS SSL certificate synchronization and host reload signaling."""

from __future__ import annotations

import json
import os
from pathlib import Path

from pydantic import BaseModel

from app.acme_manager import get_live_cert_paths
from app.cert_inspector import CertInfo, inspect_cert_file
from app.config import (
    atomic_write_bytes,
    atomic_write_text,
    get_certs_dir,
    get_zimaos_ssl_dir,
    sanitize_domain,
    utc_now_iso,
)

BACKUP_DIR_NAME = ".backup-selfsigned"
RELOAD_TRIGGER_NAME = ".reload-trigger"
ZIMAOS_FULLCHAIN_NAME = "zimaos.local.fullchain.pem"
ZIMAOS_PRIVKEY_NAME = "zimaos.local.key.pem"


class ZimaosSyncResult(BaseModel):
    """Structured result of syncing active PEM certs to ZimaOS SSL directory."""

    ok: bool
    synced: bool
    backed_up: bool = False
    reload_triggered: bool = False
    zimaos_fullchain: str
    zimaos_privkey: str
    domain_fullchain: str | None = None
    domain_privkey: str | None = None
    trigger_path: str | None = None
    message: str = ""
    error: str | None = None


def backup_self_signed_once(zimaos_ssl_dir: Path | str | None = None) -> bool:
    """Back up original self-signed ZimaOS certs once into .backup-selfsigned/.

    Never overwrites an existing backup directory that already contains PEM files.
    Returns True if a new backup was created, False otherwise.
    """
    ssl_dir = get_zimaos_ssl_dir(zimaos_ssl_dir)
    if not ssl_dir.is_dir():
        return False

    backup_dir = ssl_dir / BACKUP_DIR_NAME
    if backup_dir.is_dir() and any(backup_dir.glob("*.pem")):
        return False

    src_fullchain = ssl_dir / ZIMAOS_FULLCHAIN_NAME
    src_privkey = ssl_dir / ZIMAOS_PRIVKEY_NAME
    if not src_fullchain.is_file() and not src_privkey.is_file():
        return False

    backup_dir.mkdir(parents=True, exist_ok=True)
    copied = False
    if src_fullchain.is_file():
        atomic_write_bytes(
            backup_dir / ZIMAOS_FULLCHAIN_NAME,
            src_fullchain.read_bytes(),
            mode=0o644,
        )
        copied = True
    if src_privkey.is_file():
        atomic_write_bytes(
            backup_dir / ZIMAOS_PRIVKEY_NAME,
            src_privkey.read_bytes(),
            mode=0o600,
        )
        copied = True
    return copied


def sync_certs_to_zimaos(
    domain: str,
    *,
    certs_dir: Path | str | None = None,
    zimaos_ssl_dir: Path | str | None = None,
    zimaos_ssl_port: int = 8443,
    proxy_enabled: bool = True,
) -> ZimaosSyncResult:
    """Copy active PEM certs atomically to ZimaOS SSL dir and write .reload-trigger."""
    clean_domain = sanitize_domain(domain)
    resolved_certs_dir = get_certs_dir(certs_dir)
    resolved_ssl_dir = get_zimaos_ssl_dir(zimaos_ssl_dir)

    zimaos_fullchain = resolved_ssl_dir / ZIMAOS_FULLCHAIN_NAME
    zimaos_privkey = resolved_ssl_dir / ZIMAOS_PRIVKEY_NAME
    domain_fullchain = resolved_ssl_dir / f"{clean_domain}.fullchain.pem"
    domain_privkey = resolved_ssl_dir / f"{clean_domain}.key.pem"
    trigger_path = resolved_certs_dir / RELOAD_TRIGGER_NAME

    live_fullchain, live_privkey = get_live_cert_paths(
        clean_domain, certs_dir=resolved_certs_dir
    )
    if not live_fullchain.is_file() or not live_privkey.is_file():
        return ZimaosSyncResult(
            ok=False,
            synced=False,
            zimaos_fullchain=str(zimaos_fullchain),
            zimaos_privkey=str(zimaos_privkey),
            error=(
                f"Active certificate files not found for {clean_domain} "
                f"at {live_fullchain.parent}"
            ),
        )

    if not resolved_ssl_dir.is_dir() or not os.access(resolved_ssl_dir, os.W_OK):
        return ZimaosSyncResult(
            ok=False,
            synced=False,
            zimaos_fullchain=str(zimaos_fullchain),
            zimaos_privkey=str(zimaos_privkey),
            error=f"ZimaOS SSL directory does not exist or is not writable: {resolved_ssl_dir}",
        )

    try:
        backed_up = backup_self_signed_once(resolved_ssl_dir)
        fullchain_bytes = live_fullchain.read_bytes()
        privkey_bytes = live_privkey.read_bytes()

        atomic_write_bytes(zimaos_fullchain, fullchain_bytes, mode=0o644)
        atomic_write_bytes(zimaos_privkey, privkey_bytes, mode=0o600)
        atomic_write_bytes(domain_fullchain, fullchain_bytes, mode=0o644)
        atomic_write_bytes(domain_privkey, privkey_bytes, mode=0o600)

        trigger_payload = {
            "domain": clean_domain,
            "updated_at": utc_now_iso(),
            "zimaos_ssl_port": zimaos_ssl_port,
            "proxy_enabled": proxy_enabled,
        }
        atomic_write_text(
            trigger_path,
            json.dumps(trigger_payload, indent=2) + "\n",
            mode=0o644,
        )
        try:
            os.utime(trigger_path, None)
        except OSError:
            pass

        return ZimaosSyncResult(
            ok=True,
            synced=True,
            backed_up=backed_up,
            reload_triggered=True,
            zimaos_fullchain=str(zimaos_fullchain),
            zimaos_privkey=str(zimaos_privkey),
            domain_fullchain=str(domain_fullchain),
            domain_privkey=str(domain_privkey),
            trigger_path=str(trigger_path),
            message=(
                f"Synced {clean_domain} certificates to {resolved_ssl_dir} "
                "and triggered ZimaOS gateway reload."
            ),
        )
    except Exception as exc:
        return ZimaosSyncResult(
            ok=False,
            synced=False,
            zimaos_fullchain=str(zimaos_fullchain),
            zimaos_privkey=str(zimaos_privkey),
            error=f"Failed to sync certificates to ZimaOS: {exc}",
        )


def get_zimaos_cert_status(
    zimaos_ssl_dir: Path | str | None = None,
) -> CertInfo | None:
    """Inspect the active ZimaOS system certificate in ZIMAOS_SSL_DIR."""
    ssl_dir = get_zimaos_ssl_dir(zimaos_ssl_dir)
    return inspect_cert_file(ssl_dir / ZIMAOS_FULLCHAIN_NAME)
