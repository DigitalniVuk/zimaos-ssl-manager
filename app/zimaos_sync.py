"""System-wide ZimaOS SSL certificate synchronization and host reload signaling."""

from __future__ import annotations

import json
import os
import stat
from pathlib import Path
from typing import Any

import yaml
from pydantic import BaseModel

from app.acme_manager import get_live_cert_paths
from app.cert_inspector import CertInfo, inspect_cert_file
from app.config import (
    AppConfig,
    atomic_write_bytes,
    atomic_write_text,
    compute_fqdn,
    get_certs_dir,
    get_config_dir,
    get_zimaos_apps_dir,
    get_zimaos_ssl_dir,
    sanitize_domain,
    slugify_id,
    utc_now_iso,
)

BACKUP_DIR_NAME = ".backup-selfsigned"
RELOAD_TRIGGER_NAME = ".reload-trigger"
ZIMAOS_FULLCHAIN_NAME = "zimaos.local.fullchain.pem"
ZIMAOS_PRIVKEY_NAME = "zimaos.local.key.pem"
APP_URL_BACKUPS_NAME = "zimaos-app-url-backups.json"
_HOST_ONLY_APP_IDS: set[str] = {"zimaos-dashboard"}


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


class AppUrlSyncResult(BaseModel):
    """Result of syncing or restoring a ZimaOS app's Dashboard Web URL."""

    ok: bool
    app_id: str
    updated: bool = False
    restored: bool = False
    scheme: str | None = None
    hostname: str | None = None
    port_map: str | None = None
    message: str = ""
    error: str | None = None


def _load_app_url_backups(config_dir: Path | str | None = None) -> dict[str, dict[str, Any]]:
    path = get_config_dir(config_dir) / APP_URL_BACKUPS_NAME
    if not path.is_file():
        return {}
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else {}
    except Exception:
        return {}


def _save_app_url_backups(
    backups: dict[str, dict[str, Any]], config_dir: Path | str | None = None
) -> None:
    path = get_config_dir(config_dir) / APP_URL_BACKUPS_NAME
    atomic_write_text(path, json.dumps(backups, indent=2, sort_keys=True) + "\n", mode=0o600)


def _find_app_compose_file(
    app_id: str, apps_dir: Path | str | None = None
) -> Path | None:
    """Safely locate an installed ZimaOS app's docker-compose.yml by app_id."""
    clean_id = (app_id or "").strip().lower()
    if not clean_id or clean_id in _HOST_ONLY_APP_IDS or "/" in clean_id or "\\" in clean_id or ".." in clean_id:
        return None

    base = get_zimaos_apps_dir(apps_dir)
    if not base.is_dir():
        return None

    # 1) Direct directory name match
    for fname in ("docker-compose.yml", "docker-compose.yaml"):
        direct = base / clean_id / fname
        if direct.is_file():
            return direct

    # 2) Scan app directories for matching store_app_id / main / compose name
    target_slug = slugify_id(clean_id, fallback=clean_id)
    for entry in sorted(base.iterdir(), key=lambda p: p.name.lower()):
        if not entry.is_dir():
            continue
        compose_path = entry / "docker-compose.yml"
        if not compose_path.is_file():
            compose_path = entry / "docker-compose.yaml"
        if not compose_path.is_file():
            continue
        if slugify_id(entry.name, fallback=entry.name) == target_slug:
            return compose_path
        try:
            raw = yaml.safe_load(compose_path.read_text(encoding="utf-8"))
        except Exception:
            continue
        if not isinstance(raw, dict):
            continue
        xc = raw.get("x-casaos") if isinstance(raw.get("x-casaos"), dict) else {}
        candidates = {
            slugify_id(str(v), fallback="")
            for v in (raw.get("name"), xc.get("store_app_id"), xc.get("main"))
            if v
        }
        if target_slug in candidates:
            return compose_path

    return None


def get_app_web_url_info(
    app_id: str, *, apps_dir: Path | str | None = None
) -> dict[str, Any] | None:
    """Read current x-casaos Web URL fields from a ZimaOS app's compose file."""
    compose_path = _find_app_compose_file(app_id, apps_dir=apps_dir)
    if compose_path is None:
        return None
    try:
        data = yaml.safe_load(compose_path.read_text(encoding="utf-8"))
    except Exception:
        return None
    if not isinstance(data, dict):
        return None
    xc = data.get("x-casaos")
    if not isinstance(xc, dict):
        return None
    return {
        "scheme": str(xc.get("scheme") or "http"),
        "hostname": str(xc.get("hostname") or ""),
        "port_map": str(xc.get("port_map") or ""),
        "index": str(xc.get("index") or "/"),
    }


def _write_compose_preserving_mode(compose_path: Path, data: dict[str, Any]) -> None:
    mode = 0o600
    try:
        mode = stat.S_IMODE(compose_path.stat().st_mode)
    except OSError:
        pass
    rendered = yaml.safe_dump(data, sort_keys=False, allow_unicode=True)
    atomic_write_text(compose_path, rendered, mode=mode)


def sync_app_web_url(
    app_id: str,
    fqdn: str,
    https_port: int = 443,
    *,
    config_dir: Path | str | None = None,
    apps_dir: Path | str | None = None,
) -> AppUrlSyncResult:
    """Update a ZimaOS app's x-casaos Web URL to its HTTPS subdomain without restarting it."""
    clean_app = (app_id or "").strip()
    clean_fqdn = (fqdn or "").strip().lower()
    if not clean_app or clean_app in _HOST_ONLY_APP_IDS:
        return AppUrlSyncResult(
            ok=True,
            app_id=clean_app,
            updated=False,
            message="Host service does not have a compose app entry to sync.",
        )
    if not clean_fqdn:
        return AppUrlSyncResult(
            ok=False,
            app_id=clean_app,
            error="Cannot sync ZimaOS Web URL without a valid FQDN.",
        )

    compose_path = _find_app_compose_file(clean_app, apps_dir=apps_dir)
    if compose_path is None:
        return AppUrlSyncResult(
            ok=False,
            app_id=clean_app,
            error=f"ZimaOS app compose file not found for '{clean_app}'.",
        )

    if not os.access(compose_path.parent, os.W_OK) or not os.access(compose_path, os.W_OK):
        return AppUrlSyncResult(
            ok=False,
            app_id=clean_app,
            error=f"ZimaOS apps directory is read-only ({compose_path.parent}); re-apply latest compose to enable Web URL sync.",
        )

    try:
        data = yaml.safe_load(compose_path.read_text(encoding="utf-8"))
        if not isinstance(data, dict):
            return AppUrlSyncResult(
                ok=False,
                app_id=clean_app,
                error=f"Compose file for '{clean_app}' is not a YAML mapping.",
            )

        xc = data.setdefault("x-casaos", {})
        if not isinstance(xc, dict):
            xc = {}
            data["x-casaos"] = xc

        # Save original local Web URL once so disabling/deleting can always restore it cleanly
        backups = _load_app_url_backups(config_dir)
        backup_key = slugify_id(clean_app, fallback=clean_app)
        if backup_key not in backups:
            backups[backup_key] = {
                "scheme": xc.get("scheme"),
                "hostname": xc.get("hostname"),
                "port_map": xc.get("port_map"),
                "saved_at": utc_now_iso(),
            }
            _save_app_url_backups(backups, config_dir)

        target_port_str = str(https_port)
        changed = (
            str(xc.get("scheme") or "") != "https"
            or str(xc.get("hostname") or "") != clean_fqdn
            or str(xc.get("port_map") or "") != target_port_str
        )

        if changed:
            xc["scheme"] = "https"
            xc["hostname"] = clean_fqdn
            xc["port_map"] = target_port_str
            _write_compose_preserving_mode(compose_path, data)

        return AppUrlSyncResult(
            ok=True,
            app_id=clean_app,
            updated=changed,
            scheme="https",
            hostname=clean_fqdn,
            port_map=target_port_str,
            message=(
                f"Synced ZimaOS Dashboard Web URL for '{clean_app}' to https://{clean_fqdn}:{target_port_str}/"
                if changed
                else f"ZimaOS Dashboard Web URL for '{clean_app}' is already set to https://{clean_fqdn}:{target_port_str}/"
            ),
        )
    except Exception as exc:
        return AppUrlSyncResult(
            ok=False,
            app_id=clean_app,
            error=f"Failed to sync ZimaOS Web URL for '{clean_app}': {exc}",
        )


def restore_app_web_url(
    app_id: str,
    *,
    fallback_port: int | None = None,
    config_dir: Path | str | None = None,
    apps_dir: Path | str | None = None,
) -> AppUrlSyncResult:
    """Restore a ZimaOS app's original local IP Dashboard Web URL."""
    clean_app = (app_id or "").strip()
    if not clean_app or clean_app in _HOST_ONLY_APP_IDS:
        return AppUrlSyncResult(
            ok=True,
            app_id=clean_app,
            restored=False,
            message="Host service does not have a compose app entry to restore.",
        )

    compose_path = _find_app_compose_file(clean_app, apps_dir=apps_dir)
    if compose_path is None:
        return AppUrlSyncResult(
            ok=False,
            app_id=clean_app,
            error=f"ZimaOS app compose file not found for '{clean_app}'.",
        )

    if not os.access(compose_path.parent, os.W_OK) or not os.access(compose_path, os.W_OK):
        return AppUrlSyncResult(
            ok=False,
            app_id=clean_app,
            error=f"ZimaOS apps directory is read-only ({compose_path.parent}).",
        )

    try:
        data = yaml.safe_load(compose_path.read_text(encoding="utf-8"))
        if not isinstance(data, dict):
            return AppUrlSyncResult(
                ok=False,
                app_id=clean_app,
                error=f"Compose file for '{clean_app}' is not a YAML mapping.",
            )

        xc = data.setdefault("x-casaos", {})
        if not isinstance(xc, dict):
            xc = {}
            data["x-casaos"] = xc

        backups = _load_app_url_backups(config_dir)
        backup_key = slugify_id(clean_app, fallback=clean_app)
        saved = backups.get(backup_key)

        if saved:
            if saved.get("scheme") is not None:
                xc["scheme"] = saved["scheme"]
            else:
                xc["scheme"] = "http"

            if saved.get("hostname"):
                xc["hostname"] = saved["hostname"]
            else:
                xc.pop("hostname", None)

            if saved.get("port_map") is not None:
                xc["port_map"] = str(saved["port_map"])
            elif fallback_port is not None:
                xc["port_map"] = str(fallback_port)
        else:
            xc["scheme"] = "http"
            xc.pop("hostname", None)
            if fallback_port is not None:
                xc["port_map"] = str(fallback_port)

        _write_compose_preserving_mode(compose_path, data)
        return AppUrlSyncResult(
            ok=True,
            app_id=clean_app,
            restored=True,
            scheme=str(xc.get("scheme") or "http"),
            hostname=str(xc.get("hostname") or ""),
            port_map=str(xc.get("port_map") or ""),
            message=f"Restored local ZimaOS Dashboard Web URL for '{clean_app}' (port {xc.get('port_map') or 'default'}).",
        )
    except Exception as exc:
        return AppUrlSyncResult(
            ok=False,
            app_id=clean_app,
            error=f"Failed to restore ZimaOS Web URL for '{clean_app}': {exc}",
        )


def sync_all_app_urls(
    cfg: AppConfig,
    *,
    config_dir: Path | str | None = None,
    apps_dir: Path | str | None = None,
) -> dict[str, Any]:
    """Sync all enabled app-backed routes with sync_zimaos_url=True to ZimaOS Dashboard."""
    synced: list[dict[str, Any]] = []
    skipped: list[dict[str, Any]] = []
    errors: list[dict[str, Any]] = []

    for route in cfg.routes:
        if not route.app_id or route.app_id in _HOST_ONLY_APP_IDS:
            continue
        if not route.enabled or not route.sync_zimaos_url:
            skipped.append({"app_id": route.app_id, "route_id": route.id, "reason": "disabled_or_manual"})
            continue
        fqdn = compute_fqdn(route.subdomain, cfg.acme.domain)
        res = sync_app_web_url(
            route.app_id,
            fqdn,
            https_port=cfg.proxy.https_port,
            config_dir=config_dir,
            apps_dir=apps_dir,
        )
        if res.ok:
            synced.append(res.model_dump())
        else:
            errors.append(res.model_dump())

    return {
        "ok": len(errors) == 0,
        "synced": synced,
        "skipped": skipped,
        "errors": errors,
    }
