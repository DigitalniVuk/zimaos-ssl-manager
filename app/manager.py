"""Central orchestrator for ACME issuance, ZimaOS sync, Caddy proxy, and auto-renewal."""

from __future__ import annotations

import asyncio
import logging
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Literal

from app.acme_manager import AcmeManager, get_live_cert_paths
from app.caddy_manager import CaddyManager
from app.config import (
    AppConfig,
    ConfigStore,
    ProxyRoute,
    compute_fqdn,
    config_to_public_dict,
    get_certs_dir,
    get_config_dir,
    get_zimaos_ssl_dir,
    hash_password,
    is_masked_secret,
    is_valid_domain,
    is_valid_subdomain,
    route_to_public_dict,
    sanitize_domain,
    sanitize_subdomain,
    sanitize_target,
    slugify_id,
)
from app.discovery import discover_apps
from app.version import APP_VERSION, GIT_SHA
from app.zimaos_sync import (
    ZIMAOS_FULLCHAIN_NAME,
    ZIMAOS_PRIVKEY_NAME,
    get_app_web_url_info,
    get_zimaos_cert_status,
    restore_app_web_url,
    sync_all_app_urls,
    sync_app_web_url,
    sync_certs_to_zimaos,
)

logger = logging.getLogger(__name__)

RENEWAL_CHECK_INTERVAL_SECONDS = 6 * 3600


class RouteNotFoundError(KeyError):
    """Raised when a proxy route ID does not exist."""


class RouteConflictError(ValueError):
    """Raised when a route conflicts with an existing route's FQDN or ID."""


class OperationBusyError(RuntimeError):
    """Raised when an ACME certificate operation is already running."""


class SSLManager:
    """Coordinates configuration, ACME certs, ZimaOS SSL sync, Caddy proxy, and logs."""

    def __init__(
        self,
        *,
        config_dir: Path | str | None = None,
        certs_dir: Path | str | None = None,
        zimaos_ssl_dir: Path | str | None = None,
        renewal_interval_seconds: int = RENEWAL_CHECK_INTERVAL_SECONDS,
    ) -> None:
        self._config_dir = Path(config_dir) if config_dir is not None else None
        self._certs_dir = Path(certs_dir) if certs_dir is not None else None
        self._zimaos_ssl_dir = (
            Path(zimaos_ssl_dir) if zimaos_ssl_dir is not None else None
        )
        self.renewal_interval_seconds = renewal_interval_seconds

        self.config_store = ConfigStore(config_dir=self._config_dir)
        self.acme_manager = AcmeManager(
            config_dir=self._config_dir, certs_dir=self._certs_dir
        )
        self.caddy_manager = CaddyManager(
            config_dir=self._config_dir, certs_dir=self._certs_dir
        )
        self.config: AppConfig = self.config_store.load()

        self._op_lock = asyncio.Lock()
        self._busy = False
        self._scheduler_task: asyncio.Task[None] | None = None
        self._next_renewal_check: str | None = None

    def _secrets(self) -> list[str]:
        secrets: list[str] = []
        if self.config.acme.dns_token:
            secrets.append(self.config.acme.dns_token)
        return secrets

    def _log(
        self,
        message: str,
        *,
        level: Literal["info", "success", "warning", "error"] = "info",
        category: str = "system",
        details: str | None = None,
    ) -> None:
        try:
            self.config_store.append_log(
                message,
                level=level,
                category=category,
                details=details,
                secrets=self._secrets(),
            )
        except Exception as exc:
            logger.warning("Failed to persist log entry: %s", exc)

    def _is_acme_configured(self) -> bool:
        acme = self.config.acme
        if not is_valid_domain(acme.domain) or not acme.email:
            return False
        if acme.provider == "http01":
            return True
        return bool(acme.dns_token.strip())

    def _schedule_next_timestamp(self) -> str:
        next_dt = datetime.now(timezone.utc) + timedelta(
            seconds=self.renewal_interval_seconds
        )
        return next_dt.isoformat().replace("+00:00", "Z")

    async def start(self, *, start_background_tasks: bool = True) -> None:
        """Initialize configuration, start managed Caddy, and launch auto-renewal loop."""
        self.config = self.config_store.load()
        await self.caddy_manager.start_caddy_subprocess(self.config)

        if start_background_tasks and self._scheduler_task is None:
            self._next_renewal_check = self._schedule_next_timestamp()
            self._scheduler_task = asyncio.create_task(
                self._renewal_loop(), name="ssl-auto-renewal"
            )

    async def stop(self) -> None:
        """Stop background scheduler and managed Caddy process cleanly."""
        if self._scheduler_task is not None:
            self._scheduler_task.cancel()
            try:
                await self._scheduler_task
            except asyncio.CancelledError:
                pass
            self._scheduler_task = None
            self._next_renewal_check = None

        await self.caddy_manager.stop_caddy_subprocess()

    async def _renewal_loop(self) -> None:
        """Background task checking certificate renewal every 6 hours."""
        while True:
            self._next_renewal_check = self._schedule_next_timestamp()
            try:
                await asyncio.sleep(self.renewal_interval_seconds)
            except asyncio.CancelledError:
                raise

            if not self.config.acme.auto_renew or not self._is_acme_configured():
                continue

            if self._op_lock.locked():
                continue

            try:
                await self.renew_certificate(force=False, automated=True)
            except Exception as exc:
                self._log(
                    f"Scheduled renewal check failed: {exc}",
                    level="error",
                    category="acme",
                )

    def get_status(self) -> dict[str, Any]:
        """Return full live dashboard status matching /api/status contract."""
        cfg = self.config
        certs_dir = get_certs_dir(self._certs_dir)
        zimaos_ssl_dir = get_zimaos_ssl_dir(self._zimaos_ssl_dir)
        live_fullchain, live_privkey = get_live_cert_paths(
            cfg.acme.domain, certs_dir=certs_dir
        )

        active_cert = self.acme_manager.get_active_cert(cfg.acme.domain)
        zimaos_cert = get_zimaos_cert_status(zimaos_ssl_dir=zimaos_ssl_dir)
        recent_logs = [e.model_dump() for e in self.config_store.load_logs()[:20]]

        return {
            "version": APP_VERSION,
            "git_sha": GIT_SHA,
            "domain": cfg.acme.domain,
            "include_wildcard": cfg.acme.include_wildcard,
            "provider": cfg.acme.provider,
            "staging": cfg.acme.staging,
            "acme_configured": self._is_acme_configured(),
            "busy": bool(self._busy or self._op_lock.locked()),
            "active_cert": active_cert.model_dump() if active_cert else None,
            "zimaos_cert": zimaos_cert.model_dump() if zimaos_cert else None,
            "cert_paths": {
                "live_fullchain": str(live_fullchain),
                "live_privkey": str(live_privkey),
                "zimaos_fullchain": str(zimaos_ssl_dir / ZIMAOS_FULLCHAIN_NAME),
                "zimaos_privkey": str(zimaos_ssl_dir / ZIMAOS_PRIVKEY_NAME),
            },
            "caddy": self.caddy_manager.get_caddy_status(cfg),
            "next_renewal_check": self._next_renewal_check,
            "recent_logs": recent_logs,
        }

    def get_public_config(self) -> dict[str, Any]:
        """Return config with masked DNS token and no password hashes."""
        return config_to_public_dict(self.config)

    async def update_config(self, updates: dict[str, Any]) -> dict[str, Any]:
        """Update acme, sync, and/or proxy settings, persist, and reload Caddy if needed."""
        old_proxy = self.config.proxy.model_dump()
        old_domain = self.config.acme.domain

        top_clear_token = bool(updates.get("clear_token", False))

        if isinstance(updates.get("acme"), dict):
            acme_in = dict(updates["acme"])
            clear_token = top_clear_token or bool(acme_in.pop("clear_token", False))
            acme_in.pop("has_token", None)

            incoming_token = acme_in.pop("dns_token", None)
            merged_acme = self.config.acme.model_dump()
            merged_acme.update(
                {k: v for k, v in acme_in.items() if v is not None}
            )

            if "domain" in acme_in and acme_in["domain"] is not None:
                cleaned_dom = sanitize_domain(str(acme_in["domain"]))
                if not is_valid_domain(cleaned_dom):
                    raise ValueError(f"Invalid domain name: {acme_in['domain']!r}")
                merged_acme["domain"] = cleaned_dom

            if clear_token:
                merged_acme["dns_token"] = ""
            elif incoming_token is not None and not is_masked_secret(str(incoming_token)):
                merged_acme["dns_token"] = str(incoming_token).strip()

            self.config.acme = self.config.acme.model_validate(merged_acme)
        elif top_clear_token:
            self.config.acme.dns_token = ""

        if isinstance(updates.get("sync"), dict):
            merged_sync = self.config.sync.model_dump()
            merged_sync.update(
                {k: v for k, v in updates["sync"].items() if v is not None}
            )
            self.config.sync = self.config.sync.model_validate(merged_sync)

        if isinstance(updates.get("proxy"), dict):
            merged_proxy = self.config.proxy.model_dump()
            merged_proxy.update(
                {k: v for k, v in updates["proxy"].items() if v is not None}
            )
            self.config.proxy = self.config.proxy.model_validate(merged_proxy)

        self.config_store.save(self.config)

        proxy_changed = (
            self.config.proxy.model_dump() != old_proxy
            or self.config.acme.domain != old_domain
        )
        if proxy_changed:
            ok, err = await self.caddy_manager.apply_caddy_config(self.config)
            if ok:
                self._log(
                    "Configuration saved and Caddy proxy reloaded.",
                    level="success",
                    category="config",
                )
            else:
                self._log(
                    f"Configuration saved, but Caddy reload failed: {err}",
                    level="warning",
                    category="caddy",
                )
        else:
            self._log(
                "Configuration updated.",
                level="info",
                category="config",
            )

        return self.get_public_config()

    async def issue_certificate(
        self, *, force: bool = False, staging: bool | None = None
    ) -> dict[str, Any]:
        """Issue certificate via lego, sync to ZimaOS if enabled, and reload Caddy."""
        if self._op_lock.locked():
            raise OperationBusyError(
                "Another certificate operation is already in progress."
            )

        async with self._op_lock:
            self._busy = True
            try:
                use_staging = (
                    self.config.acme.staging if staging is None else staging
                )
                env_label = "Staging" if use_staging else "Production"
                self._log(
                    f"Starting Let's Encrypt ({env_label}) certificate issuance for {self.config.acme.domain}...",
                    level="info",
                    category="acme",
                )

                result = await self.acme_manager.issue_certificate(
                    self.config.acme, force=force, staging=use_staging
                )

                synced = False
                caddy_reloaded = False
                error_msg = result.error

                if result.ok:
                    if self.config.sync.sync_zimaos_ssl:
                        sync_res = sync_certs_to_zimaos(
                            self.config.acme.domain,
                            certs_dir=self._certs_dir,
                            zimaos_ssl_dir=self._zimaos_ssl_dir,
                            zimaos_ssl_port=self.config.sync.zimaos_ssl_port,
                            proxy_enabled=self.config.proxy.enabled,
                        )
                        synced = sync_res.synced
                        if sync_res.ok:
                            self._log(
                                sync_res.message, level="success", category="sync"
                            )
                        else:
                            self._log(
                                sync_res.error or "ZimaOS SSL sync skipped/failed.",
                                level="warning",
                                category="sync",
                            )

                    caddy_reloaded, caddy_err = await self.caddy_manager.apply_caddy_config(
                        self.config
                    )
                    if self.config.sync.sync_app_urls:
                        url_res = sync_all_app_urls(
                            self.config, config_dir=self._config_dir
                        )
                        synced_count = sum(1 for item in url_res["synced"] if item.get("updated"))
                        if synced_count:
                            self._log(
                                f"Synced ZimaOS Dashboard HTTPS Web URLs for {synced_count} app(s).",
                                level="success",
                                category="sync",
                            )
                    if caddy_reloaded:
                        self._log(
                            f"Certificate issued ({env_label}) and Caddy proxy reloaded.",
                            level="success",
                            category="acme",
                            details=result.log,
                        )
                    else:
                        self._log(
                            f"Certificate issued ({env_label}), but Caddy reload failed: {caddy_err}",
                            level="warning",
                            category="caddy",
                            details=result.log,
                        )
                else:
                    self._log(
                        f"Certificate issuance failed ({env_label}): {result.error}",
                        level="error",
                        category="acme",
                        details=result.log,
                    )

                return {
                    "ok": result.ok,
                    "cert": result.cert.model_dump() if result.cert else None,
                    "synced": synced,
                    "caddy_reloaded": caddy_reloaded,
                    "log": result.log,
                    "error": error_msg,
                }
            finally:
                self._busy = False

    async def renew_certificate(
        self, *, force: bool = False, automated: bool = False
    ) -> dict[str, Any]:
        """Check certificate expiry and renew via lego if due (or forced)."""
        if self._op_lock.locked():
            raise OperationBusyError(
                "Another certificate operation is already in progress."
            )

        async with self._op_lock:
            self._busy = True
            try:
                prefix = "Scheduled auto-renewal" if automated else "Renewal"
                result = await self.acme_manager.check_and_renew_if_due(
                    self.config.acme, force=force
                )

                synced = False
                caddy_reloaded = False

                if result.ok and result.renewed:
                    if self.config.sync.sync_zimaos_ssl:
                        sync_res = sync_certs_to_zimaos(
                            self.config.acme.domain,
                            certs_dir=self._certs_dir,
                            zimaos_ssl_dir=self._zimaos_ssl_dir,
                            zimaos_ssl_port=self.config.sync.zimaos_ssl_port,
                            proxy_enabled=self.config.proxy.enabled,
                        )
                        synced = sync_res.synced
                    caddy_reloaded, caddy_err = await self.caddy_manager.apply_caddy_config(
                        self.config
                    )
                    self._log(
                        f"{prefix} succeeded for {self.config.acme.domain}."
                        + (f" (Caddy reload warning: {caddy_err})" if caddy_err else ""),
                        level="success" if caddy_reloaded else "warning",
                        category="acme",
                        details=result.log,
                    )
                elif result.ok and not result.renewed:
                    if not automated:
                        self._log(
                            result.log or "Certificate is not yet due for renewal.",
                            level="info",
                            category="acme",
                        )
                else:
                    self._log(
                        f"{prefix} failed for {self.config.acme.domain}: {result.error}",
                        level="error",
                        category="acme",
                        details=result.log,
                    )

                return {
                    "ok": result.ok,
                    "renewed": result.renewed,
                    "cert": result.cert.model_dump() if result.cert else None,
                    "synced": synced,
                    "caddy_reloaded": caddy_reloaded,
                    "log": result.log,
                    "error": result.error,
                }
            finally:
                self._busy = False

    def sync_to_zimaos(self) -> dict[str, Any]:
        """Manually sync active live certificate into ZimaOS SSL dir and trigger host reload."""
        res = sync_certs_to_zimaos(
            self.config.acme.domain,
            certs_dir=self._certs_dir,
            zimaos_ssl_dir=self._zimaos_ssl_dir,
            zimaos_ssl_port=self.config.sync.zimaos_ssl_port,
            proxy_enabled=self.config.proxy.enabled,
        )
        if res.ok:
            self._log(res.message, level="success", category="sync")
        else:
            self._log(
                res.error or "Failed to sync certificate to ZimaOS.",
                level="error",
                category="sync",
            )
        zimaos_cert = get_zimaos_cert_status(zimaos_ssl_dir=self._zimaos_ssl_dir)
        payload = res.model_dump()
        payload["zimaos_cert"] = zimaos_cert.model_dump() if zimaos_cert else None
        return payload

    def _decorate_route(self, route: ProxyRoute) -> dict[str, Any]:
        """Serialize route with live ZimaOS Dashboard Web URL sync status."""
        data = route_to_public_dict(
            route, self.config.acme.domain, self.config.proxy.https_port
        )
        synced = False
        if route.app_id:
            info = get_app_web_url_info(route.app_id)
            if info:
                synced = (
                    info.get("scheme") == "https"
                    and info.get("hostname", "").lower() == data["fqdn"].lower()
                )
        data["zimaos_url_synced"] = synced
        return data

    def _sync_single_route_app_url(
        self, route: ProxyRoute, *, restore: bool = False
    ) -> None:
        """Best-effort sync or restore of a single route's ZimaOS Dashboard Web URL."""
        if not route.app_id:
            return
        if restore:
            fallback_port: int | None = None
            if ":" in route.target:
                try:
                    fallback_port = int(route.target.rsplit(":", 1)[1])
                except ValueError:
                    fallback_port = None
            res = restore_app_web_url(
                route.app_id,
                fallback_port=fallback_port,
                config_dir=self._config_dir,
            )
            if res.ok and res.restored:
                self._log(res.message, level="info", category="sync")
            elif not res.ok and res.error:
                self._log(res.error, level="warning", category="sync")
            return

        if not self.config.sync.sync_app_urls or not route.sync_zimaos_url or not route.enabled:
            return

        fqdn = compute_fqdn(route.subdomain, self.config.acme.domain)
        res = sync_app_web_url(
            route.app_id,
            fqdn,
            https_port=self.config.proxy.https_port,
            config_dir=self._config_dir,
        )
        if res.ok and res.updated:
            self._log(res.message, level="success", category="sync")
        elif not res.ok and res.error:
            self._log(res.error, level="warning", category="sync")

    def list_routes(self) -> list[dict[str, Any]]:
        """Return all configured proxy routes in public API format."""
        return [self._decorate_route(route) for route in self.config.routes]

    def _generate_unique_route_id(self, preferred: str) -> str:
        existing_ids = {r.id for r in self.config.routes}
        base = slugify_id(preferred, fallback="route")
        if base not in existing_ids:
            return base
        idx = 2
        while f"{base}-{idx}" in existing_ids:
            idx += 1
        return f"{base}-{idx}"

    async def create_route(self, payload: dict[str, Any]) -> dict[str, Any]:
        """Create a new HTTPS proxy route, save config, and hot-reload Caddy."""
        name = str(payload.get("name") or "").strip()
        if not name:
            raise ValueError("Route name is required.")

        target = sanitize_target(str(payload.get("target") or ""))
        if not target:
            raise ValueError("Route target (e.g. 127.0.0.1:8765) is required.")

        subdomain = sanitize_subdomain(
            str(payload.get("subdomain") or ""), self.config.acme.domain
        )
        if not is_valid_subdomain(subdomain):
            raise ValueError(f"Invalid subdomain: {payload.get('subdomain')!r}")

        new_fqdn = compute_fqdn(subdomain, self.config.acme.domain)
        for existing in self.config.routes:
            if compute_fqdn(existing.subdomain, self.config.acme.domain) == new_fqdn:
                raise RouteConflictError(
                    f"A route for '{new_fqdn}' already exists (id={existing.id})."
                )

        raw_id = payload.get("id")
        if raw_id:
            route_id = slugify_id(str(raw_id))
            if any(r.id == route_id for r in self.config.routes):
                raise RouteConflictError(f"Route id '{route_id}' already exists.")
        else:
            route_id = self._generate_unique_route_id(subdomain or name)

        target_scheme = str(payload.get("target_scheme") or "http").lower()
        if target_scheme not in {"http", "https"}:
            raise ValueError("target_scheme must be 'http' or 'https'.")

        basic_auth_enabled = bool(payload.get("basic_auth_enabled", False))
        basic_auth_user = str(payload.get("basic_auth_user") or "").strip()
        raw_password = payload.get("basic_auth_password")
        basic_auth_hash = ""
        if raw_password is not None and not is_masked_secret(str(raw_password)):
            basic_auth_hash = hash_password(str(raw_password))

        if basic_auth_enabled and (not basic_auth_user or not basic_auth_hash):
            raise ValueError(
                "Basic authentication requires both a username and a password."
            )

        require_zimaos_auth = bool(payload.get("require_zimaos_auth", False))
        zimaos_admin_only = bool(payload.get("zimaos_admin_only", True))
        if require_zimaos_auth and not subdomain:
            raise ValueError(
                "Cannot enable ZimaOS Login Lock on the apex ZimaOS Dashboard route itself."
            )

        route = ProxyRoute(
            id=route_id,
            name=name,
            subdomain=subdomain,
            target=target,
            target_scheme=target_scheme,  # type: ignore[arg-type]
            enabled=bool(payload.get("enabled", True)),
            lan_only=bool(payload.get("lan_only", False)),
            websocket=bool(payload.get("websocket", True)),
            basic_auth_enabled=basic_auth_enabled,
            basic_auth_user=basic_auth_user,
            basic_auth_hash=basic_auth_hash,
            require_zimaos_auth=require_zimaos_auth,
            zimaos_admin_only=zimaos_admin_only,
            app_id=payload.get("app_id"),
            sync_zimaos_url=bool(payload.get("sync_zimaos_url", True)),
        )

        self.config.routes.append(route)
        self.config_store.save(self.config)
        ok, err = await self.caddy_manager.apply_caddy_config(self.config)
        if route.enabled and route.sync_zimaos_url and self.config.sync.sync_app_urls:
            if self.acme_manager.get_active_cert(self.config.acme.domain) is not None:
                self._sync_single_route_app_url(route, restore=False)
        self._log(
            f"Created route '{route.name}' ({new_fqdn} -> {route.target_scheme}://{route.target})."
            + (f" Caddy reload warning: {err}" if not ok and err else ""),
            level="success" if ok else "warning",
            category="caddy",
        )
        return self._decorate_route(route)

    async def update_route(
        self, route_id: str, payload: dict[str, Any]
    ) -> dict[str, Any]:
        """Update an existing HTTPS proxy route, save config, and hot-reload Caddy."""
        idx = next(
            (i for i, r in enumerate(self.config.routes) if r.id == route_id), None
        )
        if idx is None:
            raise RouteNotFoundError(f"Route '{route_id}' not found.")

        current = self.config.routes[idx]

        name = (
            str(payload["name"]).strip()
            if payload.get("name") is not None
            else current.name
        )
        if not name:
            raise ValueError("Route name must not be empty.")

        target = (
            sanitize_target(str(payload["target"]))
            if payload.get("target") is not None
            else current.target
        )
        if not target:
            raise ValueError("Route target must not be empty.")

        subdomain = (
            sanitize_subdomain(str(payload["subdomain"]), self.config.acme.domain)
            if payload.get("subdomain") is not None
            else current.subdomain
        )
        if not is_valid_subdomain(subdomain):
            raise ValueError(f"Invalid subdomain: {payload.get('subdomain')!r}")

        new_fqdn = compute_fqdn(subdomain, self.config.acme.domain)
        for other in self.config.routes:
            if other.id != route_id and (
                compute_fqdn(other.subdomain, self.config.acme.domain) == new_fqdn
            ):
                raise RouteConflictError(
                    f"Another route already uses '{new_fqdn}' (id={other.id})."
                )

        target_scheme = (
            str(payload["target_scheme"]).lower()
            if payload.get("target_scheme") is not None
            else current.target_scheme
        )
        if target_scheme not in {"http", "https"}:
            raise ValueError("target_scheme must be 'http' or 'https'.")

        clear_password = bool(payload.get("clear_password", False))
        raw_password = payload.get("basic_auth_password")

        if clear_password:
            basic_auth_hash = ""
        elif raw_password is not None and not is_masked_secret(str(raw_password)):
            basic_auth_hash = hash_password(str(raw_password))
        else:
            basic_auth_hash = current.basic_auth_hash

        basic_auth_user = (
            str(payload["basic_auth_user"]).strip()
            if payload.get("basic_auth_user") is not None
            else current.basic_auth_user
        )
        basic_auth_enabled = (
            bool(payload["basic_auth_enabled"])
            if payload.get("basic_auth_enabled") is not None
            else current.basic_auth_enabled
        )
        if clear_password and not basic_auth_hash:
            basic_auth_enabled = False

        if basic_auth_enabled and (not basic_auth_user or not basic_auth_hash):
            raise ValueError(
                "Basic authentication requires both a username and a password."
            )

        require_zimaos_auth = (
            bool(payload["require_zimaos_auth"])
            if payload.get("require_zimaos_auth") is not None
            else current.require_zimaos_auth
        )
        zimaos_admin_only = (
            bool(payload["zimaos_admin_only"])
            if payload.get("zimaos_admin_only") is not None
            else current.zimaos_admin_only
        )
        if require_zimaos_auth and not subdomain:
            raise ValueError(
                "Cannot enable ZimaOS Login Lock on the apex ZimaOS Dashboard route itself."
            )

        updated = ProxyRoute(
            id=current.id,
            name=name,
            subdomain=subdomain,
            target=target,
            target_scheme=target_scheme,  # type: ignore[arg-type]
            enabled=(
                bool(payload["enabled"])
                if payload.get("enabled") is not None
                else current.enabled
            ),
            lan_only=(
                bool(payload["lan_only"])
                if payload.get("lan_only") is not None
                else current.lan_only
            ),
            websocket=(
                bool(payload["websocket"])
                if payload.get("websocket") is not None
                else current.websocket
            ),
            basic_auth_enabled=basic_auth_enabled,
            basic_auth_user=basic_auth_user,
            basic_auth_hash=basic_auth_hash,
            require_zimaos_auth=require_zimaos_auth,
            zimaos_admin_only=zimaos_admin_only,
            app_id=(
                payload["app_id"]
                if "app_id" in payload
                else current.app_id
            ),
            sync_zimaos_url=(
                bool(payload["sync_zimaos_url"])
                if payload.get("sync_zimaos_url") is not None
                else current.sync_zimaos_url
            ),
        )

        self.config.routes[idx] = updated
        self.config_store.save(self.config)
        ok, err = await self.caddy_manager.apply_caddy_config(self.config)
        if self.config.sync.sync_app_urls and updated.app_id:
            if updated.enabled and updated.sync_zimaos_url:
                if self.acme_manager.get_active_cert(self.config.acme.domain) is not None:
                    self._sync_single_route_app_url(updated, restore=False)
            elif not updated.enabled and current.enabled and current.sync_zimaos_url:
                self._sync_single_route_app_url(updated, restore=True)
        self._log(
            f"Updated route '{updated.name}' ({new_fqdn} -> {updated.target_scheme}://{updated.target})."
            + (f" Caddy reload warning: {err}" if not ok and err else ""),
            level="success" if ok else "warning",
            category="caddy",
        )
        return self._decorate_route(updated)

    async def delete_route(self, route_id: str) -> dict[str, Any]:
        """Delete a proxy route by ID, persist config, and reload Caddy."""
        idx = next(
            (i for i, r in enumerate(self.config.routes) if r.id == route_id), None
        )
        if idx is None:
            raise RouteNotFoundError(f"Route '{route_id}' not found.")

        removed = self.config.routes.pop(idx)
        self.config_store.save(self.config)
        ok, err = await self.caddy_manager.apply_caddy_config(self.config)
        if removed.app_id and removed.sync_zimaos_url and self.config.sync.sync_app_urls:
            self._sync_single_route_app_url(removed, restore=True)
        self._log(
            f"Deleted route '{removed.name}' (id={route_id})."
            + (f" Caddy reload warning: {err}" if not ok and err else ""),
            level="info" if ok else "warning",
            category="caddy",
        )
        return {"ok": True, "deleted": route_id}

    def sync_all_app_urls(self) -> dict[str, Any]:
        """Sync all enabled app routes to ZimaOS Dashboard Web URLs immediately."""
        res = sync_all_app_urls(self.config, config_dir=self._config_dir)
        synced_count = len(res["synced"])
        err_count = len(res["errors"])
        if err_count == 0:
            self._log(
                f"Synced ZimaOS Dashboard Web URLs for {synced_count} app(s).",
                level="success",
                category="sync",
            )
        else:
            self._log(
                f"Synced {synced_count} app Web URL(s) with {err_count} error(s).",
                level="warning",
                category="sync",
                details="; ".join(e.get("error") or "" for e in res["errors"]),
            )
        return res

    def restore_app_url(self, app_id: str) -> dict[str, Any]:
        """Restore a single ZimaOS app's original local IP Dashboard Web URL."""
        matched = next((r for r in self.config.routes if r.app_id == app_id), None)
        fallback_port: int | None = None
        if matched and ":" in matched.target:
            try:
                fallback_port = int(matched.target.rsplit(":", 1)[1])
            except ValueError:
                fallback_port = None
        res = restore_app_web_url(
            app_id,
            fallback_port=fallback_port,
            config_dir=self._config_dir,
        )
        if res.ok:
            self._log(res.message, level="info", category="sync")
        else:
            self._log(res.error or f"Failed to restore Web URL for '{app_id}'.", level="error", category="sync")
        return res.model_dump()

    async def reload_proxy(self) -> dict[str, Any]:
        """Explicitly regenerate Caddy JSON and reload the reverse proxy."""
        ok, err = await self.caddy_manager.apply_caddy_config(self.config)
        if ok:
            self._log(
                "Caddy reverse proxy configuration reloaded.",
                level="success",
                category="caddy",
            )
        else:
            self._log(
                f"Caddy reverse proxy reload failed: {err}",
                level="error",
                category="caddy",
            )
        return {
            "ok": ok,
            "error": err,
            "caddy": self.caddy_manager.get_caddy_status(self.config),
        }

    async def discover_apps(self) -> list[dict[str, Any]]:
        """Discover host, ZimaOS, and Docker apps with route status."""
        return await discover_apps(self.config)

    def get_logs(self) -> list[dict[str, Any]]:
        """Return persisted operation logs (newest first)."""
        return [entry.model_dump() for entry in self.config_store.load_logs()]

    def clear_logs(self) -> dict[str, Any]:
        """Clear persisted operation logs."""
        self.config_store.clear_logs()
        return {"ok": True}
