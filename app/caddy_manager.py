"""Built-in Caddy v2 reverse proxy config generation, reload, and subprocess supervision."""

from __future__ import annotations

import asyncio
import json
import logging
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

import httpx

from app.acme_manager import get_live_cert_paths
from app.config import (
    AppConfig,
    ProxyRoute,
    atomic_write_text,
    compute_fqdn,
    get_app_port,
    get_caddy_admin_url,
    get_caddy_bin,
    get_certs_dir,
    get_config_dir,
    is_caddy_managed,
    sanitize_target,
)
from app.zimaos_auth import ZIMAOS_APP_URL_PROXY_PATHS

logger = logging.getLogger(__name__)

LAN_IP_RANGES: tuple[str, ...] = (
    "127.0.0.1/8",
    "::1/128",
    "10.0.0.0/8",
    "172.16.0.0/12",
    "192.168.0.0/16",
    "100.64.0.0/10",
    "fc00::/7",
)


def _parse_admin_listen(admin_url: str) -> str:
    parsed = urlparse(admin_url)
    if parsed.netloc:
        return parsed.netloc
    cleaned = admin_url.replace("http://", "").replace("https://", "").split("/", 1)[0]
    return cleaned or "127.0.0.1:2019"


def _build_zimaos_forward_auth_handler(
    auth_dial: str, *, admin_only: bool = True
) -> dict[str, Any]:
    """Build Caddy v2 JSON forward_auth handler backed by SSL Manager's ZimaOS verifier."""
    verify_uri = (
        "/api/zimaos-auth/verify?admin_only=true"
        if admin_only
        else "/api/zimaos-auth/verify?admin_only=false"
    )
    return {
        "handler": "reverse_proxy",
        "upstreams": [{"dial": auth_dial}],
        "rewrite": {
            "method": "GET",
            "uri": verify_uri,
        },
        "headers": {
            "request": {
                "set": {
                    "X-Forwarded-Method": ["{http.request.method}"],
                    "X-Forwarded-Uri": ["{http.request.uri}"],
                    "X-Forwarded-Proto": ["{http.request.scheme}"],
                    "X-Forwarded-Host": ["{http.request.hostport}"],
                }
            }
        },
        "handle_response": [
            {
                "match": {"status_code": [2]},
                "routes": [
                    {
                        "handle": [
                            {
                                "handler": "headers",
                                "request": {
                                    "delete": ["X-Zimaos-User", "X-Zimaos-Role"]
                                },
                            }
                        ]
                    },
                    {
                        "match": [
                            {
                                "not": [
                                    {
                                        "vars": {
                                            "{http.reverse_proxy.header.X-Zimaos-User}": [
                                                ""
                                            ]
                                        }
                                    }
                                ]
                            }
                        ],
                        "handle": [
                            {
                                "handler": "headers",
                                "request": {
                                    "set": {
                                        "X-Zimaos-User": [
                                            "{http.reverse_proxy.header.X-Zimaos-User}"
                                        ]
                                    }
                                },
                            }
                        ],
                    },
                    {
                        "match": [
                            {
                                "not": [
                                    {
                                        "vars": {
                                            "{http.reverse_proxy.header.X-Zimaos-Role}": [
                                                ""
                                            ]
                                        }
                                    }
                                ]
                            }
                        ],
                        "handle": [
                            {
                                "handler": "headers",
                                "request": {
                                    "set": {
                                        "X-Zimaos-Role": [
                                            "{http.reverse_proxy.header.X-Zimaos-Role}"
                                        ]
                                    }
                                },
                            }
                        ],
                    },
                    {
                        "match": [
                            {
                                "not": [
                                    {
                                        "vars": {
                                            "{http.reverse_proxy.header.X-Zimaos-Set-Cookie}": [
                                                ""
                                            ]
                                        }
                                    }
                                ]
                            }
                        ],
                        "handle": [
                            {
                                "handler": "headers",
                                "response": {
                                    "add": {
                                        "Set-Cookie": [
                                            "{http.reverse_proxy.header.X-Zimaos-Set-Cookie}"
                                        ]
                                    }
                                },
                            }
                        ],
                    },
                    {
                        "match": [
                            {
                                "not": [
                                    {
                                        "vars": {
                                            "{http.reverse_proxy.header.X-Zimaos-Set-Cookie-Refresh}": [
                                                ""
                                            ]
                                        }
                                    }
                                ]
                            }
                        ],
                        "handle": [
                            {
                                "handler": "headers",
                                "response": {
                                    "add": {
                                        "Set-Cookie": [
                                            "{http.reverse_proxy.header.X-Zimaos-Set-Cookie-Refresh}"
                                        ]
                                    }
                                },
                            }
                        ],
                    },
                ],
            }
        ],
    }


def _build_zimaos_sso_apex_routes(domain: str, auth_dial: str) -> list[dict[str, Any]]:
    """Build Caddy apex-domain routes that bridge ZimaOS login/refresh and /_zimaos_sso/*."""
    fwd_headers = {
        "request": {
            "set": {
                "X-Forwarded-Proto": ["{http.request.scheme}"],
                "X-Forwarded-Host": ["{http.request.hostport}"],
            }
        }
    }
    return [
        {
            "match": [{"host": [domain], "path": ["/_zimaos_sso/*"]}],
            "handle": [
                {
                    "handler": "reverse_proxy",
                    "upstreams": [{"dial": auth_dial}],
                    "headers": fwd_headers,
                }
            ],
            "terminal": True,
        },
        {
            "match": [
                {"host": [domain], "method": ["POST"], "path": ["/v1/users/login"]}
            ],
            "handle": [
                {
                    "handler": "reverse_proxy",
                    "upstreams": [{"dial": auth_dial}],
                    "rewrite": {"uri": "/api/zimaos-auth/proxy/login"},
                    "headers": fwd_headers,
                }
            ],
            "terminal": True,
        },
        {
            "match": [
                {"host": [domain], "method": ["POST"], "path": ["/v1/users/refresh"]}
            ],
            "handle": [
                {
                    "handler": "reverse_proxy",
                    "upstreams": [{"dial": auth_dial}],
                    "rewrite": {"uri": "/api/zimaos-auth/proxy/refresh"},
                    "headers": fwd_headers,
                }
            ],
            "terminal": True,
        },
    ]


def _build_zimaos_dashboard_port_proxy_route(
    domain: str, auth_dial: str
) -> dict[str, Any]:
    """Build Caddy apex route that adapts ZimaOS dashboard app URLs to the active external port."""
    return {
        "match": [
            {
                "host": [domain],
                "method": ["GET"],
                "path": list(ZIMAOS_APP_URL_PROXY_PATHS),
            }
        ],
        "handle": [
            {
                "handler": "reverse_proxy",
                "upstreams": [{"dial": auth_dial}],
                "rewrite": {
                    "uri": "/api/zimaos-auth/proxy/zimaos-api{http.request.uri.path}"
                },
                "headers": {
                    "request": {
                        "set": {
                            "X-Forwarded-Proto": ["{http.request.scheme}"],
                            "X-Forwarded-Host": ["{http.request.hostport}"],
                        }
                    }
                },
            }
        ],
        "terminal": True,
    }


def _build_route_entry(route: ProxyRoute, cfg: AppConfig) -> dict[str, Any]:
    """Build a single Caddy v2 HTTP route object for a ProxyRoute."""
    fqdn = compute_fqdn(route.subdomain, cfg.acme.domain)
    dial_addr = sanitize_target(route.target)

    reverse_proxy: dict[str, Any] = {
        "handler": "reverse_proxy",
        "upstreams": [{"dial": dial_addr}],
        "headers": {
            "request": {
                "set": {
                    "X-Forwarded-Proto": ["{http.request.scheme}"],
                    "X-Forwarded-Host": ["{http.request.hostport}"],
                }
            }
        },
    }
    if route.target_scheme == "https":
        reverse_proxy["transport"] = {
            "protocol": "http",
            "tls": {"insecure_skip_verify": True},
        }

    allowed_handlers: list[dict[str, Any]] = []

    if cfg.proxy.hsts_enabled:
        allowed_handlers.append(
            {
                "handler": "headers",
                "response": {
                    "set": {
                        "Strict-Transport-Security": [
                            "max-age=31536000; includeSubDomains"
                        ]
                    }
                },
            }
        )

    if route.basic_auth_enabled and route.basic_auth_user and route.basic_auth_hash:
        allowed_handlers.append(
            {
                "handler": "authentication",
                "providers": {
                    "http_basic": {
                        "hash": {"algorithm": "bcrypt"},
                        "hash_cache": {},
                        "accounts": [
                            {
                                "username": route.basic_auth_user,
                                "password": route.basic_auth_hash,
                            }
                        ],
                    }
                },
            }
        )

    if route.require_zimaos_auth and route.subdomain.strip():
        auth_dial = f"127.0.0.1:{get_app_port()}"
        allowed_handlers.append(
            _build_zimaos_forward_auth_handler(
                auth_dial, admin_only=route.zimaos_admin_only
            )
        )

    allowed_handlers.append(reverse_proxy)

    if route.lan_only:
        return {
            "match": [{"host": [fqdn]}],
            "handle": [
                {
                    "handler": "subroute",
                    "routes": [
                        {
                            "match": [
                                {
                                    "not": [
                                        {
                                            "remote_ip": {
                                                "ranges": list(LAN_IP_RANGES),
                                            }
                                        }
                                    ]
                                }
                            ],
                            "handle": [
                                {
                                    "handler": "static_response",
                                    "status_code": 403,
                                    "headers": {
                                        "Content-Type": [
                                            "text/plain; charset=utf-8"
                                        ]
                                    },
                                    "body": "403 Forbidden - LAN access only\n",
                                }
                            ],
                            "terminal": True,
                        },
                        {
                            "handle": allowed_handlers,
                        },
                    ],
                }
            ],
            "terminal": True,
        }

    return {
        "match": [{"host": [fqdn]}],
        "handle": allowed_handlers,
        "terminal": True,
    }


def build_caddy_config(
    cfg: AppConfig,
    *,
    certs_dir: Path | str | None = None,
    admin_url: str | None = None,
) -> dict[str, Any]:
    """Generate a complete Caddy v2 JSON configuration dictionary."""
    resolved_admin = get_caddy_admin_url(admin_url)
    admin_listen = _parse_admin_listen(resolved_admin)

    base_config: dict[str, Any] = {
        "admin": {"listen": admin_listen},
    }

    if not cfg.proxy.enabled:
        return base_config

    fullchain_path, privkey_path = get_live_cert_paths(
        cfg.acme.domain, certs_dir=certs_dir
    )
    cert_exists = fullchain_path.is_file() and privkey_path.is_file()

    if not cert_exists:
        # Graceful no-HTTPS fallback so Caddy never fails to boot before first cert issuance.
        base_config["apps"] = {"http": {"servers": {}}}
        return base_config

    redirect_location = (
        "https://{http.request.host}{http.request.uri}"
        if cfg.proxy.https_port == 443
        else f"https://{{http.request.host}}:{cfg.proxy.https_port}{{http.request.uri}}"
    )
    clean_domain = cfg.acme.domain.strip().lower()
    domain_redirect_location = (
        f"https://{clean_domain}{{http.request.uri}}"
        if cfg.proxy.https_port == 443
        else f"https://{clean_domain}:{cfg.proxy.https_port}{{http.request.uri}}"
    )

    # Identify LAN fallback upstream (enabled apex route, defaulting to ZimaOS Dashboard :81)
    lan_fallback_dial = "127.0.0.1:81"
    lan_fallback_scheme = "http"
    for route in cfg.routes:
        if route.enabled and not route.subdomain.strip() and route.target.strip():
            lan_fallback_dial = sanitize_target(route.target)
            lan_fallback_scheme = route.target_scheme
            break

    lan_reverse_proxy: dict[str, Any] = {
        "handler": "reverse_proxy",
        "upstreams": [{"dial": lan_fallback_dial}],
        "headers": {
            "request": {
                "set": {
                    "X-Forwarded-Proto": ["{http.request.scheme}"],
                    "X-Forwarded-Host": ["{http.request.hostport}"],
                }
            }
        },
    }
    if lan_fallback_scheme == "https":
        lan_reverse_proxy["transport"] = {
            "protocol": "http",
            "tls": {"insecure_skip_verify": True},
        }

    domain_hosts = [clean_domain, f"*.{clean_domain}"] if clean_domain else []
    http_routes: list[dict[str, Any]] = []
    if domain_hosts:
        http_routes.append(
            {
                "match": [{"host": domain_hosts}],
                "handle": [
                    {
                        "handler": "static_response",
                        "status_code": 308,
                        "headers": {
                            "Location": [redirect_location],
                        },
                    }
                ],
                "terminal": True,
            }
        )
    # Allow direct LAN IP / local hostname HTTP access (e.g. http://10.0.0.198) without SSL warnings
    http_routes.append(
        {
            "match": [{"remote_ip": {"ranges": list(LAN_IP_RANGES)}}],
            "handle": [lan_reverse_proxy],
            "terminal": True,
        }
    )
    http_routes.append(
        {
            "handle": [
                {
                    "handler": "static_response",
                    "status_code": 308,
                    "headers": {
                        "Location": [
                            domain_redirect_location if clean_domain else redirect_location
                        ],
                    },
                }
            ],
            "terminal": True,
        }
    )

    http_redirect_server: dict[str, Any] = {
        "listen": [f":{cfg.proxy.http_port}"],
        "automatic_https": {
            "disable": True,
            "disable_redirects": True,
        },
        "routes": http_routes,
    }

    https_routes: list[dict[str, Any]] = []
    any_zimaos_auth = any(
        r.enabled and r.require_zimaos_auth and r.subdomain.strip() for r in cfg.routes
    )
    has_apex_route = any(
        r.enabled and not r.subdomain.strip() and r.target.strip() for r in cfg.routes
    )
    auth_dial = f"127.0.0.1:{get_app_port()}"
    if any_zimaos_auth and clean_domain:
        https_routes.extend(_build_zimaos_sso_apex_routes(clean_domain, auth_dial))
    if has_apex_route and clean_domain:
        https_routes.append(
            _build_zimaos_dashboard_port_proxy_route(clean_domain, auth_dial)
        )

    for route in cfg.routes:
        if not route.enabled or not route.target.strip():
            continue
        fqdn = compute_fqdn(route.subdomain, cfg.acme.domain)
        if not fqdn:
            continue
        https_routes.append(_build_route_entry(route, cfg))

    # Allow LAN IP HTTPS fallback (e.g. https://10.0.0.198) to reach ZimaOS Dashboard cleanly
    https_routes.append(
        {
            "match": [{"remote_ip": {"ranges": list(LAN_IP_RANGES)}}],
            "handle": [lan_reverse_proxy],
            "terminal": True,
        }
    )

    https_routes.append(
        {
            "handle": [
                {
                    "handler": "static_response",
                    "status_code": 404,
                    "headers": {"Content-Type": ["text/plain; charset=utf-8"]},
                    "body": "404 Not Found - No proxy route configured for this host\n",
                }
            ],
            "terminal": True,
        }
    )

    tls_policy: dict[str, Any] = {"default_sni": clean_domain} if clean_domain else {}
    https_proxy_server: dict[str, Any] = {
        "listen": [f":{cfg.proxy.https_port}"],
        "automatic_https": {
            "disable": True,
            "disable_redirects": True,
        },
        "tls_connection_policies": [tls_policy],
        "routes": https_routes,
    }

    base_config["apps"] = {
        "tls": {
            "certificates": {
                "load_files": [
                    {
                        "certificate": str(fullchain_path),
                        "key": str(privkey_path),
                    }
                ]
            }
        },
        "http": {
            "servers": {
                "http_redirect": http_redirect_server,
                "https_proxy": https_proxy_server,
            }
        },
    }
    return base_config


class CaddyManager:
    """Supervises the local Caddy v2 process and pushes config reloads via Admin API."""

    def __init__(
        self,
        *,
        config_dir: Path | str | None = None,
        certs_dir: Path | str | None = None,
        caddy_bin: str | None = None,
        admin_url: str | None = None,
    ) -> None:
        self._config_dir = Path(config_dir) if config_dir is not None else None
        self._certs_dir = Path(certs_dir) if certs_dir is not None else None
        self._caddy_bin = caddy_bin
        self._admin_url = admin_url
        self._process: asyncio.subprocess.Process | None = None
        self._last_error: str | None = None
        self._https_active: bool = False

    def _resolve_config_dir(self) -> Path:
        return get_config_dir(self._config_dir)

    def _resolve_certs_dir(self) -> Path:
        return get_certs_dir(self._certs_dir)

    def _resolve_admin_url(self) -> str:
        return get_caddy_admin_url(self._admin_url)

    @property
    def caddy_config_path(self) -> Path:
        return self._resolve_config_dir() / "caddy.json"

    @property
    def is_process_running(self) -> bool:
        return self._process is not None and self._process.returncode is None

    def write_caddy_config_file(self, caddy_cfg: dict[str, Any]) -> Path:
        """Persist generated Caddy JSON to CONFIG_DIR/caddy.json (0600)."""
        payload = json.dumps(caddy_cfg, indent=2) + "\n"
        atomic_write_text(self.caddy_config_path, payload, mode=0o600)
        return self.caddy_config_path

    async def _wait_for_admin_api(self, timeout_seconds: float = 5.0) -> bool:
        admin_url = self._resolve_admin_url()
        deadline = asyncio.get_running_loop().time() + timeout_seconds
        async with httpx.AsyncClient(timeout=1.0) as client:
            while asyncio.get_running_loop().time() < deadline:
                if self._process is not None and self._process.returncode is not None:
                    return False
                try:
                    resp = await client.get(f"{admin_url}/config/")
                    if resp.status_code == 200:
                        return True
                except httpx.HTTPError:
                    pass
                await asyncio.sleep(0.15)
        return False

    async def start_caddy_subprocess(self, cfg: AppConfig) -> bool:
        """Start managed Caddy v2 process and load initial configuration."""
        caddy_cfg = build_caddy_config(
            cfg,
            certs_dir=self._resolve_certs_dir(),
            admin_url=self._resolve_admin_url(),
        )
        self.write_caddy_config_file(caddy_cfg)

        if not is_caddy_managed():
            self._last_error = None
            self._https_active = False
            return False

        if self.is_process_running:
            ok, _ = await self.apply_caddy_config(cfg)
            return ok

        caddy_bin = get_caddy_bin(self._caddy_bin)
        if not Path(caddy_bin).is_file():
            self._last_error = f"Caddy binary not found at {caddy_bin}"
            self._https_active = False
            logger.warning(self._last_error)
            return False

        admin_listen = _parse_admin_listen(self._resolve_admin_url())
        bootstrap_path = self._resolve_config_dir() / ".caddy-bootstrap.json"
        atomic_write_text(
            bootstrap_path,
            json.dumps({"admin": {"listen": admin_listen}}, indent=2) + "\n",
            mode=0o600,
        )

        try:
            self._process = await asyncio.create_subprocess_exec(
                caddy_bin,
                "run",
                "--config",
                str(bootstrap_path),
                stdout=asyncio.subprocess.DEVNULL,
                stderr=None,
            )
        except Exception as exc:
            self._last_error = f"Failed to start Caddy: {exc}"
            self._https_active = False
            logger.error(self._last_error)
            return False

        ready = await self._wait_for_admin_api(timeout_seconds=6.0)
        if not ready:
            exit_info = (
                f"exited with code {self._process.returncode}"
                if self._process and self._process.returncode is not None
                else "timeout"
            )
            self._last_error = f"Caddy admin API did not become ready ({exit_info})"
            self._https_active = False
            logger.error(self._last_error)
            return False

        ok, _ = await self.apply_caddy_config(cfg, _allow_restart=False)
        return ok

    async def stop_caddy_subprocess(self) -> None:
        """Gracefully stop the managed Caddy v2 process."""
        proc = self._process
        self._process = None
        self._https_active = False
        if proc is None or proc.returncode is not None:
            return
        try:
            proc.terminate()
            await asyncio.wait_for(proc.wait(), timeout=5.0)
        except asyncio.TimeoutError:
            try:
                proc.kill()
                await proc.wait()
            except Exception:
                pass
        except ProcessLookupError:
            pass

    async def apply_caddy_config(
        self, cfg: AppConfig, *, _allow_restart: bool = True
    ) -> tuple[bool, str | None]:
        """Generate caddy.json and push it to Caddy's Admin API /load endpoint."""
        caddy_cfg = build_caddy_config(
            cfg,
            certs_dir=self._resolve_certs_dir(),
            admin_url=self._resolve_admin_url(),
        )
        self.write_caddy_config_file(caddy_cfg)

        has_https_server = "https_proxy" in caddy_cfg.get("apps", {}).get(
            "http", {}
        ).get("servers", {})

        if not is_caddy_managed():
            self._last_error = None
            self._https_active = False
            return True, None

        if not self.is_process_running:
            if not _allow_restart:
                self._last_error = "Caddy process is not running"
                self._https_active = False
                return False, self._last_error
            started = await self.start_caddy_subprocess(cfg)
            if not started:
                return False, self._last_error
            return True, None

        admin_url = self._resolve_admin_url()
        try:
            async with httpx.AsyncClient(timeout=5.0) as client:
                resp = await client.post(
                    f"{admin_url}/load",
                    json=caddy_cfg,
                    headers={"Content-Type": "application/json"},
                )
            if resp.status_code == 200:
                self._last_error = None
                self._https_active = bool(cfg.proxy.enabled and has_https_server)
                return True, None

            detail = resp.text.strip() or f"HTTP {resp.status_code}"
            self._last_error = f"Caddy reload failed ({resp.status_code}): {detail}"
            self._https_active = False
            return False, self._last_error
        except Exception as exc:
            self._last_error = f"Caddy Admin API error: {exc}"
            self._https_active = False
            return False, self._last_error

    def get_caddy_status(self, cfg: AppConfig) -> dict[str, Any]:
        """Return structured Caddy reverse proxy status for /api/status."""
        running = self.is_process_running if is_caddy_managed() else False
        fullchain_path, privkey_path = get_live_cert_paths(
            cfg.acme.domain, certs_dir=self._resolve_certs_dir()
        )
        cert_exists = fullchain_path.is_file() and privkey_path.is_file()
        https_active = bool(
            running and cfg.proxy.enabled and cert_exists and self._https_active
        )
        return {
            "running": running,
            "proxy_enabled": cfg.proxy.enabled,
            "https_active": https_active,
            "http_port": cfg.proxy.http_port,
            "https_port": cfg.proxy.https_port,
            "route_count": sum(1 for r in cfg.routes if r.enabled),
            "last_error": self._last_error,
        }


_default_caddy_manager = CaddyManager()


async def start_caddy_subprocess(cfg: AppConfig) -> bool:
    """Module-level convenience wrapper for starting Caddy."""
    return await _default_caddy_manager.start_caddy_subprocess(cfg)


async def stop_caddy_subprocess() -> None:
    """Module-level convenience wrapper for stopping Caddy."""
    await _default_caddy_manager.stop_caddy_subprocess()


async def apply_caddy_config(cfg: AppConfig) -> tuple[bool, str | None]:
    """Module-level convenience wrapper for applying Caddy config."""
    return await _default_caddy_manager.apply_caddy_config(cfg)


def get_caddy_status(cfg: AppConfig) -> dict[str, Any]:
    """Module-level convenience wrapper for Caddy status."""
    return _default_caddy_manager.get_caddy_status(cfg)
