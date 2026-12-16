"""Tests for Caddy v2 JSON reverse proxy configuration generation and management."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Callable

import pytest

from app.acme_manager import export_live_certs
from app.caddy_manager import CaddyManager, LAN_IP_RANGES, build_caddy_config
from app.config import (
    AcmeConfig,
    AppConfig,
    ProxyConfig,
    ProxyRoute,
    hash_password,
    verify_password,
)


def _seed_live_cert(
    certs_dir: Path,
    cert_factory: Callable[..., tuple[bytes, bytes]],
    domain: str = "peric-net.duckdns.org",
) -> tuple[Path, Path]:
    cert_pem, key_pem = cert_factory(
        domain=domain, wildcard=True, staging=False, valid_days=89, include_chain=True
    )
    return export_live_certs(domain, cert_pem, key_pem, certs_dir=certs_dir)


def _find_route_for_host(caddy_cfg: dict[str, Any], host: str) -> dict[str, Any] | None:
    routes = caddy_cfg["apps"]["http"]["servers"]["https_proxy"]["routes"]
    for route in routes:
        for matcher in route.get("match", []):
            if host in matcher.get("host", []) and "path" not in matcher:
                return route
    return None


def test_build_caddy_config_graceful_fallback_without_cert(
    isolated_env: dict[str, Any],
) -> None:
    """When no certificate exists yet, Caddy config degrades gracefully with no TLS server."""
    cfg = AppConfig()
    caddy_cfg = build_caddy_config(cfg, certs_dir=isolated_env["certs_dir"])

    assert "admin" in caddy_cfg
    apps = caddy_cfg.get("apps", {})
    assert "tls" not in apps
    servers = apps.get("http", {}).get("servers", {})
    assert "https_proxy" not in servers
    assert "http_redirect" not in servers


def test_build_caddy_config_proxy_disabled(
    isolated_env: dict[str, Any],
    cert_factory: Callable[..., tuple[bytes, bytes]],
) -> None:
    """When proxy.enabled is False, no HTTP or HTTPS servers are configured."""
    _seed_live_cert(isolated_env["certs_dir"], cert_factory)
    cfg = AppConfig(proxy=ProxyConfig(enabled=False))
    caddy_cfg = build_caddy_config(cfg, certs_dir=isolated_env["certs_dir"])

    assert "admin" in caddy_cfg
    assert "apps" not in caddy_cfg


def test_build_caddy_config_http_redirect_wildcard_tls_and_host_matchers(
    isolated_env: dict[str, Any],
    cert_factory: Callable[..., tuple[bytes, bytes]],
) -> None:
    """Verify :80 308 redirect, :443 TLS load_files, and apex + subdomain host matchers."""
    fullchain_path, privkey_path = _seed_live_cert(
        isolated_env["certs_dir"], cert_factory
    )
    cfg = AppConfig(
        acme=AcmeConfig(domain="peric-net.duckdns.org"),
        proxy=ProxyConfig(enabled=True, http_port=80, https_port=443, hsts_enabled=True),
        routes=[
            ProxyRoute(
                id="zimaos",
                name="ZimaOS Dashboard",
                subdomain="",
                target="127.0.0.1:81",
                enabled=True,
            ),
            ProxyRoute(
                id="watchdog",
                name="Telegram Watchdog",
                subdomain="watchdog",
                target="127.0.0.1:8765",
                enabled=True,
            ),
            ProxyRoute(
                id="dispatcharr",
                name="Dispatcharr",
                subdomain="dispatcharr",
                target="127.0.0.1:9191",
                target_scheme="https",
                enabled=True,
            ),
            ProxyRoute(
                id="disabled-app",
                name="Disabled App",
                subdomain="disabled",
                target="127.0.0.1:9999",
                enabled=False,
            ),
        ],
    )

    caddy_cfg = build_caddy_config(cfg, certs_dir=isolated_env["certs_dir"])

    # TLS load_files references the live wildcard cert & key.
    load_files = caddy_cfg["apps"]["tls"]["certificates"]["load_files"]
    assert len(load_files) == 1
    assert load_files[0]["certificate"] == str(fullchain_path)
    assert load_files[0]["key"] == str(privkey_path)

    servers = caddy_cfg["apps"]["http"]["servers"]

    # HTTP -> HTTPS 308 redirect on :80 for configured domain, plus direct LAN IP proxy
    http_srv = servers["http_redirect"]
    assert http_srv["listen"] == [":80"]
    assert http_srv["routes"][0]["match"] == [
        {"host": ["peric-net.duckdns.org", "*.peric-net.duckdns.org"]}
    ]
    redir_handler = http_srv["routes"][0]["handle"][0]
    assert redir_handler["handler"] == "static_response"
    assert redir_handler["status_code"] == 308
    assert redir_handler["headers"]["Location"] == [
        "https://{http.request.host}{http.request.uri}"
    ]
    # LAN IP HTTP access proxies directly to ZimaOS Dashboard without SSL errors
    lan_http_route = http_srv["routes"][1]
    assert lan_http_route["match"] == [{"remote_ip": {"ranges": list(LAN_IP_RANGES)}}]
    assert lan_http_route["handle"][0]["handler"] == "reverse_proxy"
    assert lan_http_route["handle"][0]["upstreams"] == [{"dial": "127.0.0.1:81"}]

    # HTTPS listener on :443 with default_sni for bare-IP TLS handshakes + LAN fallback
    https_srv = servers["https_proxy"]
    assert https_srv["listen"] == [":443"]
    assert https_srv["tls_connection_policies"] == [{"default_sni": "peric-net.duckdns.org"}]
    lan_https_fallback = https_srv["routes"][-2]
    assert lan_https_fallback["match"] == [{"remote_ip": {"ranges": list(LAN_IP_RANGES)}}]
    assert lan_https_fallback["handle"][0]["handler"] == "reverse_proxy"
    assert lan_https_fallback["handle"][0]["upstreams"] == [{"dial": "127.0.0.1:81"}]

    # Apex and subdomain host matchers exist; disabled route is excluded.
    apex_route = _find_route_for_host(caddy_cfg, "peric-net.duckdns.org")
    watchdog_route = _find_route_for_host(caddy_cfg, "watchdog.peric-net.duckdns.org")
    dispatcharr_route = _find_route_for_host(
        caddy_cfg, "dispatcharr.peric-net.duckdns.org"
    )
    disabled_route = _find_route_for_host(caddy_cfg, "disabled.peric-net.duckdns.org")

    assert apex_route is not None
    assert watchdog_route is not None
    assert dispatcharr_route is not None
    assert disabled_route is None

    # Verify reverse_proxy upstream dial addresses and HSTS headers.
    apex_handlers = apex_route["handle"]
    assert any(
        h.get("handler") == "headers"
        and "Strict-Transport-Security" in h.get("response", {}).get("set", {})
        for h in apex_handlers
    )
    apex_rp = [h for h in apex_handlers if h.get("handler") == "reverse_proxy"][0]
    assert apex_rp["upstreams"] == [{"dial": "127.0.0.1:81"}]

    wd_rp = [h for h in watchdog_route["handle"] if h.get("handler") == "reverse_proxy"][0]
    assert wd_rp["upstreams"] == [{"dial": "127.0.0.1:8765"}]

    disp_rp = [
        h for h in dispatcharr_route["handle"] if h.get("handler") == "reverse_proxy"
    ][0]
    assert disp_rp["upstreams"] == [{"dial": "127.0.0.1:9191"}]
    assert disp_rp["transport"]["tls"]["insecure_skip_verify"] is True


def test_build_caddy_config_lan_only_and_basic_auth(
    isolated_env: dict[str, Any],
    cert_factory: Callable[..., tuple[bytes, bytes]],
) -> None:
    """Verify lan_only remote_ip 403 block and http_basic bcrypt authentication."""
    _seed_live_cert(isolated_env["certs_dir"], cert_factory)
    pw_hash = hash_password("s3cr3t-pass!")
    assert verify_password("s3cr3t-pass!", pw_hash) is True

    cfg = AppConfig(
        acme=AcmeConfig(domain="peric-net.duckdns.org"),
        proxy=ProxyConfig(enabled=True, hsts_enabled=False),
        routes=[
            ProxyRoute(
                id="ssl",
                name="SSL Manager",
                subdomain="ssl",
                target="127.0.0.1:8780",
                enabled=True,
                lan_only=True,
                basic_auth_enabled=True,
                basic_auth_user="admin",
                basic_auth_hash=pw_hash,
            ),
        ],
    )

    caddy_cfg = build_caddy_config(cfg, certs_dir=isolated_env["certs_dir"])
    ssl_route = _find_route_for_host(caddy_cfg, "ssl.peric-net.duckdns.org")
    assert ssl_route is not None

    # lan_only wraps handlers inside a subroute with a negated remote_ip -> 403 rule.
    subroute = ssl_route["handle"][0]
    assert subroute["handler"] == "subroute"
    deny_rule, allow_rule = subroute["routes"]

    not_matchers = deny_rule["match"][0]["not"]
    ranges = not_matchers[0]["remote_ip"]["ranges"]
    for required_cidr in (
        "10.0.0.0/8",
        "192.168.0.0/16",
        "172.16.0.0/12",
        "127.0.0.1/8",
    ):
        assert required_cidr in ranges
    assert tuple(ranges) == LAN_IP_RANGES

    deny_handler = deny_rule["handle"][0]
    assert deny_handler["handler"] == "static_response"
    assert deny_handler["status_code"] == 403

    # Allowed branch contains http_basic auth with bcrypt hash + reverse_proxy (no HSTS).
    allow_handlers = allow_rule["handle"]
    assert not any(h.get("handler") == "headers" for h in allow_handlers)

    auth_handlers = [h for h in allow_handlers if h.get("handler") == "authentication"]
    assert len(auth_handlers) == 1
    http_basic = auth_handlers[0]["providers"]["http_basic"]
    assert http_basic["hash"]["algorithm"] == "bcrypt"
    assert http_basic["accounts"] == [{"username": "admin", "password": pw_hash}]
    assert pw_hash.startswith("$2")

    rp_handlers = [h for h in allow_handlers if h.get("handler") == "reverse_proxy"]
    assert len(rp_handlers) == 1
    assert rp_handlers[0]["upstreams"] == [{"dial": "127.0.0.1:8780"}]


@pytest.mark.asyncio
async def test_caddy_manager_writes_caddy_json_when_unmanaged(
    isolated_env: dict[str, Any],
    cert_factory: Callable[..., tuple[bytes, bytes]],
) -> None:
    """With CADDY_MANAGED=0, CaddyManager writes CONFIG_DIR/caddy.json and returns ok=True."""
    _seed_live_cert(isolated_env["certs_dir"], cert_factory)
    mgr = CaddyManager(
        config_dir=isolated_env["config_dir"],
        certs_dir=isolated_env["certs_dir"],
    )
    cfg = AppConfig()
    ok, err = await mgr.apply_caddy_config(cfg)
    assert ok is True
    assert err is None

    written_path = isolated_env["config_dir"] / "caddy.json"
    assert written_path.is_file()
    parsed = json.loads(written_path.read_text(encoding="utf-8"))
    assert "https_proxy" in parsed["apps"]["http"]["servers"]

    status = mgr.get_caddy_status(cfg)
    assert status["running"] is False
    assert status["proxy_enabled"] is True
    assert status["route_count"] == 1


def test_build_caddy_config_zimaos_sso_forward_auth_and_apex_bridge(
    isolated_env: dict[str, Any],
    cert_factory: Callable[..., tuple[bytes, bytes]],
) -> None:
    """Verify ZimaOS SSO apex bridge routes and per-route forward_auth JSON."""
    _seed_live_cert(isolated_env["certs_dir"], cert_factory)
    cfg = AppConfig(
        acme=AcmeConfig(domain="peric-net.duckdns.org"),
        proxy=ProxyConfig(enabled=True, hsts_enabled=True),
        routes=[
            ProxyRoute(
                id="zimaos",
                name="ZimaOS Dashboard",
                subdomain="",
                target="127.0.0.1:81",
                enabled=True,
                require_zimaos_auth=True,  # Must be ignored for apex defense-in-depth
            ),
            ProxyRoute(
                id="watchdog",
                name="Telegram Watchdog",
                subdomain="watchdog",
                target="127.0.0.1:8765",
                enabled=True,
                require_zimaos_auth=True,
                zimaos_admin_only=True,
            ),
            ProxyRoute(
                id="ssl",
                name="SSL Manager",
                subdomain="ssl",
                target="127.0.0.1:8780",
                enabled=True,
                lan_only=True,
                require_zimaos_auth=True,
                zimaos_admin_only=False,
            ),
        ],
    )

    caddy_cfg = build_caddy_config(cfg, certs_dir=isolated_env["certs_dir"])
    https_routes = caddy_cfg["apps"]["http"]["servers"]["https_proxy"]["routes"]

    # First 3 routes must be the apex SSO bridge endpoints, followed by dashboard port proxy
    sso_paths = [r["match"][0].get("path") for r in https_routes[:3]]
    assert sso_paths == [["/_zimaos_sso/*"], ["/v1/users/login"], ["/v1/users/refresh"]]
    assert https_routes[1]["handle"][0]["rewrite"]["uri"] == "/api/zimaos-auth/proxy/login"
    assert https_routes[2]["handle"][0]["rewrite"]["uri"] == "/api/zimaos-auth/proxy/refresh"
    assert (
        https_routes[0]["handle"][0]["headers"]["request"]["set"]["X-Forwarded-Host"]
        == ["{http.request.hostport}"]
    )

    dash_port_route = https_routes[3]
    assert dash_port_route["match"][0]["host"] == ["peric-net.duckdns.org"]
    assert dash_port_route["match"][0]["method"] == ["GET"]
    assert "/v2/dashboard/list" in dash_port_route["match"][0]["path"]
    assert "/v2/app_management/web/appgrid" in dash_port_route["match"][0]["path"]
    assert "/v2/app_management/installed/list" in dash_port_route["match"][0]["path"]
    assert (
        dash_port_route["handle"][0]["rewrite"]["uri"]
        == "/api/zimaos-auth/proxy/zimaos-api{http.request.uri.path}"
    )
    assert (
        dash_port_route["handle"][0]["headers"]["request"]["set"]["X-Forwarded-Host"]
        == ["{http.request.hostport}"]
    )

    # Apex dashboard route itself must NOT get forward_auth (no redirect loop)
    apex_route = https_routes[4]
    assert apex_route["match"] == [{"host": ["peric-net.duckdns.org"]}]
    apex_rps = [h for h in apex_route["handle"] if h.get("handler") == "reverse_proxy"]
    assert len(apex_rps) == 1
    assert apex_rps[0]["headers"]["request"]["set"]["X-Forwarded-Host"] == [
        "{http.request.hostport}"
    ]

    # Watchdog route gets forward_auth (admin_only=true) before upstream reverse_proxy
    wd_route = _find_route_for_host(caddy_cfg, "watchdog.peric-net.duckdns.org")
    assert wd_route is not None
    wd_rps = [h for h in wd_route["handle"] if h.get("handler") == "reverse_proxy"]
    assert len(wd_rps) == 2
    fwd_auth, upstream_rp = wd_rps
    assert fwd_auth["upstreams"] == [{"dial": "127.0.0.1:8780"}]
    assert fwd_auth["rewrite"] == {
        "method": "GET",
        "uri": "/api/zimaos-auth/verify?admin_only=true",
    }
    assert fwd_auth["headers"]["request"]["set"]["X-Forwarded-Host"] == [
        "{http.request.hostport}"
    ]
    assert upstream_rp["upstreams"] == [{"dial": "127.0.0.1:8765"}]

    # SSL Manager route (lan_only=True) gets forward_auth (admin_only=false) inside allow branch
    ssl_route = _find_route_for_host(caddy_cfg, "ssl.peric-net.duckdns.org")
    assert ssl_route is not None
    allow_handlers = ssl_route["handle"][0]["routes"][1]["handle"]
    ssl_rps = [h for h in allow_handlers if h.get("handler") == "reverse_proxy"]
    assert len(ssl_rps) == 2
    assert ssl_rps[0]["rewrite"]["uri"] == "/api/zimaos-auth/verify?admin_only=false"
    assert ssl_rps[1]["upstreams"] == [{"dial": "127.0.0.1:8780"}]
