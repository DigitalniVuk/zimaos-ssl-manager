"""Tests for ZimaOS app auto-discovery and full FastAPI REST API endpoints."""

from __future__ import annotations

import asyncio
import json
import stat
from pathlib import Path
from typing import Any, Callable

import pytest
from fastapi.testclient import TestClient

from app.acme_manager import get_lego_cert_paths
from app.config import AppConfig, ProxyRoute, verify_password
from app.discovery import discover_apps


# ---------------------------------------------------------------------------
# App discovery tests
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_discover_apps_finds_builtins_and_compose_apps(
    isolated_env: dict[str, Any],
) -> None:
    """Discovery finds ZimaOS Dashboard, SSL Manager, Telegram Watchdog, and Dispatcharr."""
    cfg = AppConfig()  # Default route routes zimaos-dashboard (127.0.0.1:81)
    apps = await discover_apps(
        cfg,
        apps_dir=isolated_env["zimaos_apps_dir"],
        docker_socket=str(isolated_env["root"] / "nonexistent-docker.sock"),
    )

    by_id = {a["app_id"]: a for a in apps}
    assert set(by_id.keys()) == {
        "zimaos-dashboard",
        "ssl-manager",
        "telegram-watchdog",
        "dispatcharr",
    }

    assert by_id["zimaos-dashboard"]["port"] == 81
    assert by_id["zimaos-dashboard"]["suggested_subdomain"] == ""
    assert by_id["zimaos-dashboard"]["already_routed"] is True
    assert by_id["zimaos-dashboard"]["route_id"] == "zimaos"

    assert by_id["ssl-manager"]["port"] == 8780
    assert by_id["ssl-manager"]["suggested_subdomain"] == "ssl"
    assert by_id["ssl-manager"]["already_routed"] is False

    assert by_id["telegram-watchdog"]["name"] == "Telegram Watchdog"
    assert by_id["telegram-watchdog"]["port"] == 8765
    assert by_id["telegram-watchdog"]["suggested_subdomain"] == "watchdog"
    assert by_id["telegram-watchdog"]["target"] == "127.0.0.1:8765"
    assert by_id["telegram-watchdog"]["already_routed"] is False

    assert by_id["dispatcharr"]["name"] == "Dispatcharr"
    assert by_id["dispatcharr"]["port"] == 9191
    assert by_id["dispatcharr"]["suggested_subdomain"] == "dispatcharr"
    assert by_id["dispatcharr"]["already_routed"] is False

    # Adding a route for telegram-watchdog marks it already_routed=True.
    cfg.routes.append(
        ProxyRoute(
            id="watchdog-route",
            name="Telegram Watchdog",
            subdomain="watchdog",
            target="127.0.0.1:8765",
            app_id="telegram-watchdog",
        )
    )
    apps_after = await discover_apps(
        cfg,
        apps_dir=isolated_env["zimaos_apps_dir"],
        docker_socket=str(isolated_env["root"] / "nonexistent-docker.sock"),
    )
    wd_after = next(a for a in apps_after if a["app_id"] == "telegram-watchdog")
    assert wd_after["already_routed"] is True
    assert wd_after["route_id"] == "watchdog-route"


# ---------------------------------------------------------------------------
# FastAPI REST API tests
# ---------------------------------------------------------------------------


def test_health_status_and_static_assets(test_client: TestClient) -> None:
    health = test_client.get("/api/health")
    assert health.status_code == 200
    hdata = health.json()
    assert hdata["status"] == "ok"
    assert hdata["version"]
    assert hdata["git_sha"]

    status = test_client.get("/api/status")
    assert status.status_code == 200
    sdata = status.json()
    assert sdata["domain"] == "peric-net.duckdns.org"
    assert sdata["provider"] == "duckdns"
    assert sdata["acme_configured"] is False
    assert sdata["busy"] is False
    assert sdata["active_cert"] is None
    assert sdata["zimaos_cert"] is not None
    assert sdata["zimaos_cert"]["is_self_signed"] is True
    assert "live_fullchain" in sdata["cert_paths"]
    assert "zimaos_fullchain" in sdata["cert_paths"]
    assert sdata["caddy"]["proxy_enabled"] is True
    assert sdata["caddy"]["route_count"] == 1

    # Web UI index and static assets must all serve HTTP 200.
    idx = test_client.get("/")
    assert idx.status_code == 200
    assert "text/html" in idx.headers.get("content-type", "")

    for asset in ("/static/styles.css", "/static/app.js", "/static/icon.svg"):
        resp = test_client.get(asset)
        assert resp.status_code == 200, f"Expected 200 for {asset}, got {resp.status_code}"
        assert len(resp.content) > 0


def test_config_token_masking_preservation_and_clearing(
    test_client: TestClient,
    isolated_env: dict[str, Any],
) -> None:
    secret_token = "duckdns-top-secret-token-4242"

    # Initial GET /api/config has no token.
    r0 = test_client.get("/api/config")
    assert r0.status_code == 200
    c0 = r0.json()
    assert c0["acme"]["has_token"] is False
    assert c0["acme"]["dns_token"] == ""

    # Save token & email via PUT /api/config.
    r1 = test_client.put(
        "/api/config",
        json={
            "acme": {
                "domain": "peric-net.duckdns.org",
                "email": "admin@example.com",
                "dns_token": secret_token,
                "staging": True,
            },
            "proxy": {"hsts_enabled": True},
        },
    )
    assert r1.status_code == 200
    c1 = r1.json()
    assert c1["acme"]["has_token"] is True
    assert c1["acme"]["dns_token"] != secret_token
    assert "•" in c1["acme"]["dns_token"]
    assert secret_token not in r1.text

    # Stored config.json should have 0600 permissions.
    cfg_file = isolated_env["config_dir"] / "config.json"
    assert cfg_file.is_file()
    assert stat.S_IMODE(cfg_file.stat().st_mode) == 0o600

    # Updating other fields WITHOUT dns_token preserves the stored token.
    r2 = test_client.put(
        "/api/config",
        json={"acme": {"propagation_seconds": 45}},
    )
    assert r2.status_code == 200
    assert r2.json()["acme"]["has_token"] is True
    assert r2.json()["acme"]["propagation_seconds"] == 45
    stored = json.loads(cfg_file.read_text(encoding="utf-8"))
    assert stored["acme"]["dns_token"] == secret_token

    # Sending back the masked token ALSO preserves the stored token.
    r3 = test_client.put(
        "/api/config",
        json={"acme": {"dns_token": c1["acme"]["dns_token"], "staging": False}},
    )
    assert r3.status_code == 200
    assert r3.json()["acme"]["has_token"] is True
    assert r3.json()["acme"]["staging"] is False
    stored = json.loads(cfg_file.read_text(encoding="utf-8"))
    assert stored["acme"]["dns_token"] == secret_token

    # Passing clear_token=True clears the stored token cleanly.
    r4 = test_client.put("/api/config", json={"clear_token": True})
    assert r4.status_code == 200
    assert r4.json()["acme"]["has_token"] is False
    assert r4.json()["acme"]["dns_token"] == ""
    stored = json.loads(cfg_file.read_text(encoding="utf-8"))
    assert stored["acme"]["dns_token"] == ""


def test_routes_crud_basic_auth_hashing_and_computed_urls(
    test_client: TestClient,
    isolated_env: dict[str, Any],
) -> None:
    # Default routes list contains ZimaOS apex route.
    initial = test_client.get("/api/routes")
    assert initial.status_code == 200
    routes0 = initial.json()
    assert len(routes0) == 1
    assert routes0[0]["id"] == "zimaos"
    assert routes0[0]["fqdn"] == "peric-net.duckdns.org"
    assert routes0[0]["url"] == "https://peric-net.duckdns.org"
    assert "basic_auth_hash" not in routes0[0]

    # Create a route with basic auth password and lan_only=True.
    raw_password = "ultra-secret-route-pass!"
    create_resp = test_client.post(
        "/api/routes",
        json={
            "name": "Telegram Watchdog",
            "subdomain": "watchdog",
            "target": "127.0.0.1:8765",
            "target_scheme": "http",
            "enabled": True,
            "lan_only": True,
            "basic_auth_enabled": True,
            "basic_auth_user": "vuk",
            "basic_auth_password": raw_password,
            "app_id": "telegram-watchdog",
        },
    )
    assert create_resp.status_code == 200
    created = create_resp.json()
    route_id = created["id"]
    assert created["fqdn"] == "watchdog.peric-net.duckdns.org"
    assert created["url"] == "https://watchdog.peric-net.duckdns.org"
    assert created["lan_only"] is True
    assert created["basic_auth_enabled"] is True
    assert created["basic_auth_user"] == "vuk"
    assert created["has_password"] is True
    assert "basic_auth_hash" not in created
    assert "basic_auth_password" not in created
    assert raw_password not in create_resp.text

    # Verify bcrypt hash was persisted on disk (not plaintext).
    cfg_data = json.loads(
        (isolated_env["config_dir"] / "config.json").read_text(encoding="utf-8")
    )
    stored_route = next(r for r in cfg_data["routes"] if r["id"] == route_id)
    assert stored_route["basic_auth_hash"] != raw_password
    assert stored_route["basic_auth_hash"].startswith("$2")
    assert verify_password(raw_password, stored_route["basic_auth_hash"]) is True

    # GET /api/routes never leaks hash or plaintext.
    list_resp = test_client.get("/api/routes")
    assert list_resp.status_code == 200
    assert raw_password not in list_resp.text
    assert stored_route["basic_auth_hash"] not in list_resp.text
    listed_wd = next(r for r in list_resp.json() if r["id"] == route_id)
    assert listed_wd["has_password"] is True

    # Duplicate FQDN returns 409 Conflict.
    dup = test_client.post(
        "/api/routes",
        json={
            "name": "Duplicate Watchdog",
            "subdomain": "watchdog",
            "target": "127.0.0.1:8766",
        },
    )
    assert dup.status_code == 409

    # PUT /api/routes/{id} omitting password preserves existing hash.
    upd1 = test_client.put(
        f"/api/routes/{route_id}",
        json={"name": "Watchdog Renamed", "lan_only": False},
    )
    assert upd1.status_code == 200
    assert upd1.json()["name"] == "Watchdog Renamed"
    assert upd1.json()["lan_only"] is False
    assert upd1.json()["has_password"] is True

    # PUT /api/routes/{id} with clear_password=True clears password & disables basic auth.
    upd2 = test_client.put(
        f"/api/routes/{route_id}",
        json={"clear_password": True},
    )
    assert upd2.status_code == 200
    assert upd2.json()["has_password"] is False
    assert upd2.json()["basic_auth_enabled"] is False

    # GET /api/apps/discover now marks telegram-watchdog as already_routed.
    disc = test_client.get("/api/apps/discover")
    assert disc.status_code == 200
    wd_disc = next(a for a in disc.json() if a["app_id"] == "telegram-watchdog")
    assert wd_disc["already_routed"] is True
    assert wd_disc["route_id"] == route_id

    # DELETE /api/routes/{id} removes route; deleting again yields 404.
    del_resp = test_client.delete(f"/api/routes/{route_id}")
    assert del_resp.status_code == 200
    assert del_resp.json() == {"ok": True, "deleted": route_id}

    del_again = test_client.delete(f"/api/routes/{route_id}")
    assert del_again.status_code == 404


def test_certs_issue_sync_reload_and_logs_endpoints(
    test_client: TestClient,
    isolated_env: dict[str, Any],
    cert_factory: Callable[..., tuple[bytes, bytes]],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    domain = "peric-net.duckdns.org"
    secret_token = "duckdns-api-issue-secret-8888"

    # Configure ACME first via PUT /api/config.
    cfg_resp = test_client.put(
        "/api/config",
        json={
            "acme": {
                "provider": "duckdns",
                "domain": domain,
                "include_wildcard": True,
                "email": "ops@example.com",
                "dns_token": secret_token,
                "staging": False,
            },
            "sync": {"sync_zimaos_ssl": True, "zimaos_ssl_port": 8443},
        },
    )
    assert cfg_resp.status_code == 200

    # Mock lego subprocess to emit a real generated wildcard PEM certificate.
    cert_pem, key_pem = cert_factory(
        domain=domain, wildcard=True, staging=False, valid_days=89, include_chain=True
    )

    class _FakeLegoProc:
        returncode = 0

        async def communicate(self) -> tuple[bytes, bytes]:
            return (f"lego issued cert with token={secret_token}\n".encode(), b"")

        def kill(self) -> None:
            pass

        async def wait(self) -> int:
            return 0

    async def _fake_exec(*argv: str, **kwargs: Any) -> _FakeLegoProc:
        lego_path = Path(argv[argv.index("--path") + 1])
        crt_path, key_path = get_lego_cert_paths(lego_path, domain)
        crt_path.parent.mkdir(parents=True, exist_ok=True)
        crt_path.write_bytes(cert_pem)
        key_path.write_bytes(key_pem)
        return _FakeLegoProc()

    monkeypatch.setattr(asyncio, "create_subprocess_exec", _fake_exec)

    # Spy on Caddy reload to confirm issue triggers apply_caddy_config.
    manager = test_client.app.state.manager
    reload_calls: list[str] = []
    orig_apply = manager.caddy_manager.apply_caddy_config

    async def _spy_apply(cfg: Any, **kwargs: Any) -> tuple[bool, str | None]:
        reload_calls.append(cfg.acme.domain)
        return await orig_apply(cfg, **kwargs)

    monkeypatch.setattr(manager.caddy_manager, "apply_caddy_config", _spy_apply)

    # POST /api/certs/issue
    issue_resp = test_client.post("/api/certs/issue", json={"force": False})
    assert issue_resp.status_code == 200
    idata = issue_resp.json()
    assert idata["ok"] is True
    assert idata["synced"] is True
    assert idata["caddy_reloaded"] is True
    assert idata["error"] is None
    assert idata["cert"]["subject"] == domain
    assert "*.peric-net.duckdns.org" in idata["cert"]["sans"]
    assert secret_token not in idata["log"]
    assert len(reload_calls) >= 1

    # Status now reflects active Let's Encrypt cert & synced ZimaOS cert.
    st = test_client.get("/api/status").json()
    assert st["acme_configured"] is True
    assert st["active_cert"] is not None
    assert st["active_cert"]["is_self_signed"] is False
    assert st["zimaos_cert"] is not None
    assert st["zimaos_cert"]["is_self_signed"] is False

    # POST /api/certs/renew without force skips because 89 > 30 days left.
    renew_skip = test_client.post("/api/certs/renew", json={"force": False})
    assert renew_skip.status_code == 200
    assert renew_skip.json()["ok"] is True
    assert renew_skip.json()["renewed"] is False

    # POST /api/certs/sync manually re-syncs without overwriting original backup.
    sync_resp = test_client.post("/api/certs/sync")
    assert sync_resp.status_code == 200
    sdata = sync_resp.json()
    assert sdata["ok"] is True
    assert sdata["synced"] is True
    assert sdata["backed_up"] is False
    assert sdata["reload_triggered"] is True
    assert sdata["zimaos_cert"]["is_self_signed"] is False

    # POST /api/proxy/reload
    reload_resp = test_client.post("/api/proxy/reload")
    assert reload_resp.status_code == 200
    assert reload_resp.json()["ok"] is True

    # GET /api/logs must contain entries and NEVER leak secret_token.
    logs_resp = test_client.get("/api/logs")
    assert logs_resp.status_code == 200
    logs = logs_resp.json()
    assert len(logs) >= 3
    assert secret_token not in logs_resp.text

    # DELETE /api/logs clears all entries.
    del_logs = test_client.delete("/api/logs")
    assert del_logs.status_code == 200
    assert del_logs.json() == {"ok": True}
    assert test_client.get("/api/logs").json() == []


def test_zimaos_app_web_url_auto_sync_discovery_and_restore(
    test_client: TestClient,
    isolated_env: dict[str, Any],
    cert_factory: Callable[..., tuple[bytes, bytes]],
) -> None:
    """Creating/syncing an app route updates ZimaOS x-casaos Web URL without breaking discovery, and restores on disable/delete/restore."""
    from app.acme_manager import export_live_certs
    from app.zimaos_sync import get_app_web_url_info

    domain = "peric-net.duckdns.org"
    cert_pem, key_pem = cert_factory(
        domain=domain, wildcard=True, staging=False, valid_days=89, include_chain=True
    )
    export_live_certs(domain, cert_pem, key_pem, certs_dir=isolated_env["certs_dir"])

    # Create route for Dispatcharr (app_id='dispatcharr') -> auto-syncs ZimaOS Dashboard Web URL.
    create_resp = test_client.post(
        "/api/routes",
        json={
            "name": "Dispatcharr",
            "subdomain": "dispatcharr",
            "target": "127.0.0.1:9191",
            "enabled": True,
            "app_id": "dispatcharr",
            "sync_zimaos_url": True,
        },
    )
    assert create_resp.status_code == 200
    created = create_resp.json()
    assert created["zimaos_url_synced"] is True

    # Verify /host/zimaos-apps/dispatcharr/docker-compose.yml x-casaos updated live.
    info = get_app_web_url_info("dispatcharr", apps_dir=isolated_env["zimaos_apps_dir"])
    assert info is not None
    assert info["scheme"] == "https"
    assert info["hostname"] == "dispatcharr.peric-net.duckdns.org"
    assert info["port_map"] == "443"

    # Discovery MUST still detect the true container port (9191), NOT 443!
    apps = test_client.get("/api/apps/discover").json()
    disp = next(a for a in apps if a["app_id"] == "dispatcharr")
    assert disp["port"] == 9191
    assert disp["target"] == "127.0.0.1:9191"
    assert disp["zimaos_url_synced"] is True

    # Explicit POST /api/apps/sync-urls succeeds cleanly.
    sync_all = test_client.post("/api/apps/sync-urls")
    assert sync_all.status_code == 200
    assert sync_all.json()["ok"] is True

    # Explicit POST /api/apps/dispatcharr/restore-url restores original local http:9191 URL.
    rest_resp = test_client.post("/api/apps/dispatcharr/restore-url")
    assert rest_resp.status_code == 200
    assert rest_resp.json()["ok"] is True
    assert rest_resp.json()["restored"] is True
    restored_info = get_app_web_url_info("dispatcharr", apps_dir=isolated_env["zimaos_apps_dir"])
    assert restored_info is not None
    assert restored_info["scheme"] == "http"
    assert restored_info["hostname"] == ""
    assert restored_info["port_map"] == "9191"

    # Re-enabling/updating subdomain re-syncs to new subdomain, then disabling restores local URL.
    upd_resp = test_client.put(
        f"/api/routes/{created['id']}",
        json={"subdomain": "tv", "enabled": True, "sync_zimaos_url": True},
    )
    assert upd_resp.status_code == 200
    assert upd_resp.json()["zimaos_url_synced"] is True
    assert (
        get_app_web_url_info("dispatcharr", apps_dir=isolated_env["zimaos_apps_dir"])["hostname"]
        == "tv.peric-net.duckdns.org"
    )

    dis_resp = test_client.put(f"/api/routes/{created['id']}", json={"enabled": False})
    assert dis_resp.status_code == 200
    assert dis_resp.json()["zimaos_url_synced"] is False
    after_disable = get_app_web_url_info("dispatcharr", apps_dir=isolated_env["zimaos_apps_dir"])
    assert after_disable["scheme"] == "http"
    assert after_disable["hostname"] == ""
    assert after_disable["port_map"] == "9191"
