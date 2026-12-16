"""Tests for native ZimaOS SSO authentication bridge and Caddy forward_auth verifier."""

from __future__ import annotations

from typing import Any
from urllib.parse import parse_qs, urlparse

import httpx
import pytest
from fastapi.testclient import TestClient

from app.zimaos_auth import (
    SSO_ACCESS_COOKIE,
    SSO_REFRESH_COOKIE,
    extract_tokens_from_zimaos_response,
    is_safe_redirect_url,
    rewrite_zimaos_app_urls,
)


def _patch_zimaos_gateway(
    monkeypatch: pytest.MonkeyPatch,
    handler: Any,
) -> None:
    """Route all httpx.AsyncClient calls to a custom MockTransport handler."""
    transport = httpx.MockTransport(handler)
    real_async_client = httpx.AsyncClient

    def _patched_async_client(*args: Any, **kwargs: Any) -> httpx.AsyncClient:
        kwargs["transport"] = transport
        return real_async_client(*args, **kwargs)

    monkeypatch.setattr(httpx, "AsyncClient", _patched_async_client)


def test_extract_tokens_from_zimaos_response() -> None:
    login_body = {
        "success": 200,
        "data": {
            "token": {
                "access_token": "acc-123",
                "refresh_token": "ref-456",
            }
        },
    }
    assert extract_tokens_from_zimaos_response(login_body) == ("acc-123", "ref-456")

    refresh_body = {
        "success": 200,
        "data": {
            "access_token": "acc-new",
            "refresh_token": "ref-new",
        },
    }
    assert extract_tokens_from_zimaos_response(refresh_body) == ("acc-new", "ref-new")

    failed_body = {"success": 400, "message": "Invalid credentials"}
    assert extract_tokens_from_zimaos_response(failed_body) == ("", "")


def test_is_safe_redirect_url() -> None:
    base = "peric-net.duckdns.org"
    assert is_safe_redirect_url("https://peric-net.duckdns.org/", base) is True
    assert is_safe_redirect_url("https://watchdog.peric-net.duckdns.org/alerts", base) is True
    assert is_safe_redirect_url("https://ssl.peric-net.duckdns.org:8443/", base) is True

    assert is_safe_redirect_url("https://evil.com/", base) is False
    assert is_safe_redirect_url("https://evil-peric-net.duckdns.org/", base) is False
    assert is_safe_redirect_url("javascript:alert(1)", base) is False
    assert is_safe_redirect_url("//evil.com/x", base) is False
    assert is_safe_redirect_url("", base) is False


def test_route_crud_zimaos_auth_and_apex_guard(test_client: TestClient) -> None:
    """Creating/updating routes with require_zimaos_auth works and blocks apex lock."""
    # Set base domain so FQDN checks are realistic
    test_client.put("/api/config", json={"acme": {"domain": "peric-net.duckdns.org"}})

    # Attempting to lock apex route must return 400
    apex_bad = test_client.put(
        "/api/routes/zimaos",
        json={"require_zimaos_auth": True},
    )
    assert apex_bad.status_code == 400

    # Creating a protected subdomain route succeeds
    created = test_client.post(
        "/api/routes",
        json={
            "id": "watchdog",
            "name": "Telegram Watchdog",
            "subdomain": "watchdog",
            "target": "127.0.0.1:8765",
            "require_zimaos_auth": True,
            "zimaos_admin_only": True,
        },
    )
    assert created.status_code == 200
    body = created.json()
    assert body["require_zimaos_auth"] is True
    assert body["zimaos_admin_only"] is True

    # Updating zimaos_admin_only preserves require_zimaos_auth
    updated = test_client.put(
        "/api/routes/watchdog",
        json={"zimaos_admin_only": False},
    )
    assert updated.status_code == 200
    assert updated.json()["require_zimaos_auth"] is True
    assert updated.json()["zimaos_admin_only"] is False


def test_forward_auth_unauthenticated_html_redirects_preserving_port_and_api_401(
    test_client: TestClient,
) -> None:
    test_client.put("/api/config", json={"acme": {"domain": "peric-net.duckdns.org"}})

    # Browser HTML navigation over remote port :8443 -> 302 to apex:8443 bridge
    resp = test_client.get(
        "/api/zimaos-auth/verify?admin_only=true",
        headers={
            "Accept": "text/html,application/xhtml+xml",
            "X-Forwarded-Method": "GET",
            "X-Forwarded-Uri": "/alerts?tab=1",
            "X-Forwarded-Proto": "https",
            "X-Forwarded-Host": "watchdog.peric-net.duckdns.org:8443",
        },
        follow_redirects=False,
    )
    assert resp.status_code == 302
    loc = resp.headers["location"]
    parsed = urlparse(loc)
    assert parsed.scheme == "https"
    assert parsed.netloc == "peric-net.duckdns.org:8443"
    assert parsed.path == "/_zimaos_sso/bridge"
    qs = parse_qs(parsed.query)
    assert qs["to"] == ["https://watchdog.peric-net.duckdns.org:8443/alerts?tab=1"]

    # Unauthenticated API call -> 401 JSON
    api_resp = test_client.get(
        "/api/zimaos-auth/verify?admin_only=true",
        headers={
            "Accept": "application/json",
            "X-Forwarded-Method": "GET",
            "X-Forwarded-Uri": "/api/status",
            "X-Forwarded-Proto": "https",
            "X-Forwarded-Host": "watchdog.peric-net.duckdns.org",
        },
        follow_redirects=False,
    )
    assert api_resp.status_code == 401
    assert "authentication required" in api_resp.json()["detail"].lower()


def test_forward_auth_valid_admin_and_non_admin_enforcement(
    test_client: TestClient,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    test_client.put("/api/config", json={"acme": {"domain": "peric-net.duckdns.org"}})

    def mock_gateway(request: httpx.Request) -> httpx.Response:
        auth = request.headers.get("authorization", "")
        if request.url.path == "/v1/users/current":
            if auth == "admin-jwt":
                return httpx.Response(
                    200,
                    json={"success": 200, "data": {"id": 1, "username": "DigitalniVuk", "role": "admin"}},
                )
            if auth == "guest-jwt":
                return httpx.Response(
                    200,
                    json={"success": 200, "data": {"id": 2, "username": "guest", "role": "user"}},
                )
            return httpx.Response(401, json={"success": 401, "message": "Unauthorized"})
        return httpx.Response(404)

    _patch_zimaos_gateway(monkeypatch, mock_gateway)

    # Admin cookie passes admin_only=true
    test_client.cookies.set(SSO_ACCESS_COOKIE, "admin-jwt")
    ok_resp = test_client.get(
        "/api/zimaos-auth/verify?admin_only=true",
        headers={
            "Accept": "text/html",
            "X-Forwarded-Host": "watchdog.peric-net.duckdns.org",
            "X-Forwarded-Proto": "https",
        },
    )
    assert ok_resp.status_code == 200
    assert ok_resp.headers["x-zimaos-user"] == "DigitalniVuk"
    assert ok_resp.headers["x-zimaos-role"] == "admin"

    # Standard user blocked on admin_only=true (403 HTML), allowed on admin_only=false
    test_client.cookies.set(SSO_ACCESS_COOKIE, "guest-jwt")
    denied_html = test_client.get(
        "/api/zimaos-auth/verify?admin_only=true",
        headers={
            "Accept": "text/html",
            "X-Forwarded-Host": "watchdog.peric-net.duckdns.org",
            "X-Forwarded-Proto": "https",
        },
    )
    assert denied_html.status_code == 403
    assert "Administrator Access Required" in denied_html.text

    denied_api = test_client.get(
        "/api/zimaos-auth/verify?admin_only=true",
        headers={
            "Accept": "application/json",
            "X-Forwarded-Uri": "/api/status",
            "X-Forwarded-Host": "watchdog.peric-net.duckdns.org",
            "X-Forwarded-Proto": "https",
        },
    )
    assert denied_api.status_code == 403

    allowed_non_admin = test_client.get(
        "/api/zimaos-auth/verify?admin_only=false",
        headers={
            "Accept": "text/html",
            "X-Forwarded-Host": "watchdog.peric-net.duckdns.org",
            "X-Forwarded-Proto": "https",
        },
    )
    assert allowed_non_admin.status_code == 200
    assert allowed_non_admin.headers["x-zimaos-user"] == "guest"


def test_forward_auth_silent_refresh_rotates_cookies(
    test_client: TestClient,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    test_client.put("/api/config", json={"acme": {"domain": "peric-net.duckdns.org"}})

    def mock_gateway(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/v1/users/current":
            if request.headers.get("authorization") == "fresh-access-jwt":
                return httpx.Response(
                    200,
                    json={"success": 200, "data": {"id": 1, "username": "DigitalniVuk", "role": "admin"}},
                )
            return httpx.Response(401, json={"success": 401})
        if request.url.path == "/v1/users/refresh":
            return httpx.Response(
                200,
                json={
                    "success": 200,
                    "data": {
                        "access_token": "fresh-access-jwt",
                        "refresh_token": "rotated-refresh-jwt",
                    },
                },
            )
        return httpx.Response(404)

    _patch_zimaos_gateway(monkeypatch, mock_gateway)

    test_client.cookies.set(SSO_ACCESS_COOKIE, "expired-jwt")
    test_client.cookies.set(SSO_REFRESH_COOKIE, "old-refresh-jwt")

    resp = test_client.get(
        "/api/zimaos-auth/verify?admin_only=true",
        headers={
            "Accept": "application/json",
            "X-Forwarded-Uri": "/api/status",
            "X-Forwarded-Proto": "https",
            "X-Forwarded-Host": "ssl.peric-net.duckdns.org",
        },
    )
    assert resp.status_code == 200
    assert "zimaos_sso_token=fresh-access-jwt" in resp.headers["x-zimaos-set-cookie"]
    assert "Domain=.peric-net.duckdns.org" in resp.headers["x-zimaos-set-cookie"]
    assert "HttpOnly" in resp.headers["x-zimaos-set-cookie"]
    assert "zimaos_sso_refresh=rotated-refresh-jwt" in resp.headers["x-zimaos-set-cookie-refresh"]


def test_login_proxy_bridge_session_and_logout(
    test_client: TestClient,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    test_client.put("/api/config", json={"acme": {"domain": "peric-net.duckdns.org"}})

    def mock_gateway(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/v1/users/login":
            if b"goodpass" in request.content:
                return httpx.Response(
                    200,
                    json={
                        "success": 200,
                        "data": {
                            "token": {
                                "access_token": "login-acc-jwt",
                                "refresh_token": "login-ref-jwt",
                            }
                        },
                    },
                )
            return httpx.Response(400, json={"success": 400, "message": "Invalid password"})
        if request.url.path == "/v1/users/current":
            if request.headers.get("authorization") == "login-acc-jwt":
                return httpx.Response(
                    200,
                    json={"success": 200, "data": {"id": 1, "username": "DigitalniVuk", "role": "admin"}},
                )
            return httpx.Response(401)
        return httpx.Response(404)

    _patch_zimaos_gateway(monkeypatch, mock_gateway)

    # Failed login must not set SSO cookies
    bad_login = test_client.post(
        "/api/zimaos-auth/proxy/login",
        json={"username": "DigitalniVuk", "password": "wrong"},
        headers={"X-Forwarded-Proto": "https"},
    )
    assert bad_login.status_code == 400
    assert "set-cookie" not in bad_login.headers

    # Successful login mirrors tokens into HttpOnly Secure parent-domain cookies
    good_login = test_client.post(
        "/api/zimaos-auth/proxy/login",
        json={"username": "DigitalniVuk", "password": "goodpass"},
        headers={"X-Forwarded-Proto": "https"},
    )
    assert good_login.status_code == 200
    set_cookies = good_login.headers.get_list("set-cookie")
    assert any(
        f"{SSO_ACCESS_COOKIE}=login-acc-jwt" in c and "Domain=.peric-net.duckdns.org" in c and "HttpOnly" in c
        for c in set_cookies
    )
    assert any(
        f"{SSO_REFRESH_COOKIE}=login-ref-jwt" in c and "Domain=.peric-net.duckdns.org" in c
        for c in set_cookies
    )

    # Bridge page sanitizes evil redirect URLs to apex origin
    bridge_evil = test_client.get(
        "/_zimaos_sso/bridge?to=https://evil.com/steal",
        headers={
            "X-Forwarded-Proto": "https",
            "X-Forwarded-Host": "peric-net.duckdns.org:8443",
        },
    )
    assert bridge_evil.status_code == 200
    assert "https://evil.com" not in bridge_evil.text
    assert "https://peric-net.duckdns.org:8443/" in bridge_evil.text

    # Session upgrade from localStorage works
    sess = test_client.post(
        "/_zimaos_sso/session",
        json={"access_token": "login-acc-jwt", "refresh_token": "login-ref-jwt"},
        headers={"X-Forwarded-Proto": "https"},
    )
    assert sess.status_code == 200
    assert sess.json()["username"] == "DigitalniVuk"
    assert any(f"{SSO_ACCESS_COOKIE}=login-acc-jwt" in c for c in sess.headers.get_list("set-cookie"))

    # Logout clears cookies and removes localStorage tokens
    logout = test_client.get(
        "/_zimaos_sso/logout",
        headers={
            "X-Forwarded-Proto": "https",
            "X-Forwarded-Host": "peric-net.duckdns.org",
        },
    )
    assert logout.status_code == 200
    assert "localStorage.removeItem('access_token')" in logout.text
    logout_cookies = logout.headers.get_list("set-cookie")
    assert any(f"{SSO_ACCESS_COOKIE}=" in c and "Max-Age=0" in c for c in logout_cookies)
    assert any(f"{SSO_REFRESH_COOKIE}=" in c and "Max-Age=0" in c for c in logout_cookies)


def test_rewrite_zimaos_app_urls_handles_dashboard_appgrid_and_non_managed() -> None:
    payload = {
        "data": {
            "revision": 7,
            "items": [
                {
                    "id": "zimaapp://v2app/bware-cyber",
                    "name": "bWare Cyber",
                    "type": "app",
                    "url": "https://bware-cyber.peric-net.duckdns.org/",
                    "app": {
                        "scheme": "https",
                        "hostname": "bware-cyber.peric-net.duckdns.org",
                        "port": "443",
                        "index": "/",
                    },
                },
                {
                    "id": "zimaapp://v2app/ssl-manager",
                    "name": "SSL Manager",
                    "type": "app",
                    "url": "https://ssl.peric-net.duckdns.org:443/routes",
                    "app": {
                        "scheme": "https",
                        "hostname": "ssl.peric-net.duckdns.org",
                        "port": 443,
                        "index": "/",
                    },
                },
                {
                    "id": "zimaapp://v2app/duckdns",
                    "name": "duckdns",
                    "type": "app",
                    "app": {
                        "scheme": "http",
                        "hostname": "",
                        "port": None,
                        "index": "/",
                    },
                },
                {
                    "id": "link://external",
                    "name": "Docs",
                    "type": "link",
                    "url": "https://example.com/docs",
                    "app": {
                        "scheme": "https",
                        "hostname": "example.com",
                        "port": "443",
                    },
                },
                {
                    "id": "zimaapp://v2app/custom-port",
                    "name": "Custom",
                    "type": "app",
                    "url": "https://custom.peric-net.duckdns.org:9443/",
                    "app": {
                        "scheme": "https",
                        "hostname": "custom.peric-net.duckdns.org",
                        "port": "9443",
                    },
                },
                {
                    "id": "module://files",
                    "name": "Files",
                    "type": "module",
                    "url": "/modules/icewhale_files/",
                },
            ],
        }
    }

    rewritten = rewrite_zimaos_app_urls(
        payload,
        base_domain="peric-net.duckdns.org",
        target_port="8443",
        configured_https_port=443,
    )
    items = rewritten["data"]["items"]

    # Managed HTTPS apps get port :8443 injected in both url and nested app.port
    assert items[0]["url"] == "https://bware-cyber.peric-net.duckdns.org:8443/"
    assert items[0]["app"]["port"] == "8443"

    # Integer port preserves type; explicit :443 in url gets rewritten preserving path
    assert items[1]["url"] == "https://ssl.peric-net.duckdns.org:8443/routes"
    assert items[1]["app"]["port"] == 8443

    # Local/unmanaged HTTP app stays untouched
    assert items[2]["app"]["port"] is None
    assert items[2]["app"]["hostname"] == ""

    # External domain stays untouched
    assert items[3]["url"] == "https://example.com/docs"
    assert items[3]["app"]["port"] == "443"

    # Non-default custom port stays untouched
    assert items[4]["url"] == "https://custom.peric-net.duckdns.org:9443/"
    assert items[4]["app"]["port"] == "9443"

    # Relative module path stays untouched
    assert items[5]["url"] == "/modules/icewhale_files/"


def test_proxy_zimaos_app_urls_rewrites_on_8443_and_passes_through_on_lan(
    test_client: TestClient,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    test_client.put("/api/config", json={"acme": {"domain": "peric-net.duckdns.org"}})
    seen_urls: list[str] = []
    seen_auth: list[str] = []

    def mock_gateway(request: httpx.Request) -> httpx.Response:
        seen_urls.append(str(request.url))
        seen_auth.append(request.headers.get("authorization", ""))
        if request.url.path == "/v2/dashboard/list":
            return httpx.Response(
                200,
                json={
                    "data": {
                        "revision": 12,
                        "items": [
                            {
                                "id": "zimaapp://v2app/bware-cyber",
                                "name": "bWare Cyber",
                                "type": "app",
                                "app": {
                                    "scheme": "https",
                                    "hostname": "bware-cyber.peric-net.duckdns.org",
                                    "port": "443",
                                    "index": "/",
                                },
                            }
                        ],
                    }
                },
            )
        if request.url.path == "/v2/app_management/web/appgrid":
            return httpx.Response(
                200,
                json={
                    "data": [
                        {
                            "name": "bware-cyber",
                            "scheme": "https",
                            "hostname": "bware-cyber.peric-net.duckdns.org",
                            "port": "443",
                            "index": "/",
                        }
                    ]
                },
            )
        return httpx.Response(404)

    _patch_zimaos_gateway(monkeypatch, mock_gateway)

    # Disallowed upstream path must be rejected (no arbitrary proxy / SSRF)
    blocked = test_client.get(
        "/api/zimaos-auth/proxy/zimaos-api/v2/app_management/compose/bware-cyber",
        headers={
            "X-Forwarded-Proto": "https",
            "X-Forwarded-Host": "peric-net.duckdns.org:8443",
        },
    )
    assert blocked.status_code == 404
    assert seen_urls == []

    # Remote access over :8443 rewrites app port to "8443" and preserves query string + auth
    remote_resp = test_client.get(
        "/api/zimaos-auth/proxy/zimaos-api/v2/dashboard/list?filter=docker&fast=true",
        headers={
            "Authorization": "my-zima-jwt",
            "X-Forwarded-Proto": "https",
            "X-Forwarded-Host": "peric-net.duckdns.org:8443",
        },
    )
    assert remote_resp.status_code == 200
    assert seen_urls[-1].endswith("/v2/dashboard/list?filter=docker&fast=true")
    assert seen_auth[-1] == "my-zima-jwt"
    assert remote_resp.headers["cache-control"] == "no-store"
    assert remote_resp.json()["data"]["items"][0]["app"]["port"] == "8443"

    # LAN access over default :443 passes through untouched ("443")
    lan_resp = test_client.get(
        "/api/zimaos-auth/proxy/zimaos-api/v2/app_management/web/appgrid",
        headers={
            "X-Forwarded-Proto": "https",
            "X-Forwarded-Host": "peric-net.duckdns.org",
        },
    )
    assert lan_resp.status_code == 200
    assert lan_resp.json()["data"][0]["port"] == "443"
