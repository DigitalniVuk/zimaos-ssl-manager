"""Native ZimaOS SSO authentication bridge and Caddy forward_auth verifier.

Locks selected reverse-proxied apps behind the host's main ZimaOS login:
- Transparently proxies POST /v1/users/login and /v1/users/refresh on the apex
  ZimaOS domain to mirror ZimaOS JWTs into HttpOnly; Secure parent-domain cookies
  (.peric-net.duckdns.org).
- Provides /_zimaos_sso/bridge on the apex origin so already-logged-in ZimaOS
  sessions (tokens stored in localStorage) seamlessly upgrade to SSO cookies
  without requiring a second login, or redirect cleanly to ZimaOS's official
  /#/login?redirect=... screen when logged out.
- Validates tokens live against ZimaOS /v1/users/current (with short in-memory
  caching keyed by SHA-256 token hash), silently auto-refreshes expired access
  tokens via /v1/users/refresh, and enforces role == 'admin' when enabled.
"""

from __future__ import annotations

import base64
import hashlib
import html
import json
import os
import time
from dataclasses import dataclass
from typing import Any
from urllib.parse import quote, urlparse, urlunparse

import httpx
from fastapi import APIRouter, Request, Response
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse

SSO_ACCESS_COOKIE = "zimaos_sso_token"
SSO_REFRESH_COOKIE = "zimaos_sso_refresh"
ACCESS_COOKIE_MAX_AGE = 7 * 24 * 3600
REFRESH_COOKIE_MAX_AGE = 30 * 24 * 3600
VERIFY_CACHE_TTL_SECONDS = 25.0

ZIMAOS_APP_URL_PROXY_PATHS: tuple[str, ...] = (
    "/v2/dashboard/list",
    "/v2/dashboard/resource",
    "/v2/dashboard/links",
    "/v2/app_management/web/appgrid",
    "/v2/app_management/installed/list",
)
_ALLOWED_APP_URL_PROXY_PATHS: frozenset[str] = frozenset(ZIMAOS_APP_URL_PROXY_PATHS)


def get_zimaos_gateway_url() -> str:
    """Return local HTTP URL for ZimaOS Gateway (defaults to http://127.0.0.1:81)."""
    return (os.environ.get("ZIMAOS_GATEWAY_URL") or "http://127.0.0.1:81").rstrip("/")


@dataclass
class VerifiedUser:
    username: str
    role: str
    user_id: str | None = None
    verified_at: float = 0.0


class ZimaosAuthVerifier:
    """Live ZimaOS session verifier with short TTL cache and token refresh."""

    def __init__(self, gateway_url: str | None = None) -> None:
        self._gateway_url = gateway_url
        self._cache: dict[str, VerifiedUser] = {}

    @property
    def gateway_url(self) -> str:
        return (self._gateway_url or get_zimaos_gateway_url()).rstrip("/")

    def clear_cache(self) -> None:
        self._cache.clear()

    @staticmethod
    def _token_key(token: str) -> str:
        return hashlib.sha256(token.encode("utf-8")).hexdigest()

    @staticmethod
    def _decode_jwt_payload_unverified(token: str) -> dict[str, Any]:
        """Extract claims purely as fallback metadata AFTER server-side validation succeeds."""
        try:
            parts = token.split(".")
            if len(parts) < 2:
                return {}
            padded = parts[1] + "=" * (-len(parts[1]) % 4)
            raw = base64.urlsafe_b64decode(padded.encode("ascii"))
            parsed = json.loads(raw.decode("utf-8"))
            return parsed if isinstance(parsed, dict) else {}
        except Exception:
            return {}

    async def verify_token(self, token: str) -> VerifiedUser | None:
        """Verify a ZimaOS JWT live against ZimaOS /v1/users/current."""
        cleaned = (token or "").strip()
        if not cleaned:
            return None

        now = time.monotonic()
        key = self._token_key(cleaned)
        cached = self._cache.get(key)
        if cached and (now - cached.verified_at) < VERIFY_CACHE_TTL_SECONDS:
            return cached

        # Prune stale cache entries lazily
        if len(self._cache) > 128:
            self._cache = {
                k: v
                for k, v in self._cache.items()
                if (now - v.verified_at) < VERIFY_CACHE_TTL_SECONDS
            }

        url = f"{self.gateway_url}/v1/users/current"
        try:
            async with httpx.AsyncClient(timeout=4.0) as client:
                # ZimaOS frontend sends raw token in Authorization; fallback to Bearer
                resp = await client.get(url, headers={"Authorization": cleaned})
                if resp.status_code == 401 and not cleaned.lower().startswith("bearer "):
                    resp = await client.get(
                        url, headers={"Authorization": f"Bearer {cleaned}"}
                    )
        except httpx.HTTPError:
            return None

        if resp.status_code != 200:
            self._cache.pop(key, None)
            return None

        try:
            body = resp.json()
        except Exception:
            return None

        # ZimaOS /v1/users/current may return {"success": 200, "data": {...}} or {...}
        if isinstance(body, dict) and "success" in body:
            if body.get("success") not in (200, True):
                self._cache.pop(key, None)
                return None
            data = body.get("data") if isinstance(body.get("data"), dict) else {}
        elif isinstance(body, dict):
            data = body.get("data") if isinstance(body.get("data"), dict) else body
        else:
            data = {}

        claims = self._decode_jwt_payload_unverified(cleaned)
        username = str(data.get("username") or claims.get("username") or "").strip()
        role = str(data.get("role") or claims.get("role") or "user").strip().lower()
        user_id = (
            str(data.get("id"))
            if data.get("id") is not None
            else (str(claims.get("id")) if claims.get("id") is not None else None)
        )
        if not username:
            username = "zimaos-user"

        user = VerifiedUser(
            username=username, role=role, user_id=user_id, verified_at=now
        )
        self._cache[key] = user
        return user

    async def refresh_tokens(self, refresh_token: str) -> tuple[str, str] | None:
        """Attempt silent ZimaOS token refresh via /v1/users/refresh."""
        cleaned = (refresh_token or "").strip()
        if not cleaned:
            return None

        url = f"{self.gateway_url}/v1/users/refresh"
        try:
            async with httpx.AsyncClient(timeout=5.0) as client:
                resp = await client.post(url, json={"refresh_token": cleaned})
        except httpx.HTTPError:
            return None

        if resp.status_code != 200:
            return None

        try:
            body = resp.json()
        except Exception:
            return None

        access_tok, refresh_tok = extract_tokens_from_zimaos_response(body)
        if not access_tok:
            return None
        return access_tok, (refresh_tok or cleaned)


def extract_tokens_from_zimaos_response(body: Any) -> tuple[str, str]:
    """Extract (access_token, refresh_token) from ZimaOS login or refresh JSON."""
    if not isinstance(body, dict):
        return "", ""
    if "success" in body and body.get("success") not in (200, True):
        return "", ""
    data = body.get("data")
    if not isinstance(data, dict):
        return "", ""
    token_obj = data.get("token") if isinstance(data.get("token"), dict) else data
    access_tok = str(token_obj.get("access_token") or "").strip()
    refresh_tok = str(token_obj.get("refresh_token") or "").strip()
    return access_tok, refresh_tok


def is_safe_redirect_url(target: str, base_domain: str) -> bool:
    """Strictly validate redirect targets to prevent open redirects."""
    if not target or not base_domain:
        return False
    cleaned_domain = base_domain.strip().lower().rstrip(".")
    try:
        parsed = urlparse(target.strip())
    except Exception:
        return False
    if parsed.scheme not in {"https", "http"}:
        return False
    host = (parsed.hostname or "").strip().lower().rstrip(".")
    if not host:
        return False
    return host == cleaned_domain or host.endswith(f".{cleaned_domain}")


def _extract_host_and_port(raw_host: str) -> tuple[str, str]:
    """Split 'watchdog.peric-net.duckdns.org:8443' -> ('watchdog.peric-net.duckdns.org', '8443')."""
    cleaned = (raw_host or "").strip()
    if not cleaned:
        return "", ""
    if cleaned.startswith("["):
        # IPv6 bracketed host
        end = cleaned.find("]")
        if end != -1:
            host = cleaned[: end + 1]
            rest = cleaned[end + 1 :]
            port = rest[1:] if rest.startswith(":") else ""
            return host.lower(), port
        return cleaned.lower(), ""
    if ":" in cleaned:
        host, port = cleaned.rsplit(":", 1)
        if port.isdigit():
            return host.lower(), port
    return cleaned.lower(), ""


def _is_managed_domain_host(hostname: str, base_domain: str) -> bool:
    """Return True if hostname equals base_domain or is a subdomain of it."""
    host = (hostname or "").strip().lower().rstrip(".")
    base = (base_domain or "").strip().lower().rstrip(".")
    if not host or not base:
        return False
    return host == base or host.endswith(f".{base}")


def _rewrite_managed_https_url(
    url: str,
    *,
    base_domain: str,
    target_port: str,
    replaceable_ports: set[str],
) -> str:
    """Adapt an HTTPS URL on the managed domain to match the incoming browser port."""
    raw = url.strip()
    if not raw or "://" not in raw:
        return url
    try:
        parsed = urlparse(raw)
    except Exception:
        return url
    if parsed.scheme.lower() != "https":
        return url
    host = (parsed.hostname or "").strip().lower().rstrip(".")
    if not _is_managed_domain_host(host, base_domain):
        return url

    current_port = str(parsed.port) if parsed.port is not None else ""
    if current_port and current_port not in replaceable_ports:
        return url
    if (current_port or "443") == target_port:
        return url

    userinfo = ""
    if parsed.username is not None:
        userinfo = parsed.username
        if parsed.password is not None:
            userinfo += f":{parsed.password}"
        userinfo += "@"

    new_netloc = f"{userinfo}{host}" if target_port == "443" else f"{userinfo}{host}:{target_port}"
    return urlunparse(parsed._replace(netloc=new_netloc))


def rewrite_zimaos_app_urls(
    payload: Any,
    *,
    base_domain: str,
    target_port: str,
    configured_https_port: int = 443,
) -> Any:
    """Rewrite managed-domain HTTPS app ports/URLs in ZimaOS API JSON for non-default access ports."""
    clean_base = (base_domain or "").strip().lower().rstrip(".")
    clean_port = (target_port or "").strip()
    if not clean_base or not clean_port or not clean_port.isdigit():
        return payload

    replaceable_ports = {"443", str(configured_https_port)}

    def _walk(node: Any) -> Any:
        if isinstance(node, list):
            return [_walk(item) for item in node]
        if not isinstance(node, dict):
            return node

        out = {k: _walk(v) for k, v in node.items()}

        url_val = out.get("url")
        if isinstance(url_val, str) and url_val:
            out["url"] = _rewrite_managed_https_url(
                url_val,
                base_domain=clean_base,
                target_port=clean_port,
                replaceable_ports=replaceable_ports,
            )

        raw_host = out.get("hostname")
        if isinstance(raw_host, str) and raw_host.strip():
            host_only, host_port = _extract_host_and_port(raw_host)
            if _is_managed_domain_host(host_only, clean_base):
                scheme = str(out.get("scheme") or "").strip().lower()
                raw_port = out.get("port")
                port_str = "" if raw_port is None else str(raw_port).strip()
                is_https_entry = scheme == "https" or (
                    not scheme
                    and (port_str in replaceable_ports or host_port in replaceable_ports)
                )
                if is_https_entry and (not port_str or port_str in replaceable_ports):
                    if isinstance(raw_port, int) and not isinstance(raw_port, bool):
                        out["port"] = int(clean_port)
                    else:
                        out["port"] = clean_port
                    if host_port and host_port in replaceable_ports:
                        out["hostname"] = host_only

        return out

    return _walk(payload)


def _cookie_domain_for(base_domain: str) -> str | None:
    cleaned = (base_domain or "").strip().lower().rstrip(".")
    if not cleaned or "." not in cleaned:
        return None
    return f".{cleaned}"


def _format_set_cookie_header(
    name: str,
    value: str,
    *,
    domain: str | None,
    max_age: int,
    secure: bool = True,
) -> str:
    parts = [f"{name}={value}", "Path=/", f"Max-Age={max_age}", "HttpOnly", "SameSite=Lax"]
    if domain:
        parts.append(f"Domain={domain}")
    if secure:
        parts.append("Secure")
    return "; ".join(parts)


def _set_sso_cookies(
    response: Response,
    *,
    access_token: str,
    refresh_token: str,
    base_domain: str,
    secure: bool = True,
) -> None:
    cookie_domain = _cookie_domain_for(base_domain)
    if access_token:
        response.set_cookie(
            key=SSO_ACCESS_COOKIE,
            value=access_token,
            max_age=ACCESS_COOKIE_MAX_AGE,
            path="/",
            domain=cookie_domain,
            secure=secure,
            httponly=True,
            samesite="lax",
        )
    if refresh_token:
        response.set_cookie(
            key=SSO_REFRESH_COOKIE,
            value=refresh_token,
            max_age=REFRESH_COOKIE_MAX_AGE,
            path="/",
            domain=cookie_domain,
            secure=secure,
            httponly=True,
            samesite="lax",
        )


def _clear_sso_cookies(response: Response, *, base_domain: str, secure: bool = True) -> None:
    cookie_domain = _cookie_domain_for(base_domain)
    for key in (SSO_ACCESS_COOKIE, SSO_REFRESH_COOKIE):
        response.set_cookie(
            key=key,
            value="",
            max_age=0,
            path="/",
            domain=cookie_domain,
            secure=secure,
            httponly=True,
            samesite="lax",
        )


def _is_browser_html_request(request: Request, fwd_method: str, fwd_uri: str) -> bool:
    if fwd_method.upper() not in {"GET", "HEAD"}:
        return False
    if fwd_uri.startswith("/api/"):
        return False
    accept = (request.headers.get("accept") or "").lower()
    sec_fetch_mode = (request.headers.get("sec-fetch-mode") or "").lower()
    if sec_fetch_mode == "navigate":
        return True
    return "text/html" in accept


def _build_bridge_html(base_domain: str, target_url: str, apex_origin: str) -> str:
    safe_target_json = json.dumps(target_url)
    safe_apex_json = json.dumps(apex_origin)
    return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <meta name="color-scheme" content="dark light">
  <title>ZimaOS Sign-In Check</title>
  <style>
    :root {{ color-scheme: dark light; font-family: system-ui, -apple-system, sans-serif; }}
    body {{
      margin: 0; min-height: 100vh; display: grid; place-items: center;
      background: #0b1120; color: #e2e8f0; padding: 1.5rem;
    }}
    .card {{
      max-width: 420px; width: 100%; padding: 1.75rem; border-radius: 16px;
      background: rgba(15, 23, 42, 0.9); border: 1px solid rgba(148, 163, 184, 0.2);
      box-shadow: 0 20px 50px rgba(0,0,0,0.45); text-align: center;
    }}
    h1 {{ font-size: 1.15rem; margin: 0 0 0.5rem; }}
    p {{ font-size: 0.92rem; color: #94a3b8; margin: 0.5rem 0 1rem; line-height: 1.5; }}
    .btn {{
      display: inline-block; padding: 0.6rem 1.1rem; border-radius: 10px;
      background: #06b6d4; color: #04131a; font-weight: 600; text-decoration: none;
    }}
    .err {{ color: #fca5a5; }}
  </style>
</head>
<body>
  <main class="card">
    <h1 id="title">Verifying ZimaOS session…</h1>
    <p id="msg">Signing you into your app using your active ZimaOS login.</p>
    <div id="actions"></div>
  </main>
  <script>
    (async function () {{
      const targetUrl = {safe_target_json};
      const apexOrigin = {safe_apex_json};
      const titleEl = document.getElementById('title');
      const msgEl = document.getElementById('msg');
      const actionsEl = document.getElementById('actions');

      function redirectToZimaLogin() {{
        const bridgeRel = '/_zimaos_sso/bridge?to=' + encodeURIComponent(targetUrl);
        window.location.replace(apexOrigin + '/#/login?redirect=' + encodeURIComponent(bridgeRel));
      }}

      const accessToken = localStorage.getItem('access_token') || '';
      const refreshToken = localStorage.getItem('refresh_token') || '';

      if (!accessToken && !refreshToken) {{
        redirectToZimaLogin();
        return;
      }}

      try {{
        const res = await fetch('/_zimaos_sso/session', {{
          method: 'POST',
          credentials: 'same-origin',
          headers: {{ 'Content-Type': 'application/json' }},
          body: JSON.stringify({{ access_token: accessToken, refresh_token: refreshToken }}),
        }});

        if (res.ok) {{
          const data = await res.json().catch(() => ({{}}));
          if (data.access_token) localStorage.setItem('access_token', data.access_token);
          if (data.refresh_token) localStorage.setItem('refresh_token', data.refresh_token);
          window.location.replace(targetUrl);
          return;
        }}

        if (res.status === 403) {{
          titleEl.textContent = 'ZimaOS Admin Access Required';
          msgEl.className = 'err';
          msgEl.textContent = 'Your ZimaOS account does not have administrator permissions to open this app.';
          actionsEl.innerHTML = '<a class="btn" href="' + apexOrigin + '/">Back to ZimaOS Dashboard</a>';
          return;
        }}

        redirectToZimaLogin();
      }} catch (_err) {{
        redirectToZimaLogin();
      }}
    }})();
  </script>
</body>
</html>
"""


def _build_forbidden_html(apex_origin: str, username: str) -> str:
    safe_user = html.escape(username)
    safe_origin = html.escape(apex_origin, quote=True)
    return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>ZimaOS Admin Access Required</title>
  <style>
    :root {{ color-scheme: dark light; font-family: system-ui, -apple-system, sans-serif; }}
    body {{
      margin: 0; min-height: 100vh; display: grid; place-items: center;
      background: #0b1120; color: #e2e8f0; padding: 1.5rem;
    }}
    .card {{
      max-width: 440px; width: 100%; padding: 1.75rem; border-radius: 16px;
      background: rgba(15, 23, 42, 0.92); border: 1px solid rgba(248, 113, 113, 0.35);
      text-align: center;
    }}
    h1 {{ font-size: 1.2rem; margin: 0 0 0.6rem; color: #fca5a5; }}
    p {{ font-size: 0.94rem; color: #cbd5e1; line-height: 1.5; margin: 0 0 1.25rem; }}
    .btn {{
      display: inline-block; padding: 0.6rem 1.15rem; border-radius: 10px;
      background: #06b6d4; color: #04131a; font-weight: 600; text-decoration: none;
    }}
  </style>
</head>
<body>
  <main class="card">
    <h1>Administrator Access Required</h1>
    <p>Signed in as <strong>{safe_user}</strong>, which is not a ZimaOS administrator account.</p>
    <a class="btn" href="{safe_origin}/">Return to ZimaOS Dashboard</a>
  </main>
</body>
</html>
"""


def _build_logout_html(apex_origin: str) -> str:
    safe_login_json = json.dumps(f"{apex_origin}/#/login")
    return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>Signing out of ZimaOS…</title>
</head>
<body>
  <script>
    try {{
      localStorage.removeItem('access_token');
      localStorage.removeItem('refresh_token');
    }} catch (_err) {{}}
    window.location.replace({safe_login_json});
  </script>
</body>
</html>
"""


def build_zimaos_auth_router(manager: Any, verifier: ZimaosAuthVerifier) -> APIRouter:
    """Create FastAPI router for ZimaOS SSO forward_auth and transparent login bridge."""
    router = APIRouter()

    def _apex_origin_from_request(request: Request) -> str:
        base_domain = manager.config.acme.domain
        raw_host = (
            request.headers.get("x-forwarded-host")
            or request.headers.get("host")
            or base_domain
        )
        proto = (
            request.headers.get("x-forwarded-proto")
            or request.url.scheme
            or "https"
        ).split(",", 1)[0].strip().lower()
        if proto not in {"http", "https"}:
            proto = "https"
        _, port = _extract_host_and_port(raw_host)
        if port and not ((proto == "https" and port == "443") or (proto == "http" and port == "80")):
            return f"{proto}://{base_domain}:{port}"
        return f"{proto}://{base_domain}"

    @router.get("/api/zimaos-auth/verify", include_in_schema=False)
    async def verify_forward_auth(
        request: Request, admin_only: bool = True
    ) -> Response:
        """Caddy forward_auth verification endpoint."""
        base_domain = manager.config.acme.domain
        fwd_method = request.headers.get("x-forwarded-method") or "GET"
        fwd_uri = request.headers.get("x-forwarded-uri") or "/"
        fwd_proto = (
            request.headers.get("x-forwarded-proto") or "https"
        ).split(",", 1)[0].strip().lower()
        fwd_host = (
            request.headers.get("x-forwarded-host")
            or request.headers.get("host")
            or base_domain
        )
        apex_origin = _apex_origin_from_request(request)

        access_token = request.cookies.get(SSO_ACCESS_COOKIE) or ""
        refresh_token = request.cookies.get(SSO_REFRESH_COOKIE) or ""

        user = await verifier.verify_token(access_token) if access_token else None
        refreshed_cookie_hdr: str | None = None
        refreshed_refresh_cookie_hdr: str | None = None

        if user is None and refresh_token:
            refreshed = await verifier.refresh_tokens(refresh_token)
            if refreshed:
                new_access, new_refresh = refreshed
                user = await verifier.verify_token(new_access)
                if user is not None:
                    cookie_dom = _cookie_domain_for(base_domain)
                    refreshed_cookie_hdr = _format_set_cookie_header(
                        SSO_ACCESS_COOKIE,
                        new_access,
                        domain=cookie_dom,
                        max_age=ACCESS_COOKIE_MAX_AGE,
                        secure=(fwd_proto == "https"),
                    )
                    if new_refresh and new_refresh != refresh_token:
                        refreshed_refresh_cookie_hdr = _format_set_cookie_header(
                            SSO_REFRESH_COOKIE,
                            new_refresh,
                            domain=cookie_dom,
                            max_age=REFRESH_COOKIE_MAX_AGE,
                            secure=(fwd_proto == "https"),
                        )

        if user is not None:
            if admin_only and user.role != "admin":
                if _is_browser_html_request(request, fwd_method, fwd_uri):
                    return HTMLResponse(
                        _build_forbidden_html(apex_origin, user.username),
                        status_code=403,
                    )
                return JSONResponse(
                    {"detail": "ZimaOS administrator account required"},
                    status_code=403,
                )

            headers = {
                "X-Zimaos-User": user.username,
                "X-Zimaos-Role": user.role,
            }
            if refreshed_cookie_hdr:
                headers["X-Zimaos-Set-Cookie"] = refreshed_cookie_hdr
            if refreshed_refresh_cookie_hdr:
                headers["X-Zimaos-Set-Cookie-Refresh"] = refreshed_refresh_cookie_hdr
            return Response(status_code=200, headers=headers)

        # Not authenticated
        if _is_browser_html_request(request, fwd_method, fwd_uri):
            target_url = f"{fwd_proto}://{fwd_host}{fwd_uri}"
            if not is_safe_redirect_url(target_url, base_domain):
                target_url = f"{apex_origin}/"
            bridge_url = f"{apex_origin}/_zimaos_sso/bridge?to={quote(target_url, safe='')}"
            return RedirectResponse(url=bridge_url, status_code=302)

        return JSONResponse(
            {
                "detail": "ZimaOS authentication required. Sign in at your ZimaOS dashboard.",
                "login_url": f"{apex_origin}/",
            },
            status_code=401,
        )

    @router.get("/_zimaos_sso/bridge", include_in_schema=False)
    async def sso_bridge_page(request: Request, to: str = "") -> Response:
        """Same-origin apex bridge page that upgrades ZimaOS localStorage token to SSO cookie."""
        base_domain = manager.config.acme.domain
        apex_origin = _apex_origin_from_request(request)
        target = to if is_safe_redirect_url(to, base_domain) else f"{apex_origin}/"
        return HTMLResponse(
            _build_bridge_html(base_domain, target, apex_origin),
            headers={"Cache-Control": "no-store"},
        )

    @router.post("/_zimaos_sso/session", include_in_schema=False)
    async def sso_establish_session(request: Request) -> Response:
        """Verify tokens from ZimaOS localStorage and issue HttpOnly parent-domain cookies."""
        base_domain = manager.config.acme.domain
        try:
            body = await request.json()
        except Exception:
            return JSONResponse({"ok": False, "detail": "Invalid JSON"}, status_code=400)

        access_token = str((body or {}).get("access_token") or "").strip()
        refresh_token = str((body or {}).get("refresh_token") or "").strip()
        if not access_token and not refresh_token:
            return JSONResponse({"ok": False, "detail": "Missing token"}, status_code=401)

        user = await verifier.verify_token(access_token) if access_token else None
        final_access = access_token
        final_refresh = refresh_token

        if user is None and refresh_token:
            refreshed = await verifier.refresh_tokens(refresh_token)
            if refreshed:
                final_access, final_refresh = refreshed
                user = await verifier.verify_token(final_access)

        if user is None:
            return JSONResponse({"ok": False, "detail": "Invalid or expired ZimaOS session"}, status_code=401)

        proto = (request.headers.get("x-forwarded-proto") or request.url.scheme or "https").lower()
        resp_payload: dict[str, Any] = {
            "ok": True,
            "username": user.username,
            "role": user.role,
        }
        if final_access != access_token:
            resp_payload["access_token"] = final_access
            resp_payload["refresh_token"] = final_refresh

        resp = JSONResponse(resp_payload, status_code=200)
        _set_sso_cookies(
            resp,
            access_token=final_access,
            refresh_token=final_refresh,
            base_domain=base_domain,
            secure=(proto == "https"),
        )
        return resp

    @router.get("/_zimaos_sso/logout", include_in_schema=False)
    async def sso_logout(request: Request) -> Response:
        """Clear parent-domain ZimaOS SSO cookies and localStorage, then go to ZimaOS login."""
        base_domain = manager.config.acme.domain
        apex_origin = _apex_origin_from_request(request)
        proto = (request.headers.get("x-forwarded-proto") or request.url.scheme or "https").lower()
        verifier.clear_cache()
        resp = HTMLResponse(
            _build_logout_html(apex_origin),
            status_code=200,
            headers={"Cache-Control": "no-store"},
        )
        _clear_sso_cookies(resp, base_domain=base_domain, secure=(proto == "https"))
        return resp

    async def _transparent_zimaos_auth_proxy(
        request: Request, upstream_path: str
    ) -> Response:
        """Forward ZimaOS login/refresh verbatim and mirror returned JWTs into SSO cookies."""
        base_domain = manager.config.acme.domain
        raw_body = await request.body()
        forward_headers = {}
        for h in ("content-type", "accept", "accept-language", "authorization", "user-agent"):
            if h in request.headers:
                forward_headers[h] = request.headers[h]

        target_url = f"{verifier.gateway_url}{upstream_path}"
        try:
            async with httpx.AsyncClient(timeout=10.0) as client:
                upstream = await client.request(
                    method=request.method,
                    url=target_url,
                    content=raw_body,
                    headers=forward_headers,
                )
        except httpx.HTTPError as exc:
            return JSONResponse(
                {"success": 502, "message": f"ZimaOS auth service unavailable: {exc}"},
                status_code=502,
            )

        out_headers: dict[str, str] = {}
        if "content-type" in upstream.headers:
            out_headers["content-type"] = upstream.headers["content-type"]
        resp = Response(
            content=upstream.content,
            status_code=upstream.status_code,
            headers=out_headers,
        )

        if upstream.status_code == 200:
            try:
                parsed = upstream.json()
                access_tok, refresh_tok = extract_tokens_from_zimaos_response(parsed)
                if access_tok:
                    proto = (
                        request.headers.get("x-forwarded-proto")
                        or request.url.scheme
                        or "https"
                    ).lower()
                    _set_sso_cookies(
                        resp,
                        access_token=access_tok,
                        refresh_token=refresh_tok,
                        base_domain=base_domain,
                        secure=(proto == "https"),
                    )
            except Exception:
                pass

        return resp

    @router.post("/api/zimaos-auth/proxy/login", include_in_schema=False)
    async def proxy_zimaos_login(request: Request) -> Response:
        return await _transparent_zimaos_auth_proxy(request, "/v1/users/login")

    @router.post("/api/zimaos-auth/proxy/refresh", include_in_schema=False)
    async def proxy_zimaos_refresh(request: Request) -> Response:
        return await _transparent_zimaos_auth_proxy(request, "/v1/users/refresh")

    @router.get(
        "/api/zimaos-auth/proxy/zimaos-api/{upstream_path:path}",
        include_in_schema=False,
    )
    async def proxy_zimaos_app_urls(request: Request, upstream_path: str) -> Response:
        """Forward read-only ZimaOS dashboard/app-list APIs and preserve non-default external HTTPS ports."""
        normalized_path = "/" + upstream_path.lstrip("/")
        if normalized_path not in _ALLOWED_APP_URL_PROXY_PATHS:
            return JSONResponse({"detail": "Not found"}, status_code=404)

        base_domain = manager.config.acme.domain
        configured_https_port = manager.config.proxy.https_port
        raw_host = (
            request.headers.get("x-forwarded-host")
            or request.headers.get("host")
            or base_domain
        )
        proto = (
            request.headers.get("x-forwarded-proto")
            or request.url.scheme
            or "https"
        ).split(",", 1)[0].strip().lower()
        _, req_port = _extract_host_and_port(raw_host)

        effective_port = req_port or ("443" if proto == "https" else "")
        should_rewrite = bool(
            proto == "https"
            and effective_port
            and effective_port != str(configured_https_port)
        )

        forward_headers: dict[str, str] = {}
        for h in ("authorization", "cookie", "accept", "accept-language", "user-agent"):
            if h in request.headers:
                forward_headers[h] = request.headers[h]
        if not should_rewrite:
            for h in ("if-none-match", "if-modified-since"):
                if h in request.headers:
                    forward_headers[h] = request.headers[h]

        target_url = f"{verifier.gateway_url}{normalized_path}"
        if request.url.query:
            target_url = f"{target_url}?{request.url.query}"

        try:
            async with httpx.AsyncClient(timeout=15.0) as client:
                upstream = await client.get(target_url, headers=forward_headers)
        except httpx.HTTPError as exc:
            return JSONResponse(
                {"success": 502, "message": f"ZimaOS gateway unavailable: {exc}"},
                status_code=502,
            )

        out_headers: dict[str, str] = {}
        if "content-type" in upstream.headers:
            out_headers["content-type"] = upstream.headers["content-type"]
        if should_rewrite:
            out_headers["cache-control"] = "no-store"
        else:
            for h in ("cache-control", "etag", "last-modified"):
                if h in upstream.headers:
                    out_headers[h] = upstream.headers[h]

        if should_rewrite and upstream.status_code == 200:
            ctype = (upstream.headers.get("content-type") or "").lower()
            if "json" in ctype or upstream.content.lstrip().startswith((b"{", b"[")):
                try:
                    parsed = upstream.json()
                    rewritten = rewrite_zimaos_app_urls(
                        parsed,
                        base_domain=base_domain,
                        target_port=effective_port,
                        configured_https_port=configured_https_port,
                    )
                    return JSONResponse(
                        content=rewritten,
                        status_code=upstream.status_code,
                        headers={"Cache-Control": "no-store"},
                    )
                except Exception:
                    pass

        return Response(
            content=upstream.content,
            status_code=upstream.status_code,
            headers=out_headers,
        )

    return router
