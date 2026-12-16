"""Configuration models, persistence, secret handling, and environment helpers."""

from __future__ import annotations

import json
import os
import re
import tempfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable, Literal

import bcrypt
from pydantic import BaseModel, Field, field_validator

DEFAULT_DOMAIN = "peric-net.duckdns.org"
TOKEN_MASK = "••••••••"
MAX_LOGS = 100
SUPPORTED_PROVIDERS = ("duckdns", "cloudflare", "http01")

_DOMAIN_RE = re.compile(
    r"^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$"
)
_SUBDOMAIN_LABEL_RE = re.compile(
    r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*$"
)
_SLUG_RE = re.compile(r"[^a-z0-9-]+")


def utc_now_iso() -> str:
    """Return current UTC timestamp in ISO-8601 format."""
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def get_config_dir(override: Path | str | None = None) -> Path:
    """Return the active configuration directory."""
    if override is not None:
        return Path(override)
    return Path(os.environ.get("CONFIG_DIR") or "/config")


def get_certs_dir(override: Path | str | None = None) -> Path:
    """Return the shared certificates directory."""
    if override is not None:
        return Path(override)
    return Path(os.environ.get("CERTS_DIR") or "/certs")


def get_zimaos_ssl_dir(override: Path | str | None = None) -> Path:
    """Return the host-mounted ZimaOS SSL directory."""
    if override is not None:
        return Path(override)
    return Path(os.environ.get("ZIMAOS_SSL_DIR") or "/host/zimaos-ssl")


def get_zimaos_apps_dir(override: Path | str | None = None) -> Path:
    """Return the host-mounted ZimaOS apps directory."""
    if override is not None:
        return Path(override)
    return Path(os.environ.get("ZIMAOS_APPS_DIR") or "/host/zimaos-apps")


def get_docker_socket(override: str | None = None) -> str:
    """Return the Docker Unix domain socket path."""
    if override is not None:
        return override
    return os.environ.get("DOCKER_SOCKET") or "/var/run/docker.sock"


def get_lego_bin(override: str | None = None) -> str:
    """Return path to the lego ACME CLI binary."""
    if override is not None:
        return override
    return os.environ.get("LEGO_BIN") or "/usr/local/bin/lego"


def get_caddy_bin(override: str | None = None) -> str:
    """Return path to the Caddy v2 binary."""
    if override is not None:
        return override
    env_bin = os.environ.get("CADDY_BIN")
    if env_bin:
        return env_bin
    if Path("/usr/local/bin/caddy").exists():
        return "/usr/local/bin/caddy"
    return "/usr/bin/caddy"


def get_caddy_admin_url(override: str | None = None) -> str:
    """Return normalized Caddy Admin API base URL (without trailing /load)."""
    raw = (override or os.environ.get("CADDY_ADMIN_URL") or "http://127.0.0.1:2019").strip()
    raw = raw.rstrip("/")
    if raw.endswith("/load"):
        raw = raw[: -len("/load")]
    return raw or "http://127.0.0.1:2019"


def is_caddy_managed() -> bool:
    """Return True if this process should supervise and reload Caddy."""
    raw = (os.environ.get("CADDY_MANAGED") or "1").strip().lower()
    return raw not in {"0", "false", "no", "off"}


def get_app_port() -> int:
    """Return the Web UI HTTP port."""
    try:
        return int(os.environ.get("APP_PORT") or "8780")
    except ValueError:
        return 8780


def atomic_write_bytes(path: Path, data: bytes, mode: int | None = None) -> None:
    """Atomically write bytes to path using a temp file in the same directory."""
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=f".{path.name}.", dir=str(path.parent))
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        if mode is not None:
            os.chmod(tmp_path, mode)
        os.replace(tmp_path, path)
    except Exception:
        try:
            tmp_path.unlink(missing_ok=True)
        except OSError:
            pass
        raise


def atomic_write_text(path: Path, content: str, mode: int | None = None) -> None:
    """Atomically write UTF-8 text to path."""
    atomic_write_bytes(path, content.encode("utf-8"), mode=mode)


def mask_secret(secret: str) -> str:
    """Return a masked display representation of a secret token."""
    cleaned = (secret or "").strip()
    if not cleaned:
        return ""
    if len(cleaned) >= 8:
        return f"{cleaned[:2]}{TOKEN_MASK}{cleaned[-2:]}"
    return TOKEN_MASK


def is_masked_secret(value: str | None) -> bool:
    """Return True if the supplied value is empty or looks like a masked placeholder."""
    if value is None:
        return True
    stripped = value.strip()
    if not stripped:
        return True
    if "•" in stripped or stripped in {"***", "********", "[REDACTED]"}:
        return True
    return False


def redact_secrets(text: str, secrets: Iterable[str | None]) -> str:
    """Replace any known secret values in text with [REDACTED]."""
    if not text:
        return text
    result = text
    for secret in secrets:
        if not secret:
            continue
        cleaned = secret.strip()
        if len(cleaned) >= 4:
            result = result.replace(cleaned, "[REDACTED]")
    return result


def hash_password(plaintext: str) -> str:
    """Hash a plaintext password using bcrypt for Caddy HTTP Basic Auth."""
    if not plaintext:
        raise ValueError("Password must not be empty")
    hashed = bcrypt.hashpw(plaintext.encode("utf-8"), bcrypt.gensalt(rounds=12))
    return hashed.decode("utf-8")


def verify_password(plaintext: str, hashed: str) -> bool:
    """Verify a plaintext password against a bcrypt hash."""
    if not plaintext or not hashed:
        return False
    try:
        return bcrypt.checkpw(plaintext.encode("utf-8"), hashed.encode("utf-8"))
    except ValueError:
        return False


def sanitize_domain(domain: str) -> str:
    """Normalize a base domain name (strip scheme, wildcard prefix, whitespace, trailing slash)."""
    cleaned = (domain or "").strip().lower()
    for prefix in ("https://", "http://"):
        if cleaned.startswith(prefix):
            cleaned = cleaned[len(prefix) :]
    cleaned = cleaned.split("/", 1)[0].strip().rstrip(".")
    if cleaned.startswith("*."):
        cleaned = cleaned[2:]
    return cleaned


def is_valid_domain(domain: str) -> bool:
    """Validate that domain is a safe FQDN without path traversal or shell chars."""
    cleaned = sanitize_domain(domain)
    return bool(cleaned and len(cleaned) <= 253 and _DOMAIN_RE.match(cleaned))


def sanitize_subdomain(subdomain: str, base_domain: str = "") -> str:
    """Normalize a subdomain label (empty string means apex domain)."""
    cleaned = (subdomain or "").strip().lower()
    for prefix in ("https://", "http://"):
        if cleaned.startswith(prefix):
            cleaned = cleaned[len(prefix) :]
    cleaned = cleaned.split("/", 1)[0].strip().strip(".")
    base = sanitize_domain(base_domain)
    if base:
        if cleaned == base:
            return ""
        suffix = f".{base}"
        if cleaned.endswith(suffix):
            cleaned = cleaned[: -len(suffix)].strip(".")
    if cleaned in {"@", ""}:
        return ""
    return cleaned


def is_valid_subdomain(subdomain: str) -> bool:
    """Validate normalized subdomain (empty string for apex or valid DNS labels)."""
    if subdomain == "":
        return True
    return bool(len(subdomain) <= 128 and _SUBDOMAIN_LABEL_RE.match(subdomain))


def sanitize_target(target: str) -> str:
    """Normalize an upstream target like '127.0.0.1:81'."""
    cleaned = (target or "").strip()
    for prefix in ("https://", "http://"):
        if cleaned.lower().startswith(prefix):
            cleaned = cleaned[len(prefix) :]
    return cleaned.rstrip("/")


def compute_fqdn(subdomain: str, base_domain: str) -> str:
    """Build full hostname from optional subdomain and base domain."""
    base = sanitize_domain(base_domain)
    sub = sanitize_subdomain(subdomain, base)
    if not sub:
        return base
    return f"{sub}.{base}" if base else sub


def compute_route_url(fqdn: str, https_port: int = 443) -> str:
    """Build clickable HTTPS URL for a route."""
    if not fqdn:
        return ""
    if https_port == 443:
        return f"https://{fqdn}"
    return f"https://{fqdn}:{https_port}"


def slugify_id(value: str, fallback: str = "route") -> str:
    """Create a URL-safe lowercase route ID."""
    cleaned = _SLUG_RE.sub("-", (value or "").strip().lower()).strip("-")
    return cleaned[:48] or fallback


class AcmeConfig(BaseModel):
    """ACME Let's Encrypt certificate configuration."""

    provider: Literal["duckdns", "cloudflare", "http01"] = "duckdns"
    domain: str = DEFAULT_DOMAIN
    include_wildcard: bool = True
    email: str = ""
    dns_token: str = ""
    staging: bool = False
    auto_renew: bool = True
    renew_before_days: int = Field(default=30, ge=1, le=89)
    propagation_seconds: int = Field(default=60, ge=0, le=600)

    @field_validator("domain")
    @classmethod
    def _clean_domain(cls, value: str) -> str:
        return sanitize_domain(value)

    @field_validator("email")
    @classmethod
    def _clean_email(cls, value: str) -> str:
        return (value or "").strip()


class SyncConfig(BaseModel):
    """ZimaOS host SSL certificate and Dashboard Web URL synchronization settings."""

    sync_zimaos_ssl: bool = True
    zimaos_ssl_port: int = Field(default=8443, ge=1, le=65535)
    sync_app_urls: bool = True


class ProxyConfig(BaseModel):
    """Built-in Caddy v2 HTTPS reverse proxy settings."""

    enabled: bool = True
    http_port: int = Field(default=80, ge=1, le=65535)
    https_port: int = Field(default=443, ge=1, le=65535)
    hsts_enabled: bool = True


class ProxyRoute(BaseModel):
    """Reverse proxy host routing entry."""

    id: str
    name: str
    subdomain: str = ""
    target: str
    target_scheme: Literal["http", "https"] = "http"
    enabled: bool = True
    lan_only: bool = False
    websocket: bool = True
    basic_auth_enabled: bool = False
    basic_auth_user: str = ""
    basic_auth_hash: str = ""
    require_zimaos_auth: bool = False
    zimaos_admin_only: bool = True
    app_id: str | None = None
    sync_zimaos_url: bool = True

    @field_validator("target")
    @classmethod
    def _clean_target(cls, value: str) -> str:
        return sanitize_target(value)

    @field_validator("subdomain")
    @classmethod
    def _clean_sub(cls, value: str) -> str:
        return sanitize_subdomain(value)


def default_routes() -> list[ProxyRoute]:
    """Return default initial proxy routes when no config.json exists yet."""
    return [
        ProxyRoute(
            id="zimaos",
            name="ZimaOS Dashboard",
            subdomain="",
            target="127.0.0.1:81",
            target_scheme="http",
            enabled=True,
            lan_only=False,
            websocket=True,
            basic_auth_enabled=False,
            basic_auth_user="",
            basic_auth_hash="",
            app_id="zimaos-dashboard",
        )
    ]


class AppConfig(BaseModel):
    """Root persisted application configuration."""

    acme: AcmeConfig = Field(default_factory=AcmeConfig)
    sync: SyncConfig = Field(default_factory=SyncConfig)
    proxy: ProxyConfig = Field(default_factory=ProxyConfig)
    routes: list[ProxyRoute] = Field(default_factory=default_routes)


class LogEntry(BaseModel):
    """Structured operation log record."""

    timestamp: str = Field(default_factory=utc_now_iso)
    level: Literal["info", "success", "warning", "error"] = "info"
    category: str = "system"
    message: str
    details: str | None = None


def route_to_public_dict(
    route: ProxyRoute, domain: str, https_port: int = 443
) -> dict[str, Any]:
    """Serialize a ProxyRoute for API responses without exposing basic_auth_hash."""
    fqdn = compute_fqdn(route.subdomain, domain)
    return {
        "id": route.id,
        "name": route.name,
        "subdomain": route.subdomain,
        "fqdn": fqdn,
        "url": compute_route_url(fqdn, https_port),
        "target": route.target,
        "target_scheme": route.target_scheme,
        "enabled": route.enabled,
        "lan_only": route.lan_only,
        "websocket": route.websocket,
        "basic_auth_enabled": route.basic_auth_enabled,
        "basic_auth_user": route.basic_auth_user,
        "has_password": bool(route.basic_auth_hash),
        "require_zimaos_auth": route.require_zimaos_auth,
        "zimaos_admin_only": route.zimaos_admin_only,
        "app_id": route.app_id,
        "sync_zimaos_url": route.sync_zimaos_url,
    }


def config_to_public_dict(cfg: AppConfig) -> dict[str, Any]:
    """Serialize full AppConfig for GET/PUT /api/config with secrets masked/omitted."""
    acme_data = cfg.acme.model_dump()
    raw_token = acme_data.get("dns_token", "")
    acme_data["dns_token"] = mask_secret(raw_token)
    acme_data["has_token"] = bool(raw_token)
    return {
        "acme": acme_data,
        "sync": cfg.sync.model_dump(),
        "proxy": cfg.proxy.model_dump(),
        "routes": [
            route_to_public_dict(r, cfg.acme.domain, cfg.proxy.https_port)
            for r in cfg.routes
        ],
    }


class ConfigStore:
    """Atomic file-backed store for config.json and logs.json."""

    def __init__(self, config_dir: Path | str | None = None) -> None:
        self.config_dir = get_config_dir(config_dir)

    @property
    def config_path(self) -> Path:
        return self.config_dir / "config.json"

    @property
    def logs_path(self) -> Path:
        return self.config_dir / "logs.json"

    def load(self) -> AppConfig:
        """Load configuration from config.json, creating defaults on first run."""
        if not self.config_path.is_file():
            return AppConfig()
        try:
            raw = json.loads(self.config_path.read_text(encoding="utf-8"))
            if not isinstance(raw, dict):
                return AppConfig()
            return AppConfig.model_validate(raw)
        except Exception:
            return AppConfig()

    def save(self, cfg: AppConfig) -> None:
        """Persist configuration atomically with 0600 permissions."""
        payload = json.dumps(cfg.model_dump(), indent=2, sort_keys=False) + "\n"
        atomic_write_text(self.config_path, payload, mode=0o600)

    def load_logs(self) -> list[LogEntry]:
        """Load persisted operation logs (newest first)."""
        if not self.logs_path.is_file():
            return []
        try:
            raw = json.loads(self.logs_path.read_text(encoding="utf-8"))
            if not isinstance(raw, list):
                return []
            entries: list[LogEntry] = []
            for item in raw[:MAX_LOGS]:
                try:
                    entries.append(LogEntry.model_validate(item))
                except Exception:
                    continue
            return entries
        except Exception:
            return []

    def save_logs(self, entries: list[LogEntry]) -> None:
        """Persist operation logs atomically (capped at MAX_LOGS)."""
        trimmed = entries[:MAX_LOGS]
        payload = (
            json.dumps([e.model_dump() for e in trimmed], indent=2, sort_keys=False)
            + "\n"
        )
        atomic_write_text(self.logs_path, payload, mode=0o600)

    def append_log(
        self,
        message: str,
        *,
        level: Literal["info", "success", "warning", "error"] = "info",
        category: str = "system",
        details: str | None = None,
        secrets: Iterable[str | None] = (),
    ) -> LogEntry:
        """Append a redacted log entry (newest first) and persist to logs.json."""
        secret_list = list(secrets)
        entry = LogEntry(
            timestamp=utc_now_iso(),
            level=level,
            category=category,
            message=redact_secrets(message, secret_list),
            details=redact_secrets(details, secret_list) if details else None,
        )
        entries = self.load_logs()
        entries.insert(0, entry)
        self.save_logs(entries[:MAX_LOGS])
        return entry

    def clear_logs(self) -> None:
        """Clear all stored operation logs."""
        self.save_logs([])
