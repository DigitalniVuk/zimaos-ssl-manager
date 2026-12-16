"""1-Click ZimaOS and Docker app auto-discovery for HTTPS reverse proxy routing."""

from __future__ import annotations

import logging
import re
from pathlib import Path
from typing import Any

import httpx
import yaml

from app.config import (
    AppConfig,
    compute_fqdn,
    get_app_port,
    get_docker_socket,
    get_zimaos_apps_dir,
    sanitize_target,
    slugify_id,
)
from app.zimaos_sync import get_app_web_url_info

logger = logging.getLogger(__name__)

_SUBDOMAIN_ALIASES: dict[str, str] = {
    "zimaos-dashboard": "",
    "ssl-manager": "ssl",
    "zimaos-ssl-manager": "ssl",
    "telegram-watchdog": "watchdog",
    "zimaos-telegram-watchdog": "watchdog",
    "dispatcharr": "dispatcharr",
}

_SKIP_APP_IDS: set[str] = {
    "ssl-manager",
    "zimaos-ssl-manager",
}

_NON_WEB_PORTS: set[int] = {
    22,
    53,
    123,
    3306,
    5432,
    6379,
    11211,
    27017,
}


def _humanize_name(raw_id: str) -> str:
    parts = re.split(r"[-_]+", raw_id.strip())
    return " ".join(p.capitalize() for p in parts if p) or raw_id


def _suggest_subdomain(app_id: str) -> str:
    clean_id = slugify_id(app_id, fallback="app")
    if clean_id in _SUBDOMAIN_ALIASES:
        return _SUBDOMAIN_ALIASES[clean_id]
    for prefix in ("zimaos-", "casaos-"):
        if clean_id.startswith(prefix) and len(clean_id) > len(prefix):
            stripped = clean_id[len(prefix) :]
            if stripped in _SUBDOMAIN_ALIASES:
                return _SUBDOMAIN_ALIASES[stripped]
            return stripped
    return clean_id


def _parse_port_int(value: Any) -> int | None:
    if value is None or isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value if 1 <= value <= 65535 else None
    text = str(value).strip()
    if not text:
        return None
    if "/" in text:
        text = text.split("/", 1)[0]
    if "-" in text:
        text = text.split("-", 1)[0]
    try:
        port = int(text)
        return port if 1 <= port <= 65535 else None
    except ValueError:
        return None


def _extract_port_from_compose(compose: dict[str, Any]) -> tuple[int | None, str]:
    """Extract primary backend web port and scheme from a ZimaOS/CasaOS docker-compose dict.

    When x-casaos.hostname is set or x-casaos.port_map points to the reverse proxy port
    (80/443), prefer the actual container published port so upstream routing stays intact.
    """
    root_casaos = compose.get("x-casaos")
    scheme = "http"
    casaos_port: int | None = None
    casaos_has_custom_host = False
    if isinstance(root_casaos, dict):
        raw_scheme = str(root_casaos.get("scheme") or "http").strip().lower()
        if raw_scheme in {"http", "https"}:
            scheme = raw_scheme
        casaos_port = _parse_port_int(root_casaos.get("port_map"))
        casaos_has_custom_host = bool(str(root_casaos.get("hostname") or "").strip())

    # If x-casaos already points to a reverse proxy hostname or 443/80, inspect container ports first
    use_casaos_first = (
        casaos_port is not None
        and not casaos_has_custom_host
        and casaos_port not in {80, 443}
    )
    if use_casaos_first:
        return casaos_port, scheme

    backend_scheme = "http" if casaos_has_custom_host else scheme

    services = compose.get("services")
    if not isinstance(services, dict):
        return casaos_port, backend_scheme

    main_svc_name = None
    if isinstance(root_casaos, dict) and isinstance(root_casaos.get("main"), str):
        main_svc_name = root_casaos["main"]

    ordered_services: list[dict[str, Any]] = []
    if main_svc_name and isinstance(services.get(main_svc_name), dict):
        ordered_services.append(services[main_svc_name])
    for svc_name, svc_def in services.items():
        if svc_name != main_svc_name and isinstance(svc_def, dict):
            ordered_services.append(svc_def)

    for svc in ordered_services:
        ports = svc.get("ports")
        if isinstance(ports, list):
            for entry in ports:
                if isinstance(entry, dict):
                    proto = str(entry.get("protocol") or "tcp").lower()
                    if proto != "tcp":
                        continue
                    pub = _parse_port_int(entry.get("published") or entry.get("target"))
                    if pub is not None and pub not in _NON_WEB_PORTS:
                        return pub, backend_scheme
                elif isinstance(entry, str):
                    cleaned = entry.strip()
                    if cleaned.lower().endswith("/udp"):
                        continue
                    cleaned = cleaned.split("/", 1)[0]
                    parts = cleaned.split(":")
                    if len(parts) == 2:
                        pub = _parse_port_int(parts[0])
                    elif len(parts) >= 3:
                        pub = _parse_port_int(parts[-2])
                    else:
                        pub = _parse_port_int(parts[0])
                    if pub is not None and pub not in _NON_WEB_PORTS:
                        return pub, backend_scheme

        env = svc.get("environment")
        if isinstance(env, dict):
            for key in ("APP_PORT", "PORT", "WEB_PORT"):
                port = _parse_port_int(env.get(key))
                if port is not None and port not in _NON_WEB_PORTS:
                    return port, backend_scheme
        elif isinstance(env, list):
            for item in env:
                if isinstance(item, str) and "=" in item:
                    k, v = item.split("=", 1)
                    if k.strip() in {"APP_PORT", "PORT", "WEB_PORT"}:
                        port = _parse_port_int(v)
                        if port is not None and port not in _NON_WEB_PORTS:
                            return port, backend_scheme

    return casaos_port, backend_scheme


def _extract_title_from_compose(compose: dict[str, Any], fallback_id: str) -> str:
    root_casaos = compose.get("x-casaos")
    if isinstance(root_casaos, dict):
        title = root_casaos.get("title")
        if isinstance(title, dict):
            for key in ("en_US", "en_us", "en"):
                if title.get(key):
                    return str(title[key]).strip()
            for val in title.values():
                if val:
                    return str(val).strip()
        elif isinstance(title, str) and title.strip():
            return title.strip()
    return _humanize_name(fallback_id)


def _scan_zimaos_apps_dir(apps_dir: Path) -> list[dict[str, Any]]:
    discovered: list[dict[str, Any]] = []
    if not apps_dir.is_dir():
        return discovered

    for entry in sorted(apps_dir.iterdir(), key=lambda p: p.name.lower()):
        if not entry.is_dir():
            continue
        compose_file = entry / "docker-compose.yml"
        if not compose_file.is_file():
            compose_file = entry / "docker-compose.yaml"
        if not compose_file.is_file():
            continue

        try:
            compose = yaml.safe_load(compose_file.read_text(encoding="utf-8"))
        except Exception as exc:
            logger.debug("Skipping unreadable compose file %s: %s", compose_file, exc)
            continue

        if not isinstance(compose, dict):
            continue

        root_casaos = compose.get("x-casaos")
        raw_app_id = entry.name
        if isinstance(root_casaos, dict):
            raw_app_id = str(
                root_casaos.get("store_app_id")
                or root_casaos.get("main")
                or compose.get("name")
                or entry.name
            ).strip()

        app_id = slugify_id(raw_app_id, fallback=slugify_id(entry.name))
        if app_id in _SKIP_APP_IDS:
            continue

        port, scheme = _extract_port_from_compose(compose)
        if port is None:
            continue

        name = _extract_title_from_compose(compose, app_id)
        container_names: set[str] = {app_id, entry.name.lower()}
        if isinstance(compose.get("name"), str):
            container_names.add(compose["name"].strip().lower())
        services = compose.get("services")
        if isinstance(services, dict):
            for svc_name, svc_def in services.items():
                container_names.add(str(svc_name).lower())
                if isinstance(svc_def, dict) and isinstance(svc_def.get("container_name"), str):
                    container_names.add(svc_def["container_name"].strip().lower())

        discovered.append(
            {
                "app_id": app_id,
                "name": name,
                "port": port,
                "scheme": scheme,
                "suggested_subdomain": _suggest_subdomain(app_id),
                "target": f"127.0.0.1:{port}",
                "status": "installed",
                "already_routed": False,
                "route_id": None,
                "_match_names": container_names,
            }
        )

    return discovered


async def _fetch_docker_containers(socket_path: str) -> list[dict[str, Any]]:
    sock = Path(socket_path)
    if not sock.exists():
        return []
    try:
        transport = httpx.AsyncHTTPTransport(uds=str(sock))
        async with httpx.AsyncClient(transport=transport, timeout=2.0) as client:
            resp = await client.get("http://docker/containers/json", params={"all": "1"})
            if resp.status_code != 200:
                return []
            data = resp.json()
            return data if isinstance(data, list) else []
    except Exception as exc:
        logger.debug("Docker socket discovery unavailable (%s): %s", socket_path, exc)
        return []


def _match_route(
    item: dict[str, Any], cfg: AppConfig | None
) -> tuple[bool, str | None]:
    if cfg is None:
        return False, None
    item_target = sanitize_target(item["target"])
    item_app_id = item["app_id"]
    for route in cfg.routes:
        if route.app_id and route.app_id == item_app_id:
            return True, route.id
        if sanitize_target(route.target) == item_target:
            return True, route.id
    return False, None


async def discover_apps(
    cfg: AppConfig | None = None,
    *,
    apps_dir: Path | str | None = None,
    docker_socket: str | None = None,
) -> list[dict[str, Any]]:
    """Discover built-in host services, ZimaOS apps, and running Docker web containers."""
    resolved_apps_dir = get_zimaos_apps_dir(apps_dir)
    resolved_socket = get_docker_socket(docker_socket)
    app_port = get_app_port()

    builtins: list[dict[str, Any]] = [
        {
            "app_id": "zimaos-dashboard",
            "name": "ZimaOS Dashboard",
            "port": 81,
            "scheme": "http",
            "suggested_subdomain": "",
            "target": "127.0.0.1:81",
            "status": "system",
            "already_routed": False,
            "route_id": None,
            "_match_names": {"zimaos", "zimaos-dashboard"},
        },
        {
            "app_id": "ssl-manager",
            "name": "SSL Manager",
            "port": app_port,
            "scheme": "http",
            "suggested_subdomain": "ssl",
            "target": f"127.0.0.1:{app_port}",
            "status": "running",
            "already_routed": False,
            "route_id": None,
            "_match_names": {"ssl-manager", "zimaos-ssl-manager"},
        },
    ]

    compose_apps = _scan_zimaos_apps_dir(resolved_apps_dir)
    containers = await _fetch_docker_containers(resolved_socket)

    known_targets: set[str] = {b["target"] for b in builtins} | {
        a["target"] for a in compose_apps
    }
    known_ids: set[str] = {b["app_id"] for b in builtins} | {
        a["app_id"] for a in compose_apps
    }

    extra_docker_apps: list[dict[str, Any]] = []

    for container in containers:
        if not isinstance(container, dict):
            continue
        raw_names = container.get("Names") or []
        names = {
            str(n).lstrip("/").lower() for n in raw_names if isinstance(n, str)
        }
        labels = container.get("Labels") or {}
        if isinstance(labels, dict):
            project = labels.get("com.docker.compose.project")
            if isinstance(project, str) and project.strip():
                names.add(project.strip().lower())

        state = str(container.get("State") or "").lower()
        status_label = "running" if state == "running" else "stopped"

        ports = container.get("Ports") or []
        pub_ports: list[int] = []
        if isinstance(ports, list):
            for p in ports:
                if not isinstance(p, dict):
                    continue
                if str(p.get("Type") or "tcp").lower() != "tcp":
                    continue
                pub = _parse_port_int(p.get("PublicPort"))
                if pub is not None and pub not in _NON_WEB_PORTS:
                    pub_ports.append(pub)

        matched_existing = False
        for app_item in compose_apps:
            match_names = app_item.get("_match_names", set())
            if (names & match_names) or (app_item["port"] in pub_ports):
                if app_item["status"] != "running" or status_label == "running":
                    app_item["status"] = status_label
                matched_existing = True

        if matched_existing or (names & _SKIP_APP_IDS):
            continue

        if status_label != "running" or not pub_ports:
            continue

        primary_name = sorted(names)[0] if names else "docker-app"
        app_id = slugify_id(primary_name, fallback="docker-app")
        port = sorted(set(pub_ports))[0]
        target = f"127.0.0.1:{port}"
        if app_id in known_ids or target in known_targets:
            continue

        known_ids.add(app_id)
        known_targets.add(target)
        extra_docker_apps.append(
            {
                "app_id": app_id,
                "name": _humanize_name(app_id),
                "port": port,
                "scheme": "http",
                "suggested_subdomain": _suggest_subdomain(app_id),
                "target": target,
                "status": "running",
                "already_routed": False,
                "route_id": None,
            }
        )

    other_apps = sorted(
        compose_apps + extra_docker_apps,
        key=lambda a: (a["status"] != "running", a["name"].lower()),
    )

    results: list[dict[str, Any]] = []
    for item in builtins + other_apps:
        routed, route_id = _match_route(item, cfg)
        zima_url_info = get_app_web_url_info(item["app_id"], apps_dir=resolved_apps_dir)
        zimaos_hostname = zima_url_info["hostname"] if zima_url_info else ""
        zimaos_url_synced = False
        if cfg and route_id and zima_url_info:
            matched = next((r for r in cfg.routes if r.id == route_id), None)
            if matched:
                expected_fqdn = compute_fqdn(matched.subdomain, cfg.acme.domain)
                zimaos_url_synced = (
                    zima_url_info.get("scheme") == "https"
                    and zima_url_info.get("hostname", "").lower() == expected_fqdn.lower()
                )
        results.append(
            {
                "app_id": item["app_id"],
                "name": item["name"],
                "port": item["port"],
                "scheme": item["scheme"],
                "suggested_subdomain": item["suggested_subdomain"],
                "target": item["target"],
                "status": item["status"],
                "already_routed": routed,
                "route_id": route_id,
                "zimaos_hostname": zimaos_hostname,
                "zimaos_url_synced": zimaos_url_synced,
            }
        )

    return results
