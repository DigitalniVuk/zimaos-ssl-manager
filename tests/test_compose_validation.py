"""Validation tests for Docker Compose manifests and ZimaOS App Store metadata."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest
import yaml

REPO_ROOT = Path(__file__).resolve().parent.parent
ROOT_COMPOSE = REPO_ROOT / "docker-compose.yml"
APPS_COMPOSE = REPO_ROOT / "Apps" / "ssl-manager" / "docker-compose.yml"


def _load_compose(path: Path) -> dict[str, Any]:
    assert path.is_file(), f"Missing compose file: {path}"
    data = yaml.safe_load(path.read_text(encoding="utf-8"))
    assert isinstance(data, dict), f"Compose file must parse to a YAML mapping: {path}"
    return data


def _normalize_volumes(raw_volumes: list[Any]) -> dict[str, dict[str, Any]]:
    """Normalize short-syntax and long-syntax volume specs keyed by container target."""
    volumes: dict[str, dict[str, Any]] = {}
    for item in raw_volumes:
        if isinstance(item, dict):
            target = str(item["target"])
            volumes[target] = {
                "source": str(item.get("source", "")),
                "target": target,
                "read_only": bool(item.get("read_only", False)),
            }
        elif isinstance(item, str):
            parts = item.split(":")
            assert len(parts) >= 2, f"Invalid volume specification: {item}"
            source, target = parts[0], parts[1]
            mode = parts[2] if len(parts) >= 3 else ""
            volumes[target] = {
                "source": source,
                "target": target,
                "read_only": "ro" in mode.split(","),
            }
        else:
            pytest.fail(f"Unexpected volume entry type: {type(item)}")
    return volumes


def test_compose_files_exist_and_are_identical() -> None:
    """Root docker-compose.yml and Apps/ssl-manager/docker-compose.yml must be byte-identical."""
    assert ROOT_COMPOSE.is_file(), "docker-compose.yml is missing"
    assert APPS_COMPOSE.is_file(), "Apps/ssl-manager/docker-compose.yml is missing"
    assert ROOT_COMPOSE.read_text(encoding="utf-8") == APPS_COMPOSE.read_text(
        encoding="utf-8"
    ), "docker-compose.yml and Apps/ssl-manager/docker-compose.yml must stay identical"


@pytest.mark.parametrize("compose_path", [ROOT_COMPOSE, APPS_COMPOSE])
def test_compose_service_configuration(compose_path: Path) -> None:
    """Validate service networking, image, volumes, env vars, and memory limits."""
    data = _load_compose(compose_path)
    assert data.get("name") == "ssl-manager"

    services = data.get("services")
    assert isinstance(services, dict) and "ssl-manager" in services
    svc = services["ssl-manager"]

    assert svc.get("container_name") == "ssl-manager"
    image = svc.get("image", "")
    assert image == image.lower(), "GHCR image reference must be lowercase"
    assert "zimaos-ssl-manager" in image
    assert svc.get("restart") == "unless-stopped"
    assert svc.get("network_mode") == "host"

    # Web UI port declared for ZimaOS dashboard
    ports = svc.get("ports", [])
    assert ports, "ports must declare Web UI port 8780 for ZimaOS"
    port_targets = []
    for port in ports:
        if isinstance(port, dict):
            port_targets.append(str(port.get("target")))
        else:
            port_targets.append(str(port))
    assert any("8780" in p for p in port_targets)

    # Required volumes and read-only constraints
    volumes = _normalize_volumes(svc.get("volumes", []))
    assert volumes["/config"]["source"] == "/DATA/AppData/ssl-manager/config"
    assert volumes["/config"]["read_only"] is False

    assert volumes["/certs"]["source"] == "/DATA/AppData/ssl-manager/certs"
    assert volumes["/certs"]["read_only"] is False

    assert volumes["/host/zimaos-ssl"]["source"] == "/var/lib/casaos/ssl"
    assert volumes["/host/zimaos-ssl"]["read_only"] is False

    assert volumes["/host/zimaos-apps"]["source"] == "/var/lib/casaos/apps"
    assert volumes["/host/zimaos-apps"]["read_only"] is False

    assert volumes["/var/run/docker.sock"]["source"] == "/var/run/docker.sock"
    assert volumes["/var/run/docker.sock"]["read_only"] is True

    # Memory limit for lightweight ZimaOS hardware
    memory_limit = (
        svc.get("deploy", {})
        .get("resources", {})
        .get("limits", {})
        .get("memory")
    )
    assert memory_limit, "deploy.resources.limits.memory must be set"

    # Service-level x-casaos documentation blocks
    svc_casaos = svc.get("x-casaos")
    assert isinstance(svc_casaos, dict)
    assert svc_casaos.get("volumes")
    assert svc_casaos.get("ports")
    assert svc_casaos.get("envs")


@pytest.mark.parametrize("compose_path", [ROOT_COMPOSE, APPS_COMPOSE])
def test_compose_root_x_casaos_metadata(compose_path: Path) -> None:
    """Validate ZimaOS App Store root x-casaos metadata fields."""
    data = _load_compose(compose_path)
    meta = data.get("x-casaos")
    assert isinstance(meta, dict), "Root x-casaos metadata block is required"

    assert meta.get("main") == "ssl-manager"
    assert meta.get("store_app_id") == "ssl-manager"
    assert str(meta.get("port_map")) == "8780"
    assert meta.get("scheme") == "http"
    assert meta.get("index") == "/"

    icon = str(meta.get("icon", ""))
    assert icon.startswith("https://") and icon.endswith("icon.svg")

    archs = meta.get("architectures")
    assert isinstance(archs, list)
    assert set(archs) >= {"amd64", "arm64"}

    title = meta.get("title")
    assert isinstance(title, dict) and title.get("en_US")
    assert meta.get("developer")
    assert meta.get("author")
    assert meta.get("category")
