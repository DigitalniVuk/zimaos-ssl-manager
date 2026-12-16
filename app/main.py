"""FastAPI application and REST API endpoints for ZimaOS SSL Manager."""

from __future__ import annotations

from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any, Literal

from fastapi import Body, FastAPI, HTTPException
from fastapi.responses import FileResponse, HTMLResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel

from app.manager import (
    OperationBusyError,
    RouteConflictError,
    RouteNotFoundError,
    SSLManager,
)
from app.version import APP_VERSION, GIT_SHA
from app.zimaos_auth import ZimaosAuthVerifier, build_zimaos_auth_router

STATIC_DIR = Path(__file__).resolve().parent / "static"


class AcmeUpdatePayload(BaseModel):
    provider: Literal["duckdns", "cloudflare", "http01"] | None = None
    domain: str | None = None
    include_wildcard: bool | None = None
    email: str | None = None
    dns_token: str | None = None
    clear_token: bool | None = None
    staging: bool | None = None
    auto_renew: bool | None = None
    renew_before_days: int | None = None
    propagation_seconds: int | None = None


class SyncUpdatePayload(BaseModel):
    sync_zimaos_ssl: bool | None = None
    zimaos_ssl_port: int | None = None
    sync_app_urls: bool | None = None


class ProxyUpdatePayload(BaseModel):
    enabled: bool | None = None
    http_port: int | None = None
    https_port: int | None = None
    hsts_enabled: bool | None = None


class ConfigUpdatePayload(BaseModel):
    acme: AcmeUpdatePayload | None = None
    sync: SyncUpdatePayload | None = None
    proxy: ProxyUpdatePayload | None = None
    clear_token: bool | None = None


class CertIssuePayload(BaseModel):
    force: bool = False
    staging: bool | None = None


class CertRenewPayload(BaseModel):
    force: bool = False


class RouteCreatePayload(BaseModel):
    id: str | None = None
    name: str
    subdomain: str = ""
    target: str
    target_scheme: Literal["http", "https"] = "http"
    enabled: bool = True
    lan_only: bool = False
    websocket: bool = True
    basic_auth_enabled: bool = False
    basic_auth_user: str = ""
    basic_auth_password: str | None = None
    require_zimaos_auth: bool = False
    zimaos_admin_only: bool = True
    app_id: str | None = None
    sync_zimaos_url: bool = True


class RouteUpdatePayload(BaseModel):
    name: str | None = None
    subdomain: str | None = None
    target: str | None = None
    target_scheme: Literal["http", "https"] | None = None
    enabled: bool | None = None
    lan_only: bool | None = None
    websocket: bool | None = None
    basic_auth_enabled: bool | None = None
    basic_auth_user: str | None = None
    basic_auth_password: str | None = None
    clear_password: bool | None = None
    require_zimaos_auth: bool | None = None
    zimaos_admin_only: bool | None = None
    app_id: str | None = None
    sync_zimaos_url: bool | None = None


def create_app(
    config_dir: Path | str | None = None,
    start_background_tasks: bool = True,
) -> FastAPI:
    """Create and configure the ZimaOS SSL Manager FastAPI instance."""
    manager = SSLManager(config_dir=config_dir)

    @asynccontextmanager
    async def lifespan(application: FastAPI):
        await manager.start(start_background_tasks=start_background_tasks)
        try:
            yield
        finally:
            await manager.stop()

    application = FastAPI(
        title="ZimaOS SSL Manager",
        version=APP_VERSION,
        lifespan=lifespan,
    )
    zimaos_auth_verifier = ZimaosAuthVerifier()
    application.state.manager = manager
    application.state.zimaos_auth_verifier = zimaos_auth_verifier
    application.include_router(
        build_zimaos_auth_router(manager, zimaos_auth_verifier)
    )

    application.mount(
        "/static",
        StaticFiles(directory=str(STATIC_DIR), check_dir=False),
        name="static",
    )

    @application.get("/", include_in_schema=False)
    async def index() -> Any:
        index_html = STATIC_DIR / "index.html"
        if index_html.is_file():
            return FileResponse(index_html)
        return HTMLResponse(
            "<!doctype html><html><head><title>ZimaOS SSL Manager</title></head>"
            "<body><h1>ZimaOS SSL Manager</h1><p>API is running.</p></body></html>"
        )

    @application.get("/api/health")
    async def health() -> dict[str, str]:
        return {
            "status": "ok",
            "version": APP_VERSION,
            "git_sha": GIT_SHA,
        }

    @application.get("/api/status")
    async def get_status() -> dict[str, Any]:
        return manager.get_status()

    @application.get("/api/config")
    async def get_config() -> dict[str, Any]:
        return manager.get_public_config()

    @application.put("/api/config")
    async def put_config(payload: ConfigUpdatePayload) -> dict[str, Any]:
        try:
            return await manager.update_config(
                payload.model_dump(exclude_unset=True)
            )
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @application.post("/api/certs/issue")
    async def post_certs_issue(
        payload: CertIssuePayload | None = Body(default=None),
    ) -> dict[str, Any]:
        req = payload or CertIssuePayload()
        try:
            return await manager.issue_certificate(
                force=req.force, staging=req.staging
            )
        except OperationBusyError as exc:
            raise HTTPException(status_code=409, detail=str(exc)) from exc

    @application.post("/api/certs/renew")
    async def post_certs_renew(
        payload: CertRenewPayload | None = Body(default=None),
    ) -> dict[str, Any]:
        req = payload or CertRenewPayload()
        try:
            return await manager.renew_certificate(force=req.force)
        except OperationBusyError as exc:
            raise HTTPException(status_code=409, detail=str(exc)) from exc

    @application.post("/api/certs/sync")
    async def post_certs_sync() -> dict[str, Any]:
        return manager.sync_to_zimaos()

    @application.get("/api/routes")
    async def get_routes() -> list[dict[str, Any]]:
        return manager.list_routes()

    @application.post("/api/routes")
    async def post_route(payload: RouteCreatePayload) -> dict[str, Any]:
        try:
            return await manager.create_route(payload.model_dump())
        except RouteConflictError as exc:
            raise HTTPException(status_code=409, detail=str(exc)) from exc
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @application.put("/api/routes/{route_id}")
    async def put_route(
        route_id: str, payload: RouteUpdatePayload
    ) -> dict[str, Any]:
        try:
            return await manager.update_route(
                route_id, payload.model_dump(exclude_unset=True)
            )
        except RouteNotFoundError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc
        except RouteConflictError as exc:
            raise HTTPException(status_code=409, detail=str(exc)) from exc
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @application.delete("/api/routes/{route_id}")
    async def delete_route(route_id: str) -> dict[str, Any]:
        try:
            return await manager.delete_route(route_id)
        except RouteNotFoundError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc

    @application.get("/api/apps/discover")
    async def get_discovered_apps() -> list[dict[str, Any]]:
        return await manager.discover_apps()

    @application.post("/api/apps/sync-urls")
    async def post_sync_app_urls() -> dict[str, Any]:
        return manager.sync_all_app_urls()

    @application.post("/api/apps/{app_id}/restore-url")
    async def post_restore_app_url(app_id: str) -> dict[str, Any]:
        return manager.restore_app_url(app_id)

    @application.post("/api/proxy/reload")
    async def post_proxy_reload() -> dict[str, Any]:
        return await manager.reload_proxy()

    @application.get("/api/logs")
    async def get_logs() -> list[dict[str, Any]]:
        return manager.get_logs()

    @application.delete("/api/logs")
    async def delete_logs() -> dict[str, Any]:
        return manager.clear_logs()

    return application


app = create_app()
