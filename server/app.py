"""FastAPI control plane: scan lifecycle, distributions, reports and the local sandbox."""

from __future__ import annotations

import asyncio
import json
import logging
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any

from fastapi import FastAPI, HTTPException, Query, Request, Response
from fastapi.encoders import jsonable_encoder
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from fastapi.staticfiles import StaticFiles

from oracle import __version__
from oracle.config import Settings
from oracle.errors import NotFound, OracleError
from oracle.logging_utils import configure_logging, log_event
from oracle.probe_plan import encoding_catalogue, template_catalogue
from oracle.report import ScanReport
from oracle.store import ScanStore
from server.models import (
    DistributionsResponse,
    HealthResponse,
    SandboxStatus,
    ScanCreated,
    ScanDetail,
    ScanListResponse,
    ScanRequest,
    TemplateCatalogue,
)
from server.sandbox_control import SandboxSupervisor
from server.service import RunnerFactory, ScanService

LOGGER = logging.getLogger("oracle.api")

WEB_DIST = Path(__file__).resolve().parent.parent / "web" / "dist"


def create_app(
    *,
    settings: Settings | None = None,
    store: ScanStore | None = None,
    runner_factory: RunnerFactory | None = None,
    supervisor: SandboxSupervisor | None = None,
) -> FastAPI:
    """Build the control plane. Tests inject a store, a runner factory and a supervisor."""
    resolved = settings or Settings.from_env()

    @asynccontextmanager
    async def lifespan(application: FastAPI) -> AsyncIterator[None]:
        configure_logging(resolved.log_level, resolved.log_format)
        scan_store = store or ScanStore(resolved.db_path)
        sandbox = supervisor
        if sandbox is None:
            sandbox = SandboxSupervisor(
                allow=resolved.allow_sandbox,
                db_path=resolved.sandbox_db_path,
                base_delay_ms=resolved.sandbox_base_delay_ms,
                delay_ms=resolved.sandbox_delay_ms,
                seed=resolved.sandbox_seed,
            )
        service = ScanService(
            scan_store,
            settings=resolved,
            runner_factory=runner_factory,
            supervisor=sandbox,
        )
        application.state.store = scan_store
        application.state.sandbox = sandbox
        application.state.service = service
        application.state.settings = resolved
        log_event(LOGGER, "api.ready", version=__version__, sandbox_allowed=resolved.allow_sandbox)
        try:
            yield
        finally:
            await service.aclose()
            if sandbox.running:
                await asyncio.to_thread(sandbox.stop)
            scan_store.close()

    application = FastAPI(
        title="Blind SQL differential oracle",
        version=__version__,
        description=(
            "Statistical timing and boolean side-channel verification for black box HTTP "
            "targets. Only probe systems you own."
        ),
        docs_url="/api/docs",
        openapi_url="/api/openapi.json",
        lifespan=lifespan,
    )

    if resolved.cors_origins:
        application.add_middleware(
            CORSMiddleware,
            allow_origins=list(resolved.cors_origins),
            allow_credentials=False,
            allow_methods=["GET", "POST", "OPTIONS"],
            allow_headers=["Content-Type"],
        )

    def service_of(request: Request) -> ScanService:
        service = getattr(request.app.state, "service", None)
        if service is None:
            raise NotFound("the scan service is not available")
        return service

    @application.exception_handler(OracleError)
    async def _oracle_error(_request: Request, exc: OracleError) -> JSONResponse:
        return JSONResponse(status_code=exc.http_status, content={"error": exc.to_dict()})

    @application.exception_handler(RequestValidationError)
    async def _validation_error(_request: Request, exc: RequestValidationError) -> JSONResponse:
        return JSONResponse(
            status_code=422,
            content={
                "error": {
                    "code": "validation_error",
                    "message": "the request failed validation",
                    "details": {"errors": jsonable_encoder(exc.errors())},
                }
            },
        )

    @application.exception_handler(HTTPException)
    async def _http_error(_request: Request, exc: HTTPException) -> JSONResponse:
        return JSONResponse(
            status_code=exc.status_code,
            content={
                "error": {
                    "code": "http_error",
                    "message": str(exc.detail),
                }
            },
            headers=getattr(exc, "headers", None),
        )

    @application.get("/api/health", response_model=HealthResponse)
    async def health(request: Request) -> dict[str, Any]:
        service = service_of(request)
        sandbox = service.sandbox_status()
        return {
            "status": "ok",
            "version": __version__,
            "allow_sandbox": bool(sandbox["allow_sandbox"]),
            "sandbox_running": bool(sandbox["running"]),
        }

    @application.get("/api/templates", response_model=TemplateCatalogue)
    async def templates() -> dict[str, Any]:
        return {
            "templates": template_catalogue(),
            "encodings": encoding_catalogue(),
            "defaults": {
                "mode": "both",
                "samples": 40,
                "alpha": 0.001,
                "min_effect_ms": 2.0,
                "max_payloads": 8,
                "param": "q",
            },
        }

    @application.post("/api/scans", response_model=ScanCreated, status_code=201)
    async def create_scan(payload: ScanRequest, request: Request) -> dict[str, Any]:
        return await service_of(request).start_scan(payload)

    @application.get("/api/scans", response_model=ScanListResponse)
    async def list_scans(
        request: Request,
        limit: int = Query(default=20, ge=1, le=100),
        offset: int = Query(default=0, ge=0),
    ) -> dict[str, Any]:
        return service_of(request).list_scans(limit=limit, offset=offset)

    @application.get("/api/scans/{scan_id}", response_model=ScanDetail)
    async def scan_detail(scan_id: str, request: Request) -> dict[str, Any]:
        return service_of(request).get_detail(scan_id)

    @application.get("/api/scans/{scan_id}/distributions", response_model=DistributionsResponse)
    async def scan_distributions(scan_id: str, request: Request) -> dict[str, Any]:
        return service_of(request).distributions(scan_id)

    @application.get("/api/report/{scan_id}.json")
    async def download_report(
        scan_id: str,
        request: Request,
        fmt: str = Query(default="json", alias="format", pattern="^(json|sarif)$"),
    ) -> Response:
        report = service_of(request).get_report(scan_id)
        if fmt == "sarif":
            body = json.dumps(ScanReport.model_validate(report).to_sarif(), indent=2)
            filename = f"{scan_id}.sarif.json"
        else:
            body = json.dumps(report, indent=2)
            filename = f"{scan_id}.json"
        return Response(
            content=body,
            media_type="application/json",
            headers={
                "Content-Disposition": f'attachment; filename="{filename}"',
                "Cache-Control": "no-store",
            },
        )

    @application.get("/api/sandbox", response_model=SandboxStatus)
    async def sandbox_status(request: Request) -> dict[str, Any]:
        return service_of(request).sandbox_status()

    @application.post("/api/sandbox/start", response_model=SandboxStatus, status_code=201)
    async def sandbox_start(
        request: Request,
        delay_ms: float | None = Query(default=None, ge=0, le=5000),
    ) -> dict[str, Any]:
        return await service_of(request).start_sandbox(delay_ms=delay_ms)

    @application.post("/api/sandbox/stop", response_model=SandboxStatus)
    async def sandbox_stop(request: Request) -> dict[str, Any]:
        return await service_of(request).stop_sandbox()

    if WEB_DIST.is_dir():
        application.mount("/", StaticFiles(directory=str(WEB_DIST), html=True), name="console")
    else:

        @application.get("/")
        async def root() -> dict[str, Any]:
            return {
                "name": "blind-sql-differential-oracle",
                "version": __version__,
                "console": "the web console is not built; run npm run build inside web/",
                "docs": "/api/docs",
            }

    return application


app = create_app()
