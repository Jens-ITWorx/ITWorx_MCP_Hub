from __future__ import annotations

import asyncio
import os
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from pathlib import Path
from threading import Lock

from fastapi import FastAPI, Response, status

from services.control_api.persistence import create_engine_from_url, session_factory

from .common import hub_database_url, run_asgi
from .reconcile_cycle import contextforge_client
from .reconcile_cycle import safe_error_detail as _safe_error_detail
from .reconcile_cycle import sync_once as _sync_once
from .synthetic_monitor import AppOpsSyntheticMonitor, GiteaSyntheticMonitor


class WorkerState:
    def __init__(self) -> None:
        self._lock = Lock()
        self.ready = False
        self.last_error = "bootstrap pending"

    def set(self, ready: bool, detail: str) -> None:
        with self._lock:
            self.ready = ready
            self.last_error = detail

    def snapshot(self) -> tuple[bool, str]:
        with self._lock:
            return self.ready, self.last_error


def build_app() -> FastAPI:
    catalog_root = Path(os.environ.get("HUB_CATALOG_ROOT", "/opt/hub/catalog"))
    engine = create_engine_from_url(hub_database_url())
    sessions = session_factory(engine)
    contextforge = contextforge_client()
    monitor = GiteaSyntheticMonitor(catalog_root)
    appops_monitor = AppOpsSyntheticMonitor()
    state = WorkerState()

    async def reconcile_forever() -> None:
        while True:
            try:
                await asyncio.to_thread(
                    _sync_once, contextforge, sessions, catalog_root, monitor, appops_monitor
                )
                state.set(True, "runtime state, gateways and connector synthetic checks passed")
            except Exception as exc:
                state.set(False, _safe_error_detail(exc))
            await asyncio.sleep(30)

    @asynccontextmanager
    async def lifespan(_: FastAPI) -> AsyncIterator[None]:
        task = asyncio.create_task(reconcile_forever())
        try:
            yield
        finally:
            task.cancel()
            await asyncio.gather(task, return_exceptions=True)
            contextforge.close()
            engine.dispose()

    app = FastAPI(
        title="ITWorx MCP Hub worker",
        docs_url=None,
        redoc_url=None,
        openapi_url=None,
        lifespan=lifespan,
    )

    @app.get("/healthz")
    @app.get("/health")
    async def health() -> dict[str, str]:
        return {"status": "healthy", "component": "worker"}

    @app.get("/ready")
    @app.get("/health/ready")
    async def ready(response: Response) -> dict[str, object]:
        is_ready, detail = state.snapshot()
        if not is_ready:
            response.status_code = status.HTTP_503_SERVICE_UNAVAILABLE
        return {"status": "ready" if is_ready else "not-ready", "detail": detail}

    return app


def run() -> None:
    run_asgi(build_app())
