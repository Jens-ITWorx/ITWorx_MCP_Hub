from __future__ import annotations

import logging
import os
import re
from collections.abc import AsyncIterator, Awaitable, Callable
from contextlib import asynccontextmanager
from pathlib import Path

import httpx
from fastapi import FastAPI, Request, status
from fastapi import Response as FastAPIResponse
from fastapi.responses import FileResponse, JSONResponse, Response

from .common import run_asgi
from .oauth_metadata import OAuthMetadataSettings, protected_resource_metadata

_LOGGER = logging.getLogger(__name__)
# Uvicorn closes idle connections after 5 seconds, which is also the httpx
# default. Expire them well before that, or a request can go out on a connection
# the upstream is closing at that moment.
_UPSTREAM_KEEPALIVE_EXPIRY = 2.0
_RETRY_METHODS = frozenset({"GET", "HEAD"})
# Auth GETs can have side effects, so only these are retried. A repeated login
# merely leaves an unused pending attempt that expires; the callback consumes a
# single-use state and code and must never be sent twice.
_RETRY_AUTH_PATHS = frozenset({"auth/login", "auth/session"})
# The connection broke; timeouts are excluded because the upstream may be busy.
_DISCONNECT_ERRORS = (httpx.RemoteProtocolError, httpx.ReadError, httpx.WriteError)
# No connection was established, so the request never reached the upstream.
_UNREACHABLE_ERRORS = (httpx.ConnectError, httpx.ConnectTimeout, httpx.PoolTimeout)
_REQUEST_EXCLUDED = frozenset({"host", "content-length", "connection"})
_RESPONSE_ALLOWED = frozenset(
    {
        "cache-control",
        "content-type",
        "expires",
        "location",
        "pragma",
        "set-cookie",
        "www-authenticate",
        "x-trace-id",
    }
)
# The largest request the router accepts as well; this process holds bodies in memory.
MAX_BODY_BYTES = 4 * 1024 * 1024
# Same list as SECURITY_HEADERS in services/native-runtime/main.rs.
SECURITY_HEADERS = {
    "content-security-policy": (
        "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; "
        "font-src 'self'; connect-src 'self'; manifest-src 'self'; base-uri 'none'; "
        "form-action 'self'; frame-ancestors 'none'"
    ),
    "strict-transport-security": "max-age=31536000",
    "x-content-type-options": "nosniff",
    "x-frame-options": "DENY",
    "referrer-policy": "same-origin",
    "permissions-policy": "camera=(), geolocation=(), microphone=()",
}
_IMMUTABLE_CACHE = "public, max-age=31536000, immutable"
_REVALIDATE_CACHE = "no-cache"
_MCP_RESOURCE_PATH = re.compile(r"^[a-z0-9][a-z0-9-]{0,62}/[a-z0-9][a-z0-9-]{0,62}$")


def _may_retry(method: str, path: str) -> bool:
    return method in _RETRY_METHODS and (path.startswith("api/") or path in _RETRY_AUTH_PATHS)


def _upstream_client(base_url: str) -> httpx.AsyncClient:
    return httpx.AsyncClient(
        base_url=base_url,
        timeout=30,
        limits=httpx.Limits(
            max_connections=100,
            max_keepalive_connections=20,
            keepalive_expiry=_UPSTREAM_KEEPALIVE_EXPIRY,
        ),
    )


def build_app() -> FastAPI:
    control_url = os.environ.get("HUB_CONTROL_URL", "http://control-api:8080").rstrip("/")
    worker_url = os.environ.get("HUB_WORKER_URL", "http://worker:8080").rstrip("/")
    static_root = Path(os.environ.get("HUB_WEB_ROOT", "/opt/hub/web-dist")).resolve()
    if not (static_root / "index.html").is_file():
        raise ValueError("built Hub web assets are unavailable")
    assets_root = static_root / "assets"
    oauth_metadata = OAuthMetadataSettings.from_environment()

    @asynccontextmanager
    async def lifespan(application: FastAPI) -> AsyncIterator[None]:
        application.state.control = _upstream_client(control_url)
        application.state.worker = _upstream_client(worker_url)
        try:
            yield
        finally:
            await application.state.control.aclose()
            await application.state.worker.aclose()

    app = FastAPI(
        title="ITWorx MCP Hub web",
        docs_url=None,
        redoc_url=None,
        openapi_url=None,
        lifespan=lifespan,
    )

    @app.middleware("http")
    async def add_security_headers(
        request: Request, call_next: Callable[[Request], Awaitable[Response]]
    ) -> Response:
        response = await call_next(request)
        response.headers.update(SECURITY_HEADERS)
        return response

    @app.get("/healthz")
    @app.get("/health")
    async def health() -> dict[str, str]:
        return {"status": "healthy", "component": "web"}

    @app.get("/ready")
    @app.get("/health/ready")
    async def ready(response: FastAPIResponse) -> dict[str, str]:
        try:
            upstream = await app.state.control.get("/ready")
            if upstream.status_code != 200:
                raise RuntimeError("control API not ready")
            worker = await app.state.worker.get("/health/ready")
            if worker.status_code != 200:
                raise RuntimeError("worker not ready")
        except Exception:
            response.status_code = status.HTTP_503_SERVICE_UNAVAILABLE
            return {"status": "not-ready", "component": "web"}
        return {"status": "ready", "component": "web"}

    @app.get("/version")
    def version() -> dict[str, str]:
        return {"version": os.environ.get("HUB_RELEASE_VERSION", "1.0.0")}

    def protected_resource(resource_path: str) -> dict[str, object]:
        if not _MCP_RESOURCE_PATH.fullmatch(resource_path):
            resource_path = "gitea-all/prod"
        return protected_resource_metadata(resource_path, oauth_metadata)

    @app.get("/.well-known/oauth-protected-resource")
    def default_oauth_protected_resource_metadata() -> dict[str, object]:
        return protected_resource("gitea-all/prod")

    @app.get("/.well-known/oauth-protected-resource/mcp/{project}/{environment}")
    def oauth_protected_resource_metadata(project: str, environment: str) -> dict[str, object]:
        return protected_resource(f"{project}/{environment}")

    async def proxy(request: Request, path: str) -> Response:
        # The path arrives percent-decoded; a dot segment ("..%2F", "%2e%2e") would let
        # the upstream client normalise it out of /api or /auth into /internal.
        if "\\" in path or any(segment in {".", ".."} for segment in path.split("/")):
            return JSONResponse(
                {"detail": "Not Found"},
                status_code=status.HTTP_404_NOT_FOUND,
                headers={"Cache-Control": "no-store"},
            )
        headers = {
            key: value
            for key, value in request.headers.items()
            if key.lower() not in _REQUEST_EXCLUDED
        }
        body = bytearray()
        async for chunk in request.stream():
            body += chunk
            if len(body) > MAX_BODY_BYTES:
                return JSONResponse(
                    {"detail": "Request body is too large"},
                    status_code=status.HTTP_413_CONTENT_TOO_LARGE,
                )

        async def send() -> httpx.Response:
            upstream: httpx.Response = await app.state.control.request(
                request.method,
                f"/{path}",
                params=request.query_params,
                content=bytes(body),
                headers=headers,
                follow_redirects=False,
            )
            return upstream

        try:
            try:
                upstream = await send()
            except _DISCONNECT_ERRORS:
                if not _may_retry(request.method, path):
                    raise
                upstream = await send()
        except httpx.TransportError as exc:
            # Never log the query: the login callback carries its code there.
            _LOGGER.warning(
                "control API request failed: %s %r (%s)",
                request.method,
                f"/{path}",
                type(exc).__name__,
            )
            return JSONResponse(
                {"detail": "The control API is unavailable."},
                status_code=(
                    status.HTTP_503_SERVICE_UNAVAILABLE
                    if isinstance(exc, _UNREACHABLE_ERRORS)
                    else status.HTTP_502_BAD_GATEWAY
                ),
                headers={"Cache-Control": "no-store"},
            )
        response_headers = {
            key: value
            for key, value in upstream.headers.items()
            if key.lower() in _RESPONSE_ALLOWED
        }
        return Response(
            content=upstream.content,
            status_code=upstream.status_code,
            headers=response_headers,
            media_type=None,
        )

    @app.api_route("/auth/{path:path}", methods=["GET", "POST", "PUT", "PATCH", "DELETE"])
    async def auth_proxy(request: Request, path: str) -> Response:
        return await proxy(request, f"auth/{path}")

    @app.api_route("/api/{path:path}", methods=["GET", "POST", "PUT", "PATCH", "DELETE"])
    async def api_proxy(request: Request, path: str) -> Response:
        return await proxy(request, f"api/{path}")

    @app.get("/{path:path}", response_model=None)
    async def static(path: str) -> FileResponse:
        candidate = (static_root / path).resolve()
        if candidate != static_root and static_root not in candidate.parents:
            candidate = static_root / "index.html"
        if not candidate.is_file():
            candidate = static_root / "index.html"
        # Vite emits content-hashed files under assets/, so they never change
        # in place; everything else (index.html, the SPA fallback, favicon)
        # must be revalidated so a new release is picked up immediately.
        if assets_root in candidate.parents:
            cache_control = _IMMUTABLE_CACHE
        else:
            cache_control = _REVALIDATE_CACHE
        return FileResponse(candidate, headers={"Cache-Control": cache_control})

    return app


def run() -> None:
    run_asgi(build_app())
