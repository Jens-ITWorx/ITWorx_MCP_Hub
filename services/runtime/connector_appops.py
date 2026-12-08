from __future__ import annotations

import asyncio
import ipaddress
import json
import os
from collections.abc import AsyncIterator, Mapping
from contextlib import asynccontextmanager
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

import httpx
from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import JSONResponse, Response
from starlette.routing import Route

from packages.hub_runtime import read_secret_file

from .common import connector_context, load_connector_identity_key, run_asgi
from .platform_readiness import capability_layer, validated_revision

UPSTREAM_TO_PUBLIC = {
    "gitea.actions.runners.status": "server.ci.runners.status",
    "gitea.projects.catalog": "server.project.list",
    "gitea.projects.reconcile": "server.project.reconcile",
    "get_system_summary": "server.summary.get",
    "list_apps": "server.application.list",
    "list_containers": "server.container.list",
    "get_safety_findings": "server.safety.findings",
    "get_action_registry": "server.action.list",
    "preview_action": "server.operation.preview",
    "search_audit": "server.audit.search",
    "query_knowledge": "server.knowledge.query",
    "server.operation.request": "server.operation.request",
    "server.operation.status": "server.operation.status",
    "server.operation.execute": "server.operation.execute",
    "server.job.status": "server.job.status",
    "server.job.cancel": "server.job.cancel",
    "deployment.preflight": "server.deployment.preflight",
    "deployment.capabilities": "server.deployment.capabilities",
    "enrollment.preflight": "server.deployment.enrollment.preflight",
    "target.enroll": "server.deployment.target.enroll",
    "enrollment.status": "server.deployment.enrollment.status",
    "deployment.apply": "server.deployment.apply",
    "deployment.status": "server.deployment.status",
    "deployment.verify": "server.deployment.verify",
    "deployment.rollback": "server.deployment.rollback",
    "appops.deployment.status": "server.appops.deployment.status",
    "appops.self_upgrade.preflight": "server.appops.self_upgrade.preflight",
    "appops.self_upgrade.apply": "server.appops.self_upgrade.apply",
    "appops.self_upgrade.status": "server.appops.self_upgrade.status",
}
PUBLIC_TO_UPSTREAM = {value: key for key, value in UPSTREAM_TO_PUBLIC.items()}
MAX_BODY_BYTES = 1024 * 1024
MAX_RESPONSE_BYTES = 2 * 1024 * 1024
DISCOVERY_MAX_PAGES = 8
DISCOVERY_MAX_TOOLS = 2048
DISCOVERY_MAX_BYTES = 512 * 1024
DISCOVERY_DEADLINE_SECONDS = 4


async def discover_capabilities(
    client: httpx.AsyncClient, endpoint: str, token: str
) -> dict[str, Any]:
    """Bounded, read-only discovery through the configured authenticated MCP origin."""
    headers = upstream_headers({}, token, has_body=True)
    total_bytes = 0
    excluded_count = 0

    async def rpc(method: str, params: dict[str, Any], request_id: int) -> dict[str, Any]:
        nonlocal total_bytes
        async with client.stream(
            "POST",
            f"{endpoint}/mcp/",
            headers=headers,
            json={"jsonrpc": "2.0", "id": request_id, "method": method, "params": params},
            timeout=httpx.Timeout(3, connect=2),
        ) as response:
            if response.status_code != 200:
                raise ValueError("DISCOVERY_UNAVAILABLE")
            if "application/json" not in response.headers.get("content-type", ""):
                raise ValueError("DISCOVERY_INCOMPLETE")
            chunks = bytearray()
            async for chunk in response.aiter_bytes():
                total_bytes += len(chunk)
                if total_bytes > DISCOVERY_MAX_BYTES:
                    raise ValueError("DISCOVERY_INCOMPLETE")
                chunks.extend(chunk)
            document = json.loads(chunks)
            if (
                not isinstance(document, dict)
                or document.get("jsonrpc") != "2.0"
                or document.get("id") != request_id
                or "error" in document
                or not isinstance(document.get("result"), dict)
            ):
                raise ValueError("DISCOVERY_INCOMPLETE")
            return dict(document["result"])

    names: set[str] = set()
    complete = False
    try:
        async with asyncio.timeout(DISCOVERY_DEADLINE_SECONDS):
            initialized = await rpc(
                "initialize",
                {
                    "protocolVersion": "2025-03-26",
                    "capabilities": {},
                    "clientInfo": {"name": "itworx-readiness", "version": "1"},
                },
                1,
            )
            if initialized.get("protocolVersion") != "2025-03-26":
                raise ValueError("DISCOVERY_INCOMPLETE")
            headers["MCP-Protocol-Version"] = "2025-03-26"
            # AppOps deliberately uses stateless HTTP: no shared session or cookies.
            async with client.stream(
                "POST",
                f"{endpoint}/mcp/",
                headers=headers,
                json={"jsonrpc": "2.0", "method": "notifications/initialized"},
                timeout=httpx.Timeout(3, connect=2),
            ) as response:
                if response.status_code != 202:
                    raise ValueError("DISCOVERY_INCOMPLETE")
            cursor: str | None = None
            cursors: set[str] = set()
            count = 0
            for page in range(DISCOVERY_MAX_PAGES):
                result = await rpc("tools/list", {"cursor": cursor} if cursor else {}, page + 2)
                tools = result.get("tools")
                if not isinstance(tools, list):
                    raise ValueError("DISCOVERY_INCOMPLETE")
                count += len(tools)
                if count > DISCOVERY_MAX_TOOLS:
                    raise ValueError("DISCOVERY_INCOMPLETE")
                for tool in tools:
                    if not isinstance(tool, dict) or not isinstance(tool.get("name"), str):
                        raise ValueError("DISCOVERY_INCOMPLETE")
                    if not tool["name"] or len(tool["name"]) > 256:
                        raise ValueError("DISCOVERY_INCOMPLETE")
                    if public_name := UPSTREAM_TO_PUBLIC.get(tool["name"]):
                        if public_name in names:
                            raise ValueError("DISCOVERY_INCOMPLETE")
                        names.add(public_name)
                    else:
                        excluded_count += 1
                cursor = result.get("nextCursor")
                if cursor is None:
                    complete = True
                    break
                if (
                    not isinstance(cursor, str)
                    or not cursor
                    or len(cursor) > 1024
                    or cursor in cursors
                ):
                    raise ValueError("DISCOVERY_INCOMPLETE")
                cursors.add(cursor)
    except (TimeoutError, httpx.HTTPError, ValueError, TypeError):
        pass
    observed_at = datetime.now(UTC).isoformat()
    layer = capability_layer(
        "connector",
        expected_tools=frozenset(PUBLIC_TO_UPSTREAM),
        allowed_tools=frozenset(PUBLIC_TO_UPSTREAM),
        observed_tools=names,
        observed_at=observed_at,
        complete=complete,
        source_revision=validated_revision(os.environ.get("HUB_SOURCE_REVISION")),
    )
    return {
        **layer,
        "tools": sorted(names),
        "complete": complete,
        "excludedUpstreamToolCount": excluded_count,
    }


def upstream_headers(
    request_headers: Mapping[str, str], token: str, *, has_body: bool
) -> dict[str, str]:
    headers = {
        "Authorization": f"Bearer {token}",
        "Accept": "application/json, text/event-stream",
    }
    if has_body:
        headers["Content-Type"] = request_headers.get("content-type", "application/json")
    for name in ("mcp-session-id", "mcp-protocol-version", "last-event-id"):
        if value := request_headers.get(name):
            headers[name] = value
    return headers


def _validate_endpoint(value: str) -> str:
    endpoint = value.rstrip("/")
    parsed = urlparse(endpoint)
    if (
        parsed.scheme not in {"http", "https"}
        or not parsed.hostname
        or parsed.username
        or parsed.password
        or parsed.query
        or parsed.fragment
        or parsed.path not in {"", "/"}
    ):
        raise ValueError("AppOps endpoint must be an HTTP(S) origin")
    if parsed.scheme == "http":
        try:
            address = ipaddress.ip_address(parsed.hostname)
        except ValueError as exc:
            raise ValueError("plain HTTP AppOps endpoints must use a private IP address") from exc
        if not address.is_private:
            raise ValueError("plain HTTP AppOps endpoints must use a private IP address")
    return endpoint


def _settings() -> tuple[str, str, set[str], bytes]:
    endpoint = _validate_endpoint(os.environ["APPOPS_ENDPOINT"])
    token = read_secret_file(
        Path(os.environ.get("APPOPS_SERVICE_TOKEN_FILE", "/run/secrets/appops_hub_service_token"))
    )
    if len(token) < 32:
        raise ValueError("AppOps service token must contain at least 32 characters")
    projects = {
        item.strip().lower()
        for item in os.environ.get("APPOPS_PROJECTS", "server-ops").split(",")
        if item.strip()
    }
    return endpoint, token, projects, load_connector_identity_key()


def rewrite_request(document: Any) -> Any:
    if not isinstance(document, dict) or document.get("method") != "tools/call":
        return document
    params = document.get("params")
    if not isinstance(params, dict) or not isinstance(params.get("name"), str):
        return document
    upstream_name = PUBLIC_TO_UPSTREAM.get(params["name"])
    if upstream_name is None:
        raise ValueError("AppOps tool is not registered")
    return {**document, "params": {**params, "name": upstream_name}}


def rewrite_response(document: Any, request_method: str | None) -> Any:
    if request_method != "tools/list" or not isinstance(document, dict):
        return document
    result = document.get("result")
    if not isinstance(result, dict) or not isinstance(result.get("tools"), list):
        return document
    tools = []
    for tool in result["tools"]:
        if not isinstance(tool, dict) or not isinstance(tool.get("name"), str):
            continue
        if public_name := UPSTREAM_TO_PUBLIC.get(tool["name"]):
            tools.append({**tool, "name": public_name})
    return {**document, "result": {**result, "tools": tools}}


def build_application() -> Starlette:
    endpoint, token, projects, signing_key = _settings()
    client = httpx.AsyncClient(timeout=httpx.Timeout(60.0, connect=5.0), follow_redirects=False)

    async def health(_: Request) -> JSONResponse:
        return JSONResponse({"status": "healthy", "component": "appops-connector"})

    async def ready(_: Request) -> JSONResponse:
        discovery = await discover_capabilities(client, endpoint, token)
        ready_state = discovery["status"] == "healthy"
        return JSONResponse(
            {
                "status": "ready" if ready_state else "unavailable",
                "component": "appops-connector",
                "upstream": {"status": "reachable" if discovery["complete"] else "unknown"},
                "capabilities": discovery,
            },
            status_code=200 if ready_state else 503,
        )

    async def mcp(request: Request) -> Response:
        body = await request.body()
        if len(body) > MAX_BODY_BYTES:
            return JSONResponse({"error": "APPOPS_REQUEST_TOO_LARGE"}, status_code=413)
        document: Any = None
        method: str | None = None
        request_timeout = client.timeout
        if body:
            try:
                document = json.loads(body)
                if not isinstance(document, dict):
                    raise ValueError("JSON-RPC batches are not accepted")
                method = document.get("method")
                if method == "tools/call":
                    context = connector_context(
                        {str(key).lower(): str(value) for key, value in request.headers.items()},
                        projects,
                        signing_key=signing_key,
                    )
                    params = document.get("params")
                    arguments = params.get("arguments") if isinstance(params, dict) else None
                    if (
                        context.project_slug == "server-ops"
                        and context.environment == "prod"
                        and isinstance(params, dict)
                        and params.get("name") == "server.operation.request"
                        and isinstance(arguments, dict)
                        and arguments.get("action") == "runner.fleet.specialize"
                        and arguments.get("target") == "tower/runner-fleet-specialized"
                    ):
                        # AppOps owns the synchronous bounded controller call (read350).
                        # This budget changes no authorization and never retries a mutation.
                        request_timeout = httpx.Timeout(connect=5, write=5, pool=5, read=360)
                document = rewrite_request(document)
                body = json.dumps(document, separators=(",", ":")).encode("utf-8")
            except PermissionError:
                return JSONResponse({"error": "APPOPS_CONNECTOR_IDENTITY_DENIED"}, status_code=403)
            except (ValueError, TypeError, json.JSONDecodeError):
                return JSONResponse({"error": "APPOPS_REQUEST_INVALID"}, status_code=400)

        headers = upstream_headers(request.headers, token, has_body=bool(body))
        try:
            upstream = await client.request(
                request.method,
                f"{endpoint}/mcp/",
                content=body or None,
                headers=headers,
                timeout=request_timeout,
            )
        except httpx.HTTPError:
            return JSONResponse({"error": "APPOPS_UNAVAILABLE"}, status_code=502)
        content = upstream.content
        if len(content) > MAX_RESPONSE_BYTES:
            return JSONResponse({"error": "APPOPS_RESPONSE_TOO_LARGE"}, status_code=502)
        content_type = upstream.headers.get("content-type", "application/json")
        if content and "application/json" in content_type:
            try:
                content = json.dumps(
                    rewrite_response(upstream.json(), method), separators=(",", ":")
                ).encode("utf-8")
            except (ValueError, TypeError):
                return JSONResponse({"error": "APPOPS_RESPONSE_INVALID"}, status_code=502)
        response_headers = {"content-type": content_type}
        if session_id := upstream.headers.get("mcp-session-id"):
            response_headers["mcp-session-id"] = session_id
        return Response(content, status_code=upstream.status_code, headers=response_headers)

    @asynccontextmanager
    async def lifespan(_: Starlette) -> AsyncIterator[None]:
        yield
        await client.aclose()

    return Starlette(
        routes=[
            Route("/health", health),
            Route("/healthz", health),
            Route("/ready", ready),
            Route("/health/ready", ready),
            Route("/mcp", mcp, methods=["GET", "POST", "DELETE"]),
        ],
        lifespan=lifespan,
    )


def run() -> None:
    run_asgi(build_application())


if __name__ == "__main__":
    run()
