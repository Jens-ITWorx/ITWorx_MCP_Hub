"""Governed proxy to the DevRunbook MCP endpoint.

DevRunbook (https://devrunbook.example.com/api/mcp) is a stateless streamable
HTTP MCP server that authenticates a workspace-bound API token. This connector
publishes a reviewed, namespaced subset of its tools, maps them to the upstream
names, verifies the Hub's identity assertion on every call and forwards only
the verified Hub client and trace identifiers as provenance.
"""

from __future__ import annotations

import ipaddress
import json
import os
import re
from collections.abc import AsyncIterator, Mapping
from contextlib import asynccontextmanager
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

UPSTREAM_TO_PUBLIC = {
    "search_playbooks": "devrunbook.playbook.search",
    "get_playbook": "devrunbook.playbook.get",
    "list_projects": "devrunbook.project.list",
    "get_project": "devrunbook.project.get",
    "preview_prompt": "devrunbook.prompt.preview",
    "get_guidance": "devrunbook.guidance.get",
    "record_guidance_feedback": "devrunbook.guidance.feedback.record",
    "propose_project_standards": "devrunbook.project.standards.propose",
    "get_workspace_standards": "devrunbook.workspace.standards.get",
    "propose_workspace_standards": "devrunbook.workspace.standards.propose",
}
PUBLIC_TO_UPSTREAM = {public: upstream for upstream, public in UPSTREAM_TO_PUBLIC.items()}
WRITE_TOOLS = frozenset(
    {
        "devrunbook.guidance.feedback.record",
        "devrunbook.project.standards.propose",
        "devrunbook.workspace.standards.propose",
    }
)
MAX_BODY_BYTES = 512 * 1024
MAX_RESPONSE_BYTES = 4 * 1024 * 1024
MAX_DESCRIPTION_CHARS = 1000
MAX_SCHEMA_BYTES = 16 * 1024
DEFAULT_ENDPOINT = "https://devrunbook.example.com/api/mcp"
_DOCKER_BRIDGE_RANGE = ipaddress.ip_network("172.16.0.0/12")
_TOKEN = re.compile(r"^drb_[A-Za-z0-9_-]{20,200}$")


def validate_endpoint(value: str) -> str:
    """Accept the public HTTPS endpoint or DevRunbook's port on a private Docker bridge.

    When the public proxy refuses containers, the connector
    reaches the web container through its published port on a Docker bridge
    gateway (172.16.0.0/12). Plain HTTP is accepted only there, never for a
    hostname or another address range.
    """
    endpoint = value.rstrip("/")
    parsed = urlparse(endpoint)
    if (
        parsed.username
        or parsed.password
        or parsed.query
        or parsed.fragment
        or parsed.path != "/api/mcp"
    ):
        raise ValueError("DevRunbook endpoint must be the MCP endpoint")
    if (
        parsed.scheme == "https"
        and parsed.hostname == "devrunbook.example.com"
        and parsed.port is None
    ):
        return endpoint
    if parsed.scheme == "http" and parsed.hostname and parsed.port is not None:
        try:
            address = ipaddress.ip_address(parsed.hostname)
        except ValueError:
            address = None
        if (
            isinstance(address, ipaddress.IPv4Address)
            and address in _DOCKER_BRIDGE_RANGE
            and parsed.netloc == f"{address}:{parsed.port}"
        ):
            return endpoint
    raise ValueError(
        "DevRunbook endpoint must be https://devrunbook.example.com/api/mcp "
        "or http://<docker-bridge-ip>:<port>/api/mcp"
    )


def upstream_headers(
    request_headers: Mapping[str, str],
    token: str,
    *,
    has_body: bool,
    provenance: Mapping[str, str] | None = None,
) -> dict[str, str]:
    headers = {
        "Authorization": f"Bearer {token}",
        "Accept": "application/json, text/event-stream",
    }
    if has_body:
        headers["Content-Type"] = "application/json"
    if value := request_headers.get("mcp-protocol-version"):
        headers["mcp-protocol-version"] = value
    # Only identifiers the identity assertion has just verified are forwarded;
    # DevRunbook records them as provenance, never as authorization.
    for name, value in (provenance or {}).items():
        headers[name] = value
    return headers


def rewrite_request(document: Any) -> Any:
    if not isinstance(document, dict) or document.get("method") != "tools/call":
        return document
    params = document.get("params")
    if not isinstance(params, dict) or not isinstance(params.get("name"), str):
        raise ValueError("invalid DevRunbook tool call")
    upstream_name = PUBLIC_TO_UPSTREAM.get(params["name"])
    if upstream_name is None:
        raise ValueError("DevRunbook tool is not registered")
    return {**document, "params": {**params, "name": upstream_name}}


def _governed_schema(schema: Any) -> dict[str, Any] | None:
    """DevRunbook's own schema, bounded and closed, or None to drop the tool."""
    if not isinstance(schema, dict) or schema.get("type") != "object":
        return None
    properties = schema.get("properties", {})
    required = schema.get("required", [])
    if not isinstance(properties, dict) or not isinstance(required, list):
        return None
    if not set(required) <= set(properties):
        return None
    governed = {
        "type": "object",
        "additionalProperties": False,
        "properties": properties,
        "required": required,
    }
    if len(json.dumps(governed, separators=(",", ":"))) > MAX_SCHEMA_BYTES:
        return None
    return governed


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
        public_name = UPSTREAM_TO_PUBLIC.get(tool["name"])
        schema = _governed_schema(tool.get("inputSchema"))
        if public_name is None or schema is None:
            continue
        description = tool.get("description")
        tools.append(
            {
                "name": public_name,
                "description": (
                    description[:MAX_DESCRIPTION_CHARS]
                    if isinstance(description, str)
                    else public_name
                ),
                "inputSchema": schema,
                "annotations": {
                    "readOnlyHint": public_name not in WRITE_TOOLS,
                    "destructiveHint": False,
                    "openWorldHint": False,
                },
            }
        )
    return {**document, "result": {**result, "tools": tools}}


def _settings() -> tuple[str, str, set[str], bytes]:
    endpoint = validate_endpoint(os.environ.get("DEVRUNBOOK_ENDPOINT", DEFAULT_ENDPOINT))
    token = read_secret_file(
        Path(os.environ.get("DEVRUNBOOK_HUB_TOKEN_FILE", "/run/secrets/devrunbook_hub_token"))
    )
    if not _TOKEN.fullmatch(token):
        raise ValueError("DevRunbook API token is invalid")
    projects = {
        item.strip().lower()
        for item in os.environ.get("DEVRUNBOOK_HUB_PROJECTS", "devrunbook").split(",")
        if item.strip()
    }
    return endpoint, token, projects, load_connector_identity_key()


def build_application() -> Starlette:
    endpoint, token, projects, signing_key = _settings()
    client = httpx.AsyncClient(timeout=httpx.Timeout(60.0, connect=10.0), follow_redirects=False)

    async def health(_: Request) -> JSONResponse:
        return JSONResponse({"status": "healthy", "component": "devrunbook-connector"})

    async def ready(_: Request) -> JSONResponse:
        # Configuration and the token already fail closed at startup; readiness
        # makes no upstream call so a DevRunbook outage cannot block the Hub.
        return JSONResponse({"status": "ready", "component": "devrunbook-connector"})

    async def mcp(request: Request) -> Response:
        if request.method != "POST":
            # DevRunbook is stateless: no server-sent stream, no session to end.
            return JSONResponse({"error": "DEVRUNBOOK_METHOD_NOT_ALLOWED"}, status_code=405)
        body = await request.body()
        if len(body) > MAX_BODY_BYTES:
            return JSONResponse({"error": "DEVRUNBOOK_REQUEST_TOO_LARGE"}, status_code=413)
        method: str | None = None
        provenance: dict[str, str] = {}
        try:
            document = json.loads(body)
            if not isinstance(document, dict):
                raise ValueError("JSON-RPC batches are not accepted")
            method = document.get("method")
            if method == "tools/call":
                context = connector_context(
                    {str(k).lower(): str(v) for k, v in request.headers.items()},
                    projects,
                    signing_key=signing_key,
                )
                provenance = {"x-itworx-client-id": str(context.client_id)}
                if context.correlation_id:
                    provenance["x-itworx-trace-id"] = context.correlation_id
            document = rewrite_request(document)
            body = json.dumps(document, separators=(",", ":")).encode()
        except PermissionError:
            return JSONResponse({"error": "DEVRUNBOOK_CONNECTOR_IDENTITY_DENIED"}, status_code=403)
        except (ValueError, TypeError, json.JSONDecodeError):
            return JSONResponse({"error": "DEVRUNBOOK_REQUEST_INVALID"}, status_code=400)
        try:
            upstream = await client.post(
                endpoint,
                content=body,
                headers=upstream_headers(
                    {str(k).lower(): str(v) for k, v in request.headers.items()},
                    token,
                    has_body=True,
                    provenance=provenance,
                ),
            )
        except httpx.HTTPError:
            return JSONResponse({"error": "DEVRUNBOOK_UNAVAILABLE"}, status_code=502)
        if upstream.status_code in (401, 403):
            # Never relay DevRunbook's authentication answer; the token is the
            # Hub's configuration problem, not the caller's.
            return JSONResponse({"error": "DEVRUNBOOK_CREDENTIAL_REJECTED"}, status_code=502)
        content = upstream.content
        if len(content) > MAX_RESPONSE_BYTES:
            return JSONResponse({"error": "DEVRUNBOOK_RESPONSE_TOO_LARGE"}, status_code=502)
        content_type = upstream.headers.get("content-type", "application/json")
        if "application/json" not in content_type:
            return JSONResponse({"error": "DEVRUNBOOK_RESPONSE_INVALID"}, status_code=502)
        if content:
            try:
                content = json.dumps(
                    rewrite_response(upstream.json(), method), separators=(",", ":")
                ).encode()
            except (ValueError, TypeError):
                return JSONResponse({"error": "DEVRUNBOOK_RESPONSE_INVALID"}, status_code=502)
        return Response(
            content,
            status_code=upstream.status_code,
            headers={"content-type": "application/json"},
        )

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
