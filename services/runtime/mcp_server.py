from __future__ import annotations

import inspect
import json
import os
from collections.abc import Callable
from functools import wraps
from typing import Annotated, Any, Literal

from mcp.server.mcpserver import MCPServer
from mcp.server.mcpserver.context import Context
from mcp.shared.exceptions import MCPError
from mcp.types import INVALID_PARAMS, CallToolResult, TextContent
from pydantic import Field, StrictStr
from starlette.concurrency import run_in_threadpool
from starlette.requests import Request
from starlette.responses import JSONResponse

from packages.hub_runtime.supervisor import SupervisorMiddleware, runtime_snapshot

from .workflow_prompts import WORKFLOW_PROMPTS as WORKFLOW_PROMPTS

ReadinessProbe = Callable[[], dict[str, Any]]


MAX_REPORTED_ARGUMENTS = 16


def _compact_text_block(result: Any) -> Any:
    """Keep the text block equal to the structured result without the indentation cost."""
    if not isinstance(result, CallToolResult) or result.structured_content is None:
        return result
    if len(result.content) != 1 or not isinstance(result.content[0], TextContent):
        return result
    text = json.dumps(result.structured_content, separators=(",", ":"), ensure_ascii=False)
    return result.model_copy(update={"content": [TextContent(type="text", text=text)]})


class ResilientMCPServer(MCPServer[Any]):
    """MCP server that preserves structured connector recovery metadata."""

    async def call_tool(
        self,
        name: str,
        arguments: dict[str, Any],
        context: Context[Any, Any] | None = None,
    ) -> Any:
        self._reject_invalid_arguments(name, arguments)
        result = await super().call_tool(name, arguments, context)
        return _compact_text_block(result)

    def _reject_invalid_arguments(self, name: str, arguments: dict[str, Any]) -> None:
        """Tell the caller which arguments exist instead of silently dropping a filter."""
        tool = self._tool_manager.get_tool(name)
        if tool is None:
            return
        allowed = sorted(tool.parameters.get("properties", {}))
        unknown = sorted(set(arguments) - set(allowed))
        missing = sorted(set(tool.parameters.get("required", [])) - set(arguments))
        if unknown or missing:
            raise MCPError(
                code=INVALID_PARAMS,
                message=f"{name} arguments are invalid",
                data={
                    "operation": name,
                    "unknownArguments": unknown[:MAX_REPORTED_ARGUMENTS],
                    "missingArguments": missing,
                    "allowedArguments": allowed,
                },
            )

    def tool(self, *args: Any, **kwargs: Any) -> Any:
        registrar = super().tool(*args, **kwargs)
        operation = str(kwargs.get("name") or "tool.call")

        def decorator(function: Callable[..., Any]) -> Callable[..., Any]:
            if inspect.iscoroutinefunction(function):

                @wraps(function)
                async def guarded(*fn_args: Any, **fn_kwargs: Any) -> Any:
                    try:
                        return await function(*fn_args, **fn_kwargs)
                    except Exception as exc:
                        self._raise_structured(operation, exc, fn_args, fn_kwargs)

            else:

                @wraps(function)
                def guarded(*fn_args: Any, **fn_kwargs: Any) -> Any:
                    try:
                        return function(*fn_args, **fn_kwargs)
                    except Exception as exc:
                        self._raise_structured(operation, exc, fn_args, fn_kwargs)

            return registrar(guarded)

        return decorator

    @staticmethod
    def _raise_structured(
        operation: str,
        error: Exception,
        arguments: tuple[Any, ...],
        keyword_arguments: dict[str, Any],
    ) -> None:
        envelope = getattr(error, "envelope", None)
        if not callable(envelope):
            raise error
        context = next(
            (
                item
                for item in (*arguments, *keyword_arguments.values())
                if isinstance(item, Context)
            ),
            None,
        )
        headers = context.headers if context is not None and context.headers is not None else {}
        data = envelope(
            operation=operation,
            correlation_id=headers.get("x-itworx-trace-id"),
            session_id=headers.get("mcp-session-id"),
        )
        raise MCPError(code=-32050, message=str(error), data=data) from error


def add_workflow_prompts(server: MCPServer[Any], profile: str) -> None:
    """Expose deterministic, user-invoked workflows alongside connector tools."""

    prompts = WORKFLOW_PROMPTS.get(profile)
    if prompts is None:
        raise ValueError(f"unknown workflow prompt profile: {profile}")
    for name, title, message in prompts:
        if profile == "rombuilder" and name == "rombuilder-authoring-loop":

            def rombuilder_renderer(text: str) -> Callable[..., str]:
                def _render(
                    goal: Annotated[StrictStr, Field(min_length=3, max_length=2000)],
                    domain: Literal[
                        "maps",
                        "objects",
                        "warps",
                        "trainers",
                        "pokemon",
                        "items",
                        "encounters",
                        "progression",
                    ]
                    | None = None,
                ) -> str:
                    bounded_goal = goal.strip()
                    if not bounded_goal:
                        raise ValueError("goal must not be blank")
                    domain_hint = f" Preferred authoring domain: {domain}." if domain else ""
                    return f"{text} User goal: {bounded_goal}.{domain_hint}"

                return _render

            render = rombuilder_renderer(message)
        else:

            def renderer(text: str) -> Callable[[], str]:
                def _render() -> str:
                    return text

                return _render

            render = renderer(message)

        render.__name__ = name.replace("-", "_")
        server.prompt(name=name, title=title, description=message[:500])(render)


def add_operational_routes(
    server: MCPServer[Any],
    component: str,
    *,
    readiness: ReadinessProbe | None = None,
) -> None:
    """Health/readiness/version routes.

    `readiness` is optional: connectors that can cheaply prove their upstream is
    genuinely reachable pass a bounded probe, and readiness then reflects that real
    result (`503` when it is not `ready`). Connectors without one keep the previous
    process-liveness answer unchanged.
    """

    @server.custom_route("/healthz", methods=["GET"])  # type: ignore[misc]
    @server.custom_route("/health", methods=["GET"])  # type: ignore[misc]
    async def health(_: Request) -> JSONResponse:
        runtime = runtime_snapshot()
        worker_state = "READY" if runtime["circuitState"] == "CLOSED" else "DEGRADED"
        return JSONResponse(
            {
                "status": "healthy",
                "component": component,
                "runtime": runtime,
                "subsystems": {
                    "dispatcher": "READY",
                    "worker": worker_state,
                    "session": "RESUMABLE",
                },
            }
        )

    @server.custom_route("/ready", methods=["GET"])  # type: ignore[misc]
    @server.custom_route("/health/ready", methods=["GET"])  # type: ignore[misc]
    async def ready(_: Request) -> JSONResponse:
        if readiness is None:
            return JSONResponse({"status": "ready", "component": component})
        try:
            snapshot = await run_in_threadpool(readiness)
        except Exception:  # noqa: BLE001 - never surface a raw exception on a probe.
            snapshot = {"status": "unavailable", "component": component}
        status = str(snapshot.get("status", "unavailable"))
        snapshot["runtime"] = runtime_snapshot()
        return JSONResponse(snapshot, status_code=200 if status == "ready" else 503)

    @server.custom_route("/version", methods=["GET"])  # type: ignore[misc]
    async def version(_: Request) -> JSONResponse:
        return JSONResponse({"version": os.environ.get("HUB_RELEASE_VERSION", "1.0.0")})


def run_mcp(server: MCPServer[Any]) -> None:
    if not any(isinstance(item, SupervisorMiddleware) for item in server.middleware):
        server.middleware.append(SupervisorMiddleware())
    server.run(
        "streamable-http",
        host="0.0.0.0",  # noqa: S104 - container network binding is intentional.
        port=int(os.environ.get("PORT", "8080")),
        streamable_http_path="/mcp",
        json_response=True,
        stateless_http=True,
        max_request_body_size=4 * 1024 * 1024,
    )
