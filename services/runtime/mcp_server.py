from __future__ import annotations

import inspect
import json
import os
import re
from collections.abc import Callable
from functools import wraps
from pathlib import Path
from typing import Annotated, Any, Literal, TypeVar, cast

from jsonschema import Draft202012Validator  # type: ignore[import-untyped]
from mcp.server.mcpserver import MCPServer
from mcp.server.mcpserver.context import Context
from mcp.shared.exceptions import MCPError
from mcp.types import INVALID_PARAMS, CallToolResult, TextContent
from pydantic import Field, StrictStr
from starlette.concurrency import run_in_threadpool
from starlette.requests import Request
from starlette.responses import JSONResponse

from packages.connector_kit.pagination import InvalidCursor
from packages.hub_runtime.supervisor import SupervisorMiddleware, runtime_snapshot

from .catalog_contracts import publish_catalog_contracts
from .workflow_prompts import WORKFLOW_PROMPTS as WORKFLOW_PROMPTS

ReadinessProbe = Callable[[], dict[str, Any]]
_ToolFunction = TypeVar("_ToolFunction", bound=Callable[..., Any])


MAX_REPORTED_ARGUMENTS = 16
MAX_ERROR_TEXT = 300
_ERROR_CODE = re.compile(r"^[A-Z][A-Z0-9_]{2,63}$")
_SOURCE_ROOT = Path(__file__).resolve().parents[2]
_RETRYABLE_STATUS = frozenset({429, 502, 503, 504})


def _raised_by_connector(error: Exception) -> bool:
    """Whether our own code raised this, instead of a library deeper down.

    Text from a library can quote upstream content or a header; ours cannot.
    """
    trace = error.__traceback__
    while trace is not None and trace.tb_next is not None:
        trace = trace.tb_next
    if trace is None:
        return False
    path = Path(trace.tb_frame.f_code.co_filename)
    return path.is_relative_to(_SOURCE_ROOT) and "site-packages" not in path.parts


def _error_details(error: Exception) -> tuple[str, str, bool] | None:
    """Stable code, text and retryability of an expected failure; None for a crash."""
    code = getattr(error, "code", None)
    if isinstance(code, str) and _ERROR_CODE.fullmatch(code):
        status = getattr(error, "status", None)
        retryable = status in _RETRYABLE_STATUS or code.endswith(("_UNAVAILABLE", "_TIMEOUT"))
        return code, str(error), retryable
    if not _raised_by_connector(error):
        return None
    if isinstance(error, PermissionError) and error.errno is None:
        return "ACCESS_DENIED", str(error), False
    if isinstance(error, InvalidCursor):
        return "INVALID_CURSOR", f"{error}; start again without a cursor", False
    if isinstance(error, LookupError) and not isinstance(error, KeyError | IndexError):
        return "NOT_FOUND", str(error), False
    if type(error) is ValueError:
        return "INVALID_ARGUMENTS", str(error), False
    return None


def _error_result(error: MCPError) -> CallToolResult | None:
    """The same error as a tool result.

    A gateway passes a JSON-RPC error on as one line of text, so the code, the
    offending argument and the recovery hint would never reach the model or the
    audit log. A failed result travels complete.
    """
    data = error.data
    if not isinstance(data, dict) or not isinstance(data.get("code"), str):
        return None
    payload = {"message": error.message, **data}
    text = json.dumps(payload, separators=(",", ":"), ensure_ascii=False)
    return CallToolResult(
        content=[TextContent(type="text", text=text)], structured_content=payload, is_error=True
    )


def _compact_text_block(result: Any) -> Any:
    """Keep the text block equal to the structured result without the indentation cost."""
    if not isinstance(result, CallToolResult) or result.structured_content is None:
        return result
    if len(result.content) != 1 or not isinstance(result.content[0], TextContent):
        return result
    text = json.dumps(result.structured_content, separators=(",", ":"), ensure_ascii=False)
    return result.model_copy(update={"content": [TextContent(type="text", text=text)]})


def failed_result(operation: str, error: Exception) -> CallToolResult:
    """An expected connector failure as a tool result with its stable code."""
    code, message, retryable = _error_details(error) or ("TOOL_ERROR", "The tool failed", False)
    data = {"code": code, "operation": operation, "retryable": retryable}
    result = _error_result(MCPError(code=-32050, message=message[:MAX_ERROR_TEXT], data=data))
    assert result is not None  # noqa: S101 - data always carries a code
    return result


class ResilientMCPServer(MCPServer[Any]):
    """MCP server that preserves structured connector recovery metadata."""

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        super().__init__(*args, **kwargs)
        self._argument_validators: dict[str, Draft202012Validator] = {}

    def use_catalog_contracts(self, connector: str) -> None:
        """Describe and check every registered tool by its catalog manifest."""
        self._argument_validators = publish_catalog_contracts(self, connector)

    async def _handle_call_tool(self, ctx: Any, params: Any) -> Any:
        try:
            return await super()._handle_call_tool(ctx, params)
        except MCPError as error:
            result = _error_result(error)
            if result is None:
                raise
            return result

    async def call_tool(
        self,
        name: str,
        arguments: dict[str, Any],
        context: Context[Any, Any] | None = None,
    ) -> Any:
        arguments = self._checked_arguments(name, arguments)
        result = await super().call_tool(name, arguments, context)
        return _compact_text_block(result)

    def _checked_arguments(self, name: str, arguments: dict[str, Any]) -> dict[str, Any]:
        """Tell the caller which arguments exist instead of silently dropping a filter."""
        tool = self._tool_manager.get_tool(name)
        if tool is None:
            return arguments
        allowed = sorted(tool.parameters.get("properties", {}))
        unknown = sorted(set(arguments) - set(allowed))
        missing = sorted(set(tool.parameters.get("required", [])) - set(arguments))
        invalid: list[dict[str, Any]] = []
        validator = self._argument_validators.get(name)
        if validator is not None and not unknown and not missing:
            # Models often send null for "not set".
            required = set(tool.parameters.get("required", []))
            arguments = {
                key: value
                for key, value in arguments.items()
                if value is not None or key in required
            }
            invalid = [
                {
                    # Where and which limit, never the value itself.
                    "argument": ".".join(str(part) for part in failure.absolute_path),
                    "rule": str(failure.validator),
                    "expected": failure.validator_value,
                }
                for failure in validator.iter_errors(arguments)
            ]
        if unknown or missing or invalid:
            raise MCPError(
                code=INVALID_PARAMS,
                message=f"{name} arguments are invalid",
                data={
                    "code": "INVALID_ARGUMENTS",
                    "operation": name,
                    "unknownArguments": unknown[:MAX_REPORTED_ARGUMENTS],
                    "missingArguments": missing,
                    "invalidArguments": invalid[:MAX_REPORTED_ARGUMENTS],
                    "allowedArguments": allowed,
                },
            )
        return arguments

    def tool(self, *args: Any, **kwargs: Any) -> Callable[[_ToolFunction], _ToolFunction]:
        registrar = super().tool(*args, **kwargs)
        operation = str(kwargs.get("name") or "tool.call")

        def decorator(function: _ToolFunction) -> _ToolFunction:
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

            return cast(_ToolFunction, registrar(guarded))

        return decorator

    @staticmethod
    def _raise_structured(
        operation: str,
        error: Exception,
        arguments: tuple[Any, ...],
        keyword_arguments: dict[str, Any],
    ) -> None:
        envelope = getattr(error, "envelope", None)
        details = None if callable(envelope) else _error_details(error)
        if isinstance(error, MCPError) or (not callable(envelope) and details is None):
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
        correlation_id = headers.get("x-itworx-trace-id")
        if details is None:
            assert callable(envelope)  # noqa: S101 - narrowed above
            data = envelope(
                operation=operation,
                correlation_id=correlation_id,
                session_id=headers.get("mcp-session-id"),
            )
            message = str(error)
        else:
            code, message, retryable = details
            message = message[:MAX_ERROR_TEXT]
            data = {
                "code": code,
                "operation": operation,
                "retryable": retryable,
                "correlationId": correlation_id,
            }
        raise MCPError(code=-32050, message=message, data=data) from error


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
