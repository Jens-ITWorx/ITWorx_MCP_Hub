"""What a model sees of the smaller connectors: text, limits, hints and errors."""

from __future__ import annotations

import asyncio
import json
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from types import ModuleType
from typing import Any
from unittest.mock import Mock, patch
from uuid import uuid4

import httpx
import pytest
from starlette.testclient import TestClient

from connectors.unraid.client import BrokerClientError
from packages.connector_kit.knowledge import DocumentNotFound
from packages.connector_kit.mobilityops import MobilityOpsError
from packages.connector_kit.pagination import InvalidCursor
from packages.hub_runtime.supervisor import SUPERVISOR, SupervisorMiddleware
from services.dataplane_router.proxy import _tool_error_code
from services.runtime import (
    connector_knowledge,
    connector_mobilityops,
    connector_rombuilder,
    connector_unraid,
)
from services.runtime.common import identity_assertion
from services.runtime.mcp_server import ResilientMCPServer

KEY = b"connector-contract-identity-key-0001"


@contextmanager
def _built(module: ModuleType, connector: Any, project: str = "ludarium") -> Iterator[Any]:
    with (
        patch.object(module, "build_connector", return_value=(connector, {project})),
        patch.object(module, "load_connector_identity_key", return_value=KEY),
    ):
        yield module.build_server()


def _headers(project: str = "ludarium") -> dict[str, str]:
    client_id, trace_id = str(uuid4()), "trace-contract-1"
    return {
        "accept": "application/json, text/event-stream",
        "x-itworx-project": project,
        "x-itworx-environment": "prod",
        "x-itworx-client-id": client_id,
        "x-itworx-trace-id": trace_id,
        "x-itworx-identity-assertion": identity_assertion(
            KEY, project=project, environment="prod", client_id=client_id, trace_id=trace_id
        ),
    }


def _call(server: Any, name: str, arguments: dict[str, Any]) -> httpx.Response:
    server.middleware.append(SupervisorMiddleware())
    app = server.streamable_http_app(json_response=True, stateless_http=True, host="0.0.0.0")  # noqa: S104
    with TestClient(app, base_url="http://127.0.0.1") as client:
        response: httpx.Response = client.post(
            "/mcp",
            headers=_headers(),
            json={
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/call",
                "params": {"name": name, "arguments": arguments},
            },
        )
    return response


@pytest.mark.parametrize(
    ("module", "count"),
    [
        (connector_knowledge, 6),
        (connector_unraid, 8),
        (connector_mobilityops, 4),
    ],
)
def test_every_tool_carries_its_catalog_text_limits_and_hints(
    module: ModuleType, count: int
) -> None:
    with _built(module, Mock()) as server:
        tools = asyncio.run(server.list_tools())
    assert len(tools) == count
    for tool in tools:
        assert len(tool.description) > 20, tool.name
        assert tool.input_schema["additionalProperties"] is False, tool.name
        assert tool.annotations.read_only_hint is True, tool.name
        assert tool.annotations.destructive_hint is False, tool.name


def test_rombuilder_tools_are_described_and_marked() -> None:
    connector = Mock()
    connector.tools.return_value = ()
    with _built(connector_rombuilder, connector, "rombuilder") as server:
        tools = {tool.name: tool for tool in asyncio.run(server.list_tools())}
    assert len(tools) == 19
    assert all(len(tool.description) > 20 for tool in tools.values())
    assert tools["rombuilder.status.get"].annotations.read_only_hint is True
    assert tools["rombuilder.chimera.build.start"].annotations.read_only_hint is False


def test_tool_without_a_matching_manifest_stops_the_connector() -> None:
    unknown = ResilientMCPServer("contracts")
    unknown.tool(name="knowledge.secret.dump")(lambda: {})
    with pytest.raises(ValueError, match="no catalog manifest"):
        unknown.use_catalog_contracts("knowledge")

    changed = ResilientMCPServer("contracts")

    @changed.tool(name="knowledge.index.status")
    def index_status(extra: str) -> dict[str, Any]:
        return {"extra": extra}

    with pytest.raises(ValueError, match="differ from the catalog"):
        changed.use_catalog_contracts("knowledge")


def test_argument_outside_its_limit_names_argument_and_limit_not_the_value() -> None:
    connector = Mock()
    with _built(connector_knowledge, connector) as server:
        response = _call(server, "knowledge.document.search", {"query": "x", "limit": 987654})
    result = response.json()["result"]
    assert result["isError"] is True
    assert result["structuredContent"]["code"] == "INVALID_ARGUMENTS"
    assert result["structuredContent"]["invalidArguments"] == [
        {"argument": "limit", "rule": "maximum", "expected": 20}
    ]
    assert "987654" not in response.text
    connector.document_search.assert_not_called()


def test_null_means_not_set() -> None:
    connector = Mock()
    connector.container_list.return_value = {"data": {"items": []}}
    with _built(connector_unraid, connector) as server:
        response = _call(server, "unraid.container.list", {"state": None, "limit": None})
    assert response.json()["result"].get("isError") is not True, response.text
    assert connector.container_list.call_args.kwargs["state"] is None


def _raises(error: Exception) -> Callable[..., Any]:
    def fail(*_: Any, **__: Any) -> Any:
        raise error

    return fail


@pytest.mark.parametrize(
    ("error", "code", "retryable"),
    [
        (BrokerClientError("BROKER_DOWN", "broker is down", 503), "BROKER_DOWN", True),
        (MobilityOpsError("MOBILITYOPS_NOT_FOUND", "not found"), "MOBILITYOPS_NOT_FOUND", False),
        (DocumentNotFound("document is not indexed"), "NOT_FOUND", False),
        (InvalidCursor("cursor is invalid"), "INVALID_CURSOR", False),
        (ValueError("limit is outside the budget"), "INVALID_ARGUMENTS", False),
        (PermissionError("connector project context is not registered"), "ACCESS_DENIED", False),
    ],
)
def test_expected_failures_reach_client_and_router_with_a_stable_code(
    error: Exception, code: str, retryable: bool
) -> None:
    connector = Mock()
    connector.index_status = _raises(error)
    failures = SUPERVISOR.snapshot()["failures"]
    with _built(connector_knowledge, connector) as server:
        response = _call(server, "knowledge.index.status", {})
    result = response.json()["result"]
    assert result["isError"] is True
    assert result["structuredContent"]["code"] == code
    assert result["structuredContent"]["retryable"] is retryable
    assert json.loads(result["content"][0]["text"]) == result["structuredContent"]
    # The audit log takes the code from exactly this answer.
    assert _tool_error_code(response.content) == code
    assert SUPERVISOR.snapshot()["failures"] == failures + 1


@pytest.mark.parametrize(
    "error",
    [
        RuntimeError("password=hunter2"),
        KeyError("hunter2"),
        PermissionError(13, "Permission denied", "/run/secrets/hunter2"),
        UnicodeDecodeError("utf-8", b"hunter2", 0, 1, "hunter2"),
    ],
)
def test_a_crash_stays_on_the_server(error: Exception) -> None:
    connector = Mock()
    connector.index_status = _raises(error)
    with _built(connector_knowledge, connector) as server:
        response = _call(server, "knowledge.index.status", {})
    assert response.json()["result"]["isError"] is True
    assert "hunter2" not in response.text


def test_text_from_a_library_stays_on_the_server() -> None:
    connector = Mock()
    connector.index_status = lambda *_: json.loads("hunter2")
    with _built(connector_knowledge, connector) as server:
        response = _call(server, "knowledge.index.status", {})
    assert response.json()["result"]["isError"] is True
    assert "Expecting value" not in response.text
