"""Connector tools run in worker threads and still authenticate every call.

The synchronous connector tools are registered as plain functions, so the MCP SDK
runs them in a worker thread instead of blocking the event loop. This exercises
the real Knowledge server over streamable HTTP to prove that the caller context
is still read and verified per request from a thread.
"""

from __future__ import annotations

import json
import tempfile
import threading
from pathlib import Path
from typing import Any
from unittest.mock import patch
from uuid import uuid4

from fastapi.testclient import TestClient

from connectors.knowledge import KnowledgeConnector
from packages.connector_kit import InMemoryKnowledgeIndex, RegisteredSource, SourceType
from services.runtime import connector_knowledge
from services.runtime.common import deterministic_id, identity_assertion

KEY = b"k" * 48


def _call(client: TestClient, headers: dict[str, str], name: str, arguments: dict[str, Any]) -> Any:
    response = client.post(
        "/mcp",
        headers={
            "accept": "application/json, text/event-stream",
            "content-type": "application/json",
            "mcp-protocol-version": "2025-06-18",
            **headers,
        },
        content=json.dumps(
            {
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/call",
                "params": {"name": name, "arguments": arguments},
            }
        ),
    )
    assert response.status_code == 200, response.text
    return response.json()


def test_threaded_tool_reads_and_verifies_caller_context_per_request() -> None:
    with tempfile.TemporaryDirectory() as directory:
        root = Path(directory)
        (root / "guide.md").write_text("# Guide\n\nThreaded tools stay governed.\n", "utf-8")
        index = InMemoryKnowledgeIndex()
        source_id = uuid4()
        index.register_source(
            RegisteredSource(
                source_id=source_id,
                project_id=deterministic_id("project", "ludarium"),
                project_slug="ludarium",
                source_ref="docs",
                source_type=SourceType.DOCUMENTATION,
                root=root,
                revision="registered",
            )
        )
        index.index_source(source_id)
        connector = KnowledgeConnector(index)

        threads: list[str] = []
        original = connector.document_search

        def recording_search(*args: Any, **kwargs: Any) -> Any:
            threads.append(threading.current_thread().name)
            return original(*args, **kwargs)

        connector.document_search = recording_search  # type: ignore[method-assign]
        with (
            patch.object(
                connector_knowledge, "build_connector", return_value=(connector, {"ludarium"})
            ),
            patch.object(connector_knowledge, "load_connector_identity_key", return_value=KEY),
        ):
            server = connector_knowledge.build_server()
        # Same transport settings as run_mcp in production.
        app = server.streamable_http_app(
            json_response=True,
            stateless_http=True,
            host="0.0.0.0",  # noqa: S104
        )
        client_id = str(uuid4())
        trace_id = "trace-threaded-1"
        signed = {
            "x-itworx-project": "ludarium",
            "x-itworx-environment": "prod",
            "x-itworx-client-id": client_id,
            "x-itworx-trace-id": trace_id,
            "x-itworx-identity-assertion": identity_assertion(
                KEY,
                project="ludarium",
                environment="prod",
                client_id=client_id,
                trace_id=trace_id,
            ),
        }
        with TestClient(app, base_url="http://127.0.0.1") as client:
            allowed = _call(client, signed, "knowledge.document.search", {"query": "governed"})
            forged = _call(
                client,
                {**signed, "x-itworx-identity-assertion": "v1:0000000000:" + "0" * 64},
                "knowledge.document.search",
                {"query": "governed"},
            )

        assert allowed["result"].get("isError") is not True, allowed
        assert allowed["result"]["structuredContent"]["data"]["items"]
        assert forged["result"]["isError"] is True
        assert len(threads) == 1
        assert threads[0] != threading.main_thread().name
