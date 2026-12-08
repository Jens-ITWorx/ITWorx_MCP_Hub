"""Fail-closed approval, strict tool arguments, compact output, catalog parsing and DB bounds."""

from __future__ import annotations

import asyncio
import json
from pathlib import Path
from typing import Any
from unittest import mock
from uuid import uuid4

import pytest
import yaml
from mcp.shared.exceptions import MCPError
from mcp.types import INVALID_PARAMS

from packages.hub_policy import (
    Decision,
    Governance,
    InMemoryAuditLog,
    InvocationContext,
    PolicyDenied,
    PolicyEngine,
    PolicyRule,
)
from services.control_api.catalog import loader as documents
from services.control_api.persistence import db
from services.runtime.mcp_server import ResilientMCPServer

ROOT = Path(__file__).resolve().parents[1]


def _approval_context() -> InvocationContext:
    return InvocationContext(
        workspace="itworx",
        project="ludarium",
        environment="dev",
        principal="svc-ludarium",
        client_id=uuid4(),
        client_enabled=True,
        binding_present=True,
        tool="gitea.pullrequest.merge",
        connector="gitea",
        arguments={},
    )


def test_allow_with_approval_never_executes_without_an_approval_workflow() -> None:
    audit = InMemoryAuditLog()
    engine = PolicyEngine(
        [
            PolicyRule(
                slug="approval",
                project="ludarium",
                priority=10,
                description="approval gated",
                match={"tool": "gitea.pullrequest.merge"},
                decision=Decision.ALLOW_WITH_APPROVAL,
            )
        ]
    )
    operation = mock.Mock()
    with pytest.raises(PolicyDenied) as denied:
        Governance(engine, audit).invoke(_approval_context(), operation)
    operation.assert_not_called()
    assert denied.value.code == "APPROVAL_UNAVAILABLE"
    assert [event.outcome for event in audit.events] == ["denied"]


def _server() -> ResilientMCPServer:
    server = ResilientMCPServer("batch1")

    @server.tool(name="demo.list", structured_output=True)
    async def demo(repositoryRef: str, state: str = "open") -> dict[str, Any]:
        return {"repositoryRef": repositoryRef, "state": state, "items": [{"number": 1}]}

    return server


@pytest.mark.parametrize(
    ("arguments", "field", "expected"),
    [
        ({"repositoryRef": "hub", "stat": "open"}, "unknownArguments", ["stat"]),
        ({"state": "open"}, "missingArguments", ["repositoryRef"]),
    ],
)
def test_invalid_arguments_name_what_is_allowed(
    arguments: dict[str, Any], field: str, expected: list[str]
) -> None:
    with pytest.raises(MCPError) as raised:
        asyncio.run(_server().call_tool("demo.list", arguments))
    assert raised.value.code == INVALID_PARAMS
    assert raised.value.data[field] == expected
    assert raised.value.data["allowedArguments"] == ["repositoryRef", "state"]


def test_text_block_is_the_compact_structured_result() -> None:
    result = asyncio.run(_server().call_tool("demo.list", {"repositoryRef": "hub"}))
    assert result.structured_content["state"] == "open"
    text = result.content[0].text
    assert json.loads(text) == result.structured_content
    assert "\n" not in text and ": " not in text


def test_catalog_documents_parse_once_and_return_private_copies(tmp_path: Path) -> None:
    documents._parsed.cache_clear()
    path = tmp_path / "tool.yaml"
    path.write_text("spec:\n  name: one\n", encoding="utf-8")
    first = documents.load_document(path)
    first["spec"]["name"] = "mutated"
    assert documents.load_document(path) == {"spec": {"name": "one"}}
    assert documents._parsed.cache_info().misses == 1
    path.write_text("spec:\n  name: two\n", encoding="utf-8")
    assert documents.load_document(path) == {"spec": {"name": "two"}}


def test_catalog_documents_refuse_python_object_tags(tmp_path: Path) -> None:
    path = tmp_path / "tool.yaml"
    path.write_text("!!python/object/apply:os.getcwd []\n", encoding="utf-8")
    with pytest.raises(yaml.YAMLError):
        documents.load_document(path)


def test_postgres_engines_bound_connect_pool_and_statement_waits() -> None:
    with mock.patch.object(db, "create_engine") as create:
        db.create_engine_from_url("postgresql+psycopg://user:pw@host:5432/hub")
    options = create.call_args.kwargs
    assert options["pool_timeout"] == 10
    assert options["connect_args"]["connect_timeout"] == 5
    assert "statement_timeout=30000" in options["connect_args"]["options"]


def test_sqlite_engines_keep_their_test_defaults() -> None:
    with mock.patch.object(db, "create_engine") as create, mock.patch.object(db.event, "listen"):
        db.create_engine_from_url("sqlite:///:memory:")
    assert "pool_timeout" not in create.call_args.kwargs
    assert create.call_args.kwargs["connect_args"] == {"check_same_thread": False}


def test_service_identity_is_declared_after_all_shared_layers() -> None:
    dockerfile = (ROOT / "infrastructure/images/python-service/Dockerfile").read_text(
        encoding="utf-8"
    )
    runtime_stage = dockerfile.split("\nFROM python:", 1)[1]
    assert runtime_stage.rindex("\nRUN ") < runtime_stage.index("\nARG SERVICE_NAME=")
    for name in ("GIT_REVISION", "GIT_SOURCE_TREE", "IMAGE_VERSION", "BUILD_DATE"):
        assert runtime_stage.index("\nRUN chown") < runtime_stage.index(f"\nARG {name}")
    assert "HUB_SOURCE_REVISION=${GIT_REVISION}" in runtime_stage
    assert "SERVICE_NAME=${SERVICE_NAME}" in runtime_stage
