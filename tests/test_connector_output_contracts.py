"""Connector tools return what their catalog entries promise."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any
from uuid import uuid4

import pytest
from jsonschema import Draft202012Validator, FormatChecker

from connectors.knowledge import KnowledgeConnector
from packages.connector_kit import ConnectorContext
from packages.connector_kit.knowledge import InMemoryKnowledgeIndex, RegisteredSource, SourceType
from services.runtime.control_api import _project_connector_output
from tests.test_gitea_connector import connector as gitea_connector
from tests.test_gitea_connector import context as gitea_context
from tests.test_mobilityops_connector import connector as mobilityops_connector
from tests.test_mobilityops_connector import context as mobilityops_context

ROOT = Path(__file__).resolve().parents[1]


def contract_errors(tool: str, result: dict[str, Any]) -> list[str]:
    path = ROOT / "catalog/tools" / f"{tool.replace('.', '-')}.yaml"
    schema = json.loads(path.read_text(encoding="utf-8"))["spec"]["outputSchema"]
    # Clients get JSON, in which a timestamp is text.
    wire = json.loads(json.dumps(result, default=lambda value: value.isoformat()))
    projected, _ = _project_connector_output(wire, schema)
    errors = Draft202012Validator(schema, format_checker=FormatChecker()).iter_errors(projected)
    return [f"{list(item.path)}: {item.message[:200]}" for item in errors]


@pytest.mark.parametrize(
    ("tool", "method", "arguments"),
    [
        ("mobilityops.operations.summary", "operations_summary", {}),
        ("mobilityops.attention.list", "attention_list", {}),
        ("mobilityops.vehicle.get", "vehicle_get", {"vehicle_ref": "MO-016"}),
        ("mobilityops.knowledge.search", "knowledge_search", {"question": "vehicle"}),
    ],
)
def test_mobilityops_output(tool: str, method: str, arguments: dict[str, Any]) -> None:
    connector, _ = mobilityops_connector()
    try:
        result = getattr(connector, method)(mobilityops_context(), **arguments)
    finally:
        connector.client.close()
    assert contract_errors(tool, result) == []


@pytest.mark.parametrize(
    ("tool", "method", "arguments"),
    [
        ("knowledge.document.search", "document_search", {"query": "architecture"}),
        (
            "knowledge.document.get",
            "document_get",
            {"uri": "from-search"},
        ),
        ("knowledge.source.list", "source_list", {}),
        ("knowledge.index.status", "index_status", {}),
        ("knowledge.adr.list", "adr_list", {}),
        ("knowledge.project.summary", "project_summary", {}),
    ],
)
def test_knowledge_output(
    tmp_path: Path, tool: str, method: str, arguments: dict[str, Any]
) -> None:
    (tmp_path / "README.md").write_text("# Architecture\nThe architecture.", encoding="utf-8")
    (tmp_path / "ADR-0001-choice.md").write_text("# ADR-0001: Choice\nAccepted.", encoding="utf-8")
    source = RegisteredSource(
        source_id=uuid4(),
        project_id=uuid4(),
        project_slug="ludarium",
        source_ref="docs",
        source_type=SourceType.DOCUMENTATION,
        root=tmp_path,
        repository_ref="main",
        repository_commit="abc123",
        revision="main@abc123",
    )
    index = InMemoryKnowledgeIndex()
    index.register_source(source)
    index.index_source(source.source_id)
    context = ConnectorContext(
        workspace_id=uuid4(),
        project_id=source.project_id,
        project_slug="ludarium",
        environment="dev",
        client_id=uuid4(),
    )
    connector = KnowledgeConnector(index)
    if "uri" in arguments:
        found = connector.document_search(context, query="architecture")["data"]
        arguments = {"uri": found["items"][0]["uri"]}
    result = getattr(connector, method)(context, **arguments)
    assert contract_errors(tool, result) == []


@pytest.mark.parametrize(
    ("tool", "method", "arguments"),
    [
        ("gitea.repository.list", "repository_list", ()),
        ("gitea.repository.get", "repository_get", ("hub-repository",)),
        ("gitea.branch.list", "branch_list", ("hub-repository",)),
        ("gitea.commit.list", "commit_list", ("hub-repository",)),
        ("gitea.release.list", "release_list", ("hub-repository",)),
        ("gitea.issue.list", "issue_list", ("hub-repository",)),
        ("gitea.issue.search", "issue_search", ()),
        ("gitea.code.search", "code_search", ("hub-repository", "ITWorx")),
        ("gitea.file.read", "file_read", ("itworx-git://hub/hub-repository/README.md",)),
    ],
)
def test_gitea_output(tool: str, method: str, arguments: tuple[str, ...]) -> None:
    connector, _ = gitea_connector()
    try:
        result = getattr(connector, method)(gitea_context(), *arguments)
    finally:
        connector.client.close()
    assert contract_errors(tool, result) == []
