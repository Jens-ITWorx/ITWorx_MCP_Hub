"""The published Gitea contract: parameters explain themselves, results keep promises."""

from __future__ import annotations

import asyncio
import json
import os
from pathlib import Path
from typing import Any
from unittest.mock import patch

import pytest
from jsonschema import Draft202012Validator, FormatChecker  # type: ignore[import-untyped]

from connectors.gitea.server import (
    GITEA_LIFECYCLE_WRITE_TOOLS,
    GITEA_PR_WRITE_TOOLS,
    GITEA_READ_TOOLS,
)
from services.runtime.control_api import _project_connector_output
from tests.test_gitea_connector import connector, context

PUBLICATIONS = (*GITEA_READ_TOOLS, *GITEA_PR_WRITE_TOOLS, *GITEA_LIFECYCLE_WRITE_TOOLS)
CONNECTOR_NAMES = {"gitea.research.search": "search", "gitea.research.fetch": "fetch"}


@pytest.fixture(scope="module")
def tools() -> dict[str, Any]:
    from services.runtime import connector_gitea

    instance, _ = connector()
    try:
        with (
            patch.dict(os.environ, {"GITEA_ENABLE_PR_WRITES": "true"}),
            patch.object(connector_gitea, "build_connector", return_value=(instance, {"hub"})),
            patch.object(connector_gitea, "load_connector_identity_key", return_value=b"x" * 32),
        ):
            listed = asyncio.run(connector_gitea.build_server().list_tools())
        return {tool.name: tool for tool in listed}
    finally:
        instance.client.close()


def test_every_client_parameter_has_a_short_description(tools: dict[str, Any]) -> None:
    for name, tool in tools.items():
        for parameter, schema in tool.input_schema.get("properties", {}).items():
            description = schema.get("description", "")
            assert 5 <= len(description) <= 260, f"{name}.{parameter}: {description!r}"
            assert description.endswith("."), f"{name}.{parameter}"


def test_the_published_contract_describes_the_same_parameters(tools: dict[str, Any]) -> None:
    for publication in PUBLICATIONS:
        name = publication.canonical_name
        published = publication.input_schema
        live = tools[CONNECTOR_NAMES.get(name, name)].input_schema
        assert {key: item["description"] for key, item in published["properties"].items()} == {
            key: item["description"] for key, item in live.get("properties", {}).items()
        }, name
        assert sorted(published.get("required", [])) == sorted(live.get("required", [])), name


def test_a_client_can_send_every_argument_the_catalog_offers(tools: dict[str, Any]) -> None:
    offered = {}
    for path in (Path(__file__).parents[1] / "catalog" / "tools").glob("gitea-*.yaml"):
        spec = json.loads(path.read_text(encoding="utf-8"))["spec"]
        offered[spec["canonicalName"]] = set(spec["inputSchema"].get("properties", {}))
    assert offered
    refused = {}
    for name, arguments in offered.items():
        live = tools.get(CONNECTOR_NAMES.get(name, name))
        accepted = set(live.input_schema.get("properties", {})) if live else set()
        if arguments - accepted:
            refused[name] = sorted(arguments - accepted)
    assert refused == {}


def test_changeset_operations_name_every_field_a_client_must_send(tools: dict[str, Any]) -> None:
    for name in ("gitea.changeset.preview", "gitea.changeset.apply"):
        text = tools[name].input_schema["properties"]["operations"]["description"]
        for word in (
            *("create", "update", "delete", "move", "patch"),
            *("kind", "path", "content", "expectedSha", "destinationPath"),
        ):
            assert word in text


def test_generated_titles_are_left_out_and_the_tool_list_stays_compact(
    tools: dict[str, Any],
) -> None:
    for name, tool in tools.items():
        schema = tool.input_schema
        assert "title" not in schema, name
        assert "title" not in (tool.output_schema or {}), name
        for parameter, item in schema.get("properties", {}).items():
            assert "title" not in item, f"{name}.{parameter}"
    # A parameter that is itself called title must survive.
    assert "title" in tools["gitea.pullrequest.create"].input_schema["properties"]
    payload = [
        tool.model_dump(mode="json", by_alias=True, exclude_none=True) for tool in tools.values()
    ]
    # Every client pays for this list in each conversation; about four characters per token.
    assert len(json.dumps(payload, separators=(",", ":"))) < 41_000


@pytest.mark.parametrize(
    ("manifest", "call"),
    [
        ("gitea-release-list", lambda item: item.release_list(context(), "hub-repository")),
        ("gitea-issue-list", lambda item: item.issue_list(context(), "hub-repository")),
        ("gitea-code-search", lambda item: item.code_search(context(), "hub-repository", "safe")),
    ],
)
def test_results_carry_every_field_the_catalog_promises(manifest: str, call: Any) -> None:
    path = Path(__file__).parents[1] / "catalog" / "tools" / f"{manifest}.yaml"
    schema = json.loads(path.read_text(encoding="utf-8"))["spec"]["outputSchema"]
    instance, _ = connector()
    try:
        result = json.loads(json.dumps(call(instance)))
    finally:
        instance.client.close()
    # The console answers 502 when this projection does not fit the schema.
    projected, _ = _project_connector_output(result, schema)
    assert projected["items"], "an empty list would prove nothing"
    errors = Draft202012Validator(schema, format_checker=FormatChecker()).iter_errors(projected)
    assert [error.message for error in errors] == []


def test_added_result_fields_come_from_gitea() -> None:
    instance, fixture = connector()
    fixture._releases = [
        {"tag_name": "v1", "name": "One", "published_at": "2026-08-20T09:00:00Z"},
        {"tag_name": "v2", "name": "Draft", "draft": True, "published_at": None},
    ]
    fixture._issues = [
        {
            "number": 3,
            "title": "Slow",
            "state": "closed",
            "updated_at": "2026-08-21T09:00:00+02:00",
            "labels": [{"name": "bug"}, {"name": "ui"}],
        }
    ]
    try:
        releases = instance.release_list(context(), "hub-repository")["data"]["items"]
        issue = instance.issue_list(context(), "hub-repository", state="all")["data"]["items"][0]
        found = instance.code_search(context(), "hub-repository", "safe")["data"]["items"][0]
    finally:
        instance.client.close()
    assert [item["publishedAt"] for item in releases] == ["2026-08-20T09:00:00Z", None]
    assert issue["updatedAt"] == "2026-08-21T09:00:00+02:00"
    assert issue["labels"] == ["bug", "ui"]
    assert found["ref"] == "main"
    assert found["snippet"] == found["matches"][0]["snippet"]
