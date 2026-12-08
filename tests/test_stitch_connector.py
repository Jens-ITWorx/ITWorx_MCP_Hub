from __future__ import annotations

import json
from pathlib import Path

import pytest

from services.runtime.connector_stitch import (
    PUBLIC_TO_UPSTREAM,
    PUBLIC_TOOL_DEFINITIONS,
    UPSTREAM_TO_PUBLIC,
    rewrite_request,
    rewrite_response,
    upstream_headers,
    validate_endpoint,
)

ROOT = Path(__file__).resolve().parents[1]


def test_stitch_surface_is_curated_and_namespaced() -> None:
    assert len(UPSTREAM_TO_PUBLIC) == len(PUBLIC_TO_UPSTREAM) == 8
    assert all(name.startswith("stitch.") for name in PUBLIC_TO_UPSTREAM)
    assert PUBLIC_TO_UPSTREAM["stitch.screen.generate"] == "generate_screen_from_text"


def test_stitch_rewrites_registered_calls_and_denies_unknown_tools() -> None:
    call = {"method": "tools/call", "params": {"name": "stitch.project.list", "arguments": {}}}
    assert rewrite_request(call)["params"]["name"] == "list_projects"
    with pytest.raises(ValueError, match="not registered"):
        rewrite_request({"method": "tools/call", "params": {"name": "delete_project"}})


def test_stitch_discovery_drops_unreviewed_upstream_tools() -> None:
    response = {"result": {"tools": [{"name": "get_screen"}, {"name": "delete_project"}]}}
    tools = rewrite_response(response, "tools/list")["result"]["tools"]
    assert [tool["name"] for tool in tools] == ["stitch.screen.get"]
    assert tools[0]["inputSchema"]["required"] == ["name"]
    assert len(str(tools[0])) < 1_000


def test_stitch_discovery_contract_is_bounded_for_chatgpt() -> None:
    upstream = {
        "result": {
            "tools": [
                {"name": name, "description": "x" * 100_000, "inputSchema": {}}
                for name in UPSTREAM_TO_PUBLIC
            ]
        }
    }
    rewritten = rewrite_response(upstream, "tools/list")
    assert len(str(rewritten)) < 20_000


def test_stitch_screen_get_manifest_matches_live_google_mcp_contract() -> None:
    manifest = json.loads(
        (ROOT / "catalog/tools/stitch-screen-get.yaml").read_text(encoding="utf-8")
    )
    schema = manifest["spec"]["inputSchema"]

    assert schema["required"] == ["name"]
    assert set(schema["properties"]) == {"name"}


def test_stitch_published_schemas_satisfy_the_worker_parity_gate() -> None:
    """Every published Stitch schema must pass the worker's input-schema parity.

    The worker (services/runtime/state_sync.py) refuses readiness when a
    connector requires an argument the governed catalog does not require, or
    when the catalog requires an argument the connector does not accept.
    """
    manifests = {}
    for path in (ROOT / "catalog/tools").glob("stitch-*.yaml"):
        spec = json.loads(path.read_text(encoding="utf-8"))["spec"]
        manifests[spec["canonicalName"]] = spec["inputSchema"]
    for public_name, definition in PUBLIC_TOOL_DEFINITIONS.items():
        governed = manifests.get(public_name)
        assert governed is not None, public_name
        governed_required = set(governed.get("required", []))
        assert set(definition["required"]) <= governed_required, public_name
        assert governed_required <= set(definition["properties"]), public_name


def test_stitch_api_key_and_only_mcp_headers_reach_google() -> None:
    headers = upstream_headers(
        {"mcp-session-id": "s1", "authorization": "must-not-leak", "cookie": "no"},
        "google-key",
        has_body=True,
    )
    assert headers == {
        "X-Goog-Api-Key": "google-key",
        "Accept": "application/json, text/event-stream",
        "Content-Type": "application/json",
        "mcp-session-id": "s1",
    }


def test_stitch_endpoint_is_pinned_to_google() -> None:
    assert (
        validate_endpoint("https://stitch.googleapis.com/mcp")
        == "https://stitch.googleapis.com/mcp"
    )
    for value in (
        "http://stitch.googleapis.com/mcp",
        "https://evil.example/mcp",
        "https://stitch.googleapis.com/v1",
    ):
        with pytest.raises(ValueError):
            validate_endpoint(value)
