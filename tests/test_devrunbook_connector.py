from __future__ import annotations

import json
from pathlib import Path

import httpx
import pytest
from jsonschema import Draft202012Validator
from starlette.testclient import TestClient

from services.runtime import connector_devrunbook
from services.runtime.common import identity_assertion
from services.runtime.connector_devrunbook import (
    MAX_DESCRIPTION_CHARS,
    PUBLIC_TO_UPSTREAM,
    UPSTREAM_TO_PUBLIC,
    WRITE_TOOLS,
    rewrite_request,
    rewrite_response,
    upstream_headers,
    validate_endpoint,
)

ROOT = Path(__file__).resolve().parents[1]
TOKEN = "drb_" + "a" * 43
RUN_ID = "00000000-0000-0000-0000-000000000000"


def _manifests() -> dict[str, dict]:
    manifests = {}
    for path in (ROOT / "catalog/tools").glob("devrunbook-*.yaml"):
        spec = json.loads(path.read_text(encoding="utf-8"))["spec"]
        manifests[spec["canonicalName"]] = spec
    return manifests


def _upstream_tool(name: str, schema: dict | None = None) -> dict:
    return {
        "name": name,
        "description": f"{name} description",
        "inputSchema": schema
        or {"type": "object", "properties": {"slug": {"type": "string"}}, "required": ["slug"]},
    }


def test_devrunbook_surface_is_curated_and_namespaced() -> None:
    assert len(UPSTREAM_TO_PUBLIC) == len(PUBLIC_TO_UPSTREAM) == 10
    assert all(name.startswith("devrunbook.") for name in PUBLIC_TO_UPSTREAM)
    # Bare search/fetch belong to the gitea research tools in the shared namespace.
    assert "search" not in UPSTREAM_TO_PUBLIC and "fetch" not in UPSTREAM_TO_PUBLIC
    assert WRITE_TOOLS <= set(PUBLIC_TO_UPSTREAM)


def test_devrunbook_rewrites_registered_calls_and_denies_unknown_tools() -> None:
    call = {"method": "tools/call", "params": {"name": "devrunbook.guidance.get", "arguments": {}}}
    assert rewrite_request(call)["params"]["name"] == "get_guidance"
    # Run tools were removed with D-061 and must stay unreachable.
    for name in (
        "search",
        "fetch",
        "get_guidance",
        "devrunbook.run.get",
        "devrunbook.run.create",
        "devrunbook.run.outcome.record",
        "devrunbook.run.hermes_brief.get",
    ):
        with pytest.raises(ValueError, match="not registered"):
            rewrite_request({"method": "tools/call", "params": {"name": name}})
    with pytest.raises(ValueError):
        rewrite_request({"method": "tools/call", "params": {"arguments": {}}})


def test_devrunbook_discovery_drops_unreviewed_and_unsafe_tools() -> None:
    response = {
        "result": {
            "tools": [
                _upstream_tool("get_playbook"),
                _upstream_tool("search"),
                _upstream_tool("delete_everything"),
                _upstream_tool("get_run", {"type": "object", "required": ["runId"]}),
                _upstream_tool("record_run_outcome"),
                _upstream_tool("get_guidance", {"type": "array"}),
            ]
        }
    }
    tools = rewrite_response(response, "tools/list")["result"]["tools"]
    assert [tool["name"] for tool in tools] == ["devrunbook.playbook.get"]
    schema = tools[0]["inputSchema"]
    assert schema["additionalProperties"] is False
    assert schema["required"] == ["slug"]
    assert tools[0]["annotations"]["readOnlyHint"] is True


def test_devrunbook_write_tools_are_annotated_as_writes() -> None:
    response = {"result": {"tools": [_upstream_tool("record_guidance_feedback")]}}
    tool = rewrite_response(response, "tools/list")["result"]["tools"][0]
    assert tool["name"] == "devrunbook.guidance.feedback.record"
    assert tool["annotations"] == {
        "readOnlyHint": False,
        "destructiveHint": False,
        "openWorldHint": False,
    }


def test_devrunbook_discovery_contract_is_bounded_for_chatgpt() -> None:
    upstream = {
        "result": {
            "tools": [
                {**_upstream_tool(name), "description": "x" * 100_000}
                for name in UPSTREAM_TO_PUBLIC
            ]
        }
    }
    tools = rewrite_response(upstream, "tools/list")["result"]["tools"]
    assert len(tools) == 10
    assert all(len(tool["description"]) <= MAX_DESCRIPTION_CHARS for tool in tools)
    assert len(json.dumps(tools)) < 40_000


def test_devrunbook_manifests_cover_the_connector_exactly() -> None:
    manifests = _manifests()
    assert set(manifests) == set(PUBLIC_TO_UPSTREAM)
    for name, spec in manifests.items():
        assert spec["connectorType"] == "devrunbook"
        assert spec["inputSchema"]["additionalProperties"] is False
        assert set(spec["inputSchema"]["required"]) <= set(spec["inputSchema"]["properties"])
        expected = "write" if name in WRITE_TOOLS else "read"
        assert spec["requiredScopes"] == [f"project:{{project}}:{expected}"], name


def test_devrunbook_published_schemas_satisfy_the_worker_parity_gate() -> None:
    """The connector republishes DevRunbook's own schema; the catalog copy must match it.

    The worker refuses readiness when the connector requires an argument the
    catalog does not, or the catalog requires one the connector does not accept.
    Publishing the manifest schema as the upstream schema must round-trip intact.
    """
    manifests = _manifests()
    upstream = {
        "result": {
            "tools": [
                _upstream_tool(upstream_name, manifests[public]["inputSchema"])
                for public, upstream_name in PUBLIC_TO_UPSTREAM.items()
            ]
        }
    }
    for tool in rewrite_response(upstream, "tools/list")["result"]["tools"]:
        governed = manifests[tool["name"]]["inputSchema"]
        assert tool["inputSchema"] == governed, tool["name"]


def test_devrunbook_token_and_only_verified_provenance_reach_devrunbook() -> None:
    headers = upstream_headers(
        {
            "mcp-protocol-version": "2025-11-25",
            "mcp-session-id": "s1",
            "authorization": "Bearer caller-token-must-not-leak",
            "cookie": "no",
            "x-itworx-client-id": "unverified",
        },
        TOKEN,
        has_body=True,
        provenance={"x-itworx-client-id": "0b0f9ad4-5a35-4b8e-9d55-5e0b4f2c1a10"},
    )
    assert headers == {
        "Authorization": f"Bearer {TOKEN}",
        "Accept": "application/json, text/event-stream",
        "Content-Type": "application/json",
        "mcp-protocol-version": "2025-11-25",
        "x-itworx-client-id": "0b0f9ad4-5a35-4b8e-9d55-5e0b4f2c1a10",
    }


def test_devrunbook_endpoint_is_pinned() -> None:
    assert (
        validate_endpoint("https://devrunbook.example.com/api/mcp")
        == "https://devrunbook.example.com/api/mcp"
    )
    assert (
        validate_endpoint("http://172.31.230.1:1231/api/mcp") == "http://172.31.230.1:1231/api/mcp"
    )
    for value in (
        "http://devrunbook.example.com/api/mcp",
        "https://evil.example/api/mcp",
        "https://devrunbook.example.com/api/runs",
        "https://devrunbook.example.com:8443/api/mcp",
        "https://user:pw@devrunbook.example.com/api/mcp",
        "https://devrunbook.example.com/api/mcp?x=1",
        "http://devrunbook-web:3000/api/mcp",
        "http://172.31.230.1/api/mcp",
        "http://192.0.2.10:1231/api/mcp",
        "http://10.0.0.5:1231/api/mcp",
        "http://172.32.0.1:1231/api/mcp",
        "http://172.31.230.1:1231/api/runs",
        "https://172.31.230.1:1231/api/mcp",
        "http://user@172.31.230.1:1231/api/mcp",
    ):
        with pytest.raises(ValueError):
            validate_endpoint(value)


@pytest.mark.parametrize(
    ("public", "upstream", "arguments", "read_only"),
    [
        ("devrunbook.workspace.standards.get", "get_workspace_standards", {}, True),
        (
            "devrunbook.workspace.standards.propose",
            "propose_workspace_standards",
            {"conventions": [{"topic": "testing", "rule": "Run tests"}], "note": "Review"},
            False,
        ),
        (
            "devrunbook.guidance.get",
            "get_guidance",
            {
                "intent": "bugfix in spoortrack",
                "targetAgent": "hermes",
                "detail": "short",
                "includeWorkspaceStandards": True,
            },
            True,
        ),
        (
            "devrunbook.guidance.feedback.record",
            "record_guidance_feedback",
            {"retrievalId": RUN_ID, "helpful": True, "note": "Useful", "agent": "codex"},
            False,
        ),
    ],
)
def test_new_tools_discover_and_forward(public, upstream, arguments, read_only) -> None:
    spec = _manifests()[public]
    Draft202012Validator(spec["inputSchema"]).validate(arguments)
    response = {"result": {"tools": [_upstream_tool(upstream, spec["inputSchema"])]}}
    tool = rewrite_response(response, "tools/list")["result"]["tools"][0]
    assert tool["name"] == public
    assert tool["annotations"]["readOnlyHint"] is read_only
    assert spec["riskClass"] == ("R1" if read_only else "R2")
    # Each guidance call logs a retrieval or a feedback row.
    assert spec["idempotent"] is not public.startswith("devrunbook.guidance.")
    call = {"method": "tools/call", "params": {"name": public, "arguments": arguments}}
    assert rewrite_request(call)["params"] == {"name": upstream, "arguments": arguments}
    assert call["params"]["name"] == public


@pytest.mark.parametrize("public", ["devrunbook.prompt.preview", "devrunbook.guidance.get"])
@pytest.mark.parametrize("agent", [None, "any", "codex", "claude-code", "hermes"])
def test_target_agent_is_optional_and_forwarded(public, agent) -> None:
    arguments = (
        {"intent": "bugfix in spoortrack"}
        if public == "devrunbook.guidance.get"
        else {"playbook": "feature-from-spec"}
    )
    if agent is not None:
        arguments["targetAgent"] = agent
    schema = _manifests()[public]["inputSchema"]
    validator = Draft202012Validator(schema)
    validator.validate(arguments)
    for invalid in ("other", "", 1, None):
        assert not validator.is_valid({**arguments, "targetAgent": invalid})
    call = {"method": "tools/call", "params": {"name": public, "arguments": arguments}}
    assert rewrite_request(call)["params"]["arguments"] == arguments


@pytest.mark.parametrize(
    ("public", "arguments"),
    [
        ("devrunbook.workspace.standards.get", {"workspaceId": "other"}),
        ("devrunbook.guidance.get", {}),
        ("devrunbook.guidance.get", {"intent": ""}),
        ("devrunbook.guidance.get", {"intent": "fix", "detail": "huge"}),
        ("devrunbook.guidance.get", {"intent": "fix", "includeWorkspaceStandards": "yes"}),
        ("devrunbook.guidance.feedback.record", {"retrievalId": RUN_ID}),
        ("devrunbook.guidance.feedback.record", {"retrievalId": "invalid", "helpful": True}),
        (
            "devrunbook.guidance.feedback.record",
            {"retrievalId": RUN_ID, "helpful": True, "note": "x" * 1001},
        ),
        ("devrunbook.workspace.standards.propose", {}),
        ("devrunbook.workspace.standards.propose", {"conventions": []}),
        ("devrunbook.workspace.standards.propose", {"conventions": [{}]}),
        (
            "devrunbook.workspace.standards.propose",
            {"conventions": [{"topic": "invalid", "rule": "Rule"}]},
        ),
        (
            "devrunbook.workspace.standards.propose",
            {"conventions": [{"topic": "testing", "rule": "x" * 501}]},
        ),
        (
            "devrunbook.workspace.standards.propose",
            {"conventions": [{"topic": "testing", "rule": "Rule"}] * 41},
        ),
        (
            "devrunbook.workspace.standards.propose",
            {"conventions": [{"topic": "testing", "rule": "Rule"}], "note": "x" * 1001},
        ),
    ],
)
def test_new_tool_schemas_reject_invalid_arguments(public, arguments) -> None:
    assert not Draft202012Validator(_manifests()[public]["inputSchema"]).is_valid(arguments)


def test_guidance_is_described_as_optional_and_time_bounded() -> None:
    spec = _manifests()["devrunbook.guidance.get"]
    assert spec["description"].startswith("Optional:")
    assert "just carry on" in spec["description"]
    assert spec["limits"]["timeoutMs"] <= 15000
    assert _manifests()["devrunbook.guidance.feedback.record"]["description"].startswith(
        "Optional:"
    )


def test_connector_http_flow_for_new_tools_and_target_agent(monkeypatch) -> None:
    """Exercise the ASGI boundary with verified identity and a synthetic upstream."""
    key = b"synthetic-connector-signing-key-12345"
    received = []

    def upstream(request):
        document = json.loads(request.content)
        received.append(document)
        assert request.headers["authorization"] == f"Bearer {TOKEN}"
        return httpx.Response(200, json={"jsonrpc": "2.0", "id": 1, "result": {"ok": True}})

    client = httpx.AsyncClient(transport=httpx.MockTransport(upstream))
    monkeypatch.setattr(connector_devrunbook.httpx, "AsyncClient", lambda **kwargs: client)
    monkeypatch.setattr(
        connector_devrunbook,
        "_settings",
        lambda: ("https://devrunbook.example.com/api/mcp", TOKEN, {"devrunbook"}, key),
    )
    headers = {
        "x-itworx-project": "devrunbook",
        "x-itworx-environment": "prod",
        "x-itworx-client-id": RUN_ID,
        "x-itworx-identity-assertion": identity_assertion(
            key, project="devrunbook", environment="prod", client_id=RUN_ID, trace_id=""
        ),
    }
    cases = [
        ("devrunbook.workspace.standards.get", "get_workspace_standards", {}),
        (
            "devrunbook.workspace.standards.propose",
            "propose_workspace_standards",
            {"conventions": [{"topic": "testing", "rule": "Run tests"}]},
        ),
        (
            "devrunbook.guidance.get",
            "get_guidance",
            {"intent": "bugfix in spoortrack", "targetAgent": "hermes"},
        ),
        (
            "devrunbook.guidance.feedback.record",
            "record_guidance_feedback",
            {"retrievalId": RUN_ID, "helpful": False, "note": "Missed a step"},
        ),
        (
            "devrunbook.prompt.preview",
            "preview_prompt",
            {"playbook": "feature-from-spec", "targetAgent": "codex"},
        ),
    ]
    with TestClient(connector_devrunbook.build_application()) as app:
        for public, remote, arguments in cases:
            call = {
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/call",
                "params": {"name": public, "arguments": arguments},
            }
            count = len(received)
            assert app.post("/mcp", json=call).status_code == 403
            assert (
                app.post(
                    "/mcp", json=call, headers={**headers, "x-itworx-project": "other"}
                ).status_code
                == 403
            )
            assert len(received) == count
            response = app.post("/mcp", json=call, headers=headers)
            assert response.status_code == 200
            assert response.json()["result"] == {"ok": True}
            assert received[-1]["params"] == {"name": remote, "arguments": arguments}
