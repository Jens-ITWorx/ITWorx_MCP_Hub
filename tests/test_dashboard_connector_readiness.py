from __future__ import annotations

import time
from typing import Any
from unittest.mock import patch

from services.control_api.auth.models import ManagementRole
from services.runtime import control_api

pytest_plugins = ("tests.test_wp230_rbac",)


def test_dashboard_requires_an_explicit_positive_gateway_status(role_sessions: Any) -> None:
    auditor = role_sessions[ManagementRole.AUDITOR]
    for reported, expected in (
        ("ready", "healthy"),
        ("healthy", "healthy"),
        ("ok", "healthy"),
        ("degraded", "degraded"),
        ("unhealthy", "unavailable"),
        ("unavailable", "unavailable"),
        ("unexpected", "degraded"),
        (None, "degraded"),
    ):
        with patch.object(
            control_api.ContextForgeClient, "health", return_value={"status": reported}
        ):
            health = auditor.get("/api/dashboard").json()["health"]
        assert health["gateway"] == expected
        assert ("verified" in health["detail"]) == (expected == "healthy")


def test_dashboard_connector_readiness_comes_from_the_background_probe(
    role_sessions: Any,
) -> None:
    calls: list[str] = []

    def probe(slug: str) -> dict[str, Any]:
        calls.append(slug)
        return {"reachable": slug.endswith("gitea"), "status": "ready", "detail": "probed"}

    viewer = role_sessions[ManagementRole.VIEWER]
    with patch.object(control_api, "_direct_connector_readiness", probe):
        first = viewer.get("/api/dashboard")
        assert first.status_code == 200
        deadline = time.monotonic() + 5
        while not calls and time.monotonic() < deadline:
            time.sleep(0.05)
        time.sleep(0.2)
        second = viewer.get("/api/dashboard").json()
    assert calls, "the dashboard never started a readiness probe"
    sources = {item["readiness"]["source"] for item in second["connectors"]}
    assert "probed" in sources
    states = {item["readiness"]["state"] for item in second["connectors"]}
    assert states <= {"healthy", "unavailable", "unknown"}


def test_dashboard_catalog_counts_reconcile_with_connector_routes(role_sessions: Any) -> None:
    viewer = role_sessions[ManagementRole.VIEWER]
    body = viewer.get("/api/dashboard").json()
    catalog = body["catalog"]
    assert catalog["tools"] == sum(catalog["byRisk"].values())
    assert 0 <= catalog["readOnly"] <= catalog["tools"]
    for connector in body["connectors"]:
        tools = connector["tools"]
        assert 0 <= tools["highRisk"] <= tools["total"]
        assert 0 <= tools["writing"] <= tools["total"]
    by_type: dict[str, int] = {}
    for connector in body["connectors"]:
        by_type[connector["connectorType"]] = connector["tools"]["total"]
    # Distinct connector types partition the catalog; shared types repeat counts.
    assert sum(by_type.values()) <= catalog["tools"]


def test_dashboard_bindings_match_the_connector_and_project_details(role_sessions: Any) -> None:
    viewer = role_sessions[ManagementRole.VIEWER]
    body = viewer.get("/api/dashboard").json()
    bindings = body["bindings"]
    assert bindings, "the catalog declares project connector bindings"
    projects = {(item["slug"], item["environment"]) for item in body["projects"]}
    connectors = {item["id"] for item in body["connectors"]}
    pairs = [(item["project"], item["connector"]) for item in bindings]
    assert len(pairs) == len(set(pairs)), "a project and connector are linked once"
    for item in bindings:
        assert item["connector"] in connectors
        assert item["environments"]
        assert all((item["project"], name) in projects for name in item["environments"])
        assert item["verification"] in {"verified", "external-input-required", "unverified"}
    # The overview and the connector record must never disagree about who uses it.
    for connector in sorted(connectors):
        detail = viewer.get(f"/api/connectors/{connector}").json()
        expected = {(row["project"], row["environment"]) for row in detail["bindings"]}
        reported = {
            (item["project"], name)
            for item in bindings
            if item["connector"] == connector
            for name in item["environments"]
        }
        assert reported == expected


def test_tool_list_names_its_system_and_filters_on_it(role_sessions: Any) -> None:
    viewer = role_sessions[ManagementRole.VIEWER]
    counts = {
        item["connectorType"]: item["tools"]["total"]
        for item in viewer.get("/api/dashboard").json()["connectors"]
    }
    page = viewer.get("/api/tools", params={"system": "gitea", "limit": 100}).json()
    assert page["rows"]
    assert {row["connectorType"] for row in page["rows"]} == {"gitea"}
    # The catalog's system filter and the overview count the same tools.
    assert page["page"]["total"] == counts["gitea"]
    assert viewer.get("/api/tools", params={"system": "absent"}).json()["page"]["total"] == 0
    scoped = viewer.get("/api/tools", params={"system": "gitea", "project": "mobilityops"})
    assert scoped.json()["page"]["total"] == 0
    assert viewer.get("/api/projects", params={"system": "gitea"}).status_code == 422
