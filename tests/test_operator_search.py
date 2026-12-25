from __future__ import annotations

from datetime import UTC, datetime, timedelta
from pathlib import Path
from uuid import uuid4

from services.control_api.persistence import create_engine_from_url, session_factory
from services.control_api.persistence.models import (
    AuditEventRow,
    ClientRow,
    EnvironmentRow,
    ProjectRow,
    WorkspaceRow,
)
from tests.test_wp230_rbac import ManagementRole, RoleSession

pytest_plugins = ("tests.test_wp230_rbac",)


def test_resource_search_matches_connector_slug(
    role_sessions: dict[ManagementRole, RoleSession],
) -> None:
    response = role_sessions[ManagementRole.VIEWER].get(
        "/api/connectors", params={"q": "knowledge-default"}
    )

    assert response.status_code == 200
    body = response.json()
    assert [row["id"] for row in body["rows"]] == ["knowledge-default"]


def test_project_scoped_connector_search_uses_bindings_and_environment(
    role_sessions: dict[ManagementRole, RoleSession],
) -> None:
    viewer = role_sessions[ManagementRole.VIEWER]
    response = viewer.get(
        "/api/connectors",
        params={
            "project": "ludarium",
            "environment": "prod",
            "q": "knowledge-default",
        },
    )

    assert response.status_code == 200
    rows = response.json()["rows"]
    assert len(rows) == 1
    assert rows[0]["id"] == "knowledge-default"
    assert rows[0]["project"] == "ludarium"
    assert rows[0]["environment"] == "prod"
    assert not any("url" in key.casefold() for key in rows[0])

    unbound_project = viewer.get(
        "/api/connectors",
        params={
            "project": "mobilityops",
            "environment": "prod",
            "q": "knowledge-default",
        },
    )
    assert unbound_project.status_code == 200
    assert unbound_project.json()["rows"] == []


def test_resource_search_matches_tool_canonical_name(
    role_sessions: dict[ManagementRole, RoleSession],
) -> None:
    response = role_sessions[ManagementRole.VIEWER].get(
        "/api/tools", params={"q": "unraid.container.inspect"}
    )

    assert response.status_code == 200
    body = response.json()
    assert [row["canonicalName"] for row in body["rows"]] == ["unraid.container.inspect"]


def test_project_scoped_tool_search_uses_bindings_and_capability_packs(
    role_sessions: dict[ManagementRole, RoleSession],
) -> None:
    viewer = role_sessions[ManagementRole.VIEWER]

    ludarium_tools = viewer.get(
        "/api/tools",
        params={"project": "ludarium", "limit": 100},
    )
    assert ludarium_tools.status_code == 200
    ludarium_body = ludarium_tools.json()
    ludarium_rows = ludarium_body["rows"]
    assert ludarium_body["page"]["total"] == len(ludarium_rows)
    ludarium_names = {row["canonicalName"] for row in ludarium_rows}
    assert "unraid.container.inspect" in ludarium_names
    assert "gitea.branch.delete" not in ludarium_names
    assert all(row["project"] == "ludarium" for row in ludarium_rows)
    assert all(row["environment"] == "prod" for row in ludarium_rows)

    unbound_connector = viewer.get(
        "/api/tools",
        params={
            "project": "mobilityops",
            "environment": "prod",
            "q": "unraid.container.inspect",
        },
    )
    assert unbound_connector.status_code == 200
    assert unbound_connector.json()["rows"] == []

    environment_without_server = viewer.get(
        "/api/tools",
        params={
            "project": "forgeflow",
            "environment": "dev",
            "q": "unraid.container.inspect",
        },
    )
    assert environment_without_server.status_code == 200
    assert environment_without_server.json()["rows"] == []


def test_audit_search_matches_trace_id_without_exposing_search_to_viewers(
    role_sessions: dict[ManagementRole, RoleSession], db_path: Path
) -> None:
    trace_id = f"operator-search-{uuid4()}"
    engine = create_engine_from_url(f"sqlite:///{db_path}")
    sessions = session_factory(engine)
    with sessions() as session, session.begin():
        workspace = session.query(WorkspaceRow).filter_by(slug="itworx").one()
        project = session.query(ProjectRow).filter_by(slug="ludarium").one()
        environment = (
            session.query(EnvironmentRow).filter_by(project_id=project.id, name="prod").one()
        )
        session.add(
            AuditEventRow(
                trace_id=trace_id,
                workspace_id=workspace.id,
                project_id=project.id,
                environment_id=environment.id,
                event_type="operator.search.fixture",
                tool_name="operator.search.fixture",
                policy_decision="must-not-be-a-search-field",
                outcome="success",
            )
        )
    engine.dispose()

    auditor = role_sessions[ManagementRole.AUDITOR]
    matching = auditor.get("/api/audit", params={"q": trace_id})
    assert matching.status_code == 200
    assert [row["traceId"] for row in matching.json()["rows"]] == [trace_id]
    row = matching.json()["rows"][0]
    assert row["tool"] == "operator.search.fixture"
    assert row["outcome"] == "success"
    assert row["client"] is None
    assert row["occurredAt"].endswith("+00:00") or "T" in row["occurredAt"]
    assert "capped" not in matching.json()["page"]

    excluded_field = auditor.get("/api/audit", params={"q": "must-not-be-a-search-field"})
    assert excluded_field.status_code == 200
    assert excluded_field.json()["rows"] == []

    denied = role_sessions[ManagementRole.VIEWER].get("/api/audit", params={"q": trace_id})
    assert denied.status_code == 403


def test_audit_search_filters_before_the_cap_and_treats_wildcards_literally(
    role_sessions: dict[ManagementRole, RoleSession], db_path: Path
) -> None:
    auditor = role_sessions[ManagementRole.AUDITOR]
    engine = create_engine_from_url(f"sqlite:///{db_path}")
    sessions = session_factory(engine)
    prefix = f"history-{uuid4()}"
    first_id = uuid4()
    start = datetime(2025, 1, 1, tzinfo=UTC)
    with sessions() as session, session.begin():
        project = session.query(ProjectRow).filter_by(slug="ludarium").one()
        client = ClientRow(
            id=uuid4(),
            workspace_id=project.workspace_id,
            issuer="https://issuer.example",
            subject=f"internal-{prefix}",
            record_metadata={"name": f"display-{prefix}", "note": f"excluded-{prefix}"},
        )
        session.add(client)
        session.flush()
        for index in range(1001):
            session.add(
                AuditEventRow(
                    id=first_id if not index else uuid4(),
                    occurred_at=start + timedelta(seconds=index),
                    workspace_id=project.workspace_id,
                    project_id=project.id,
                    client_id=client.id if not index else None,
                    event_type="audit.search",
                    trace_id=f"{prefix}-%_" if not index else f"{prefix}-new-{index}",
                    outcome="success",
                )
            )
    engine.dispose()
    for term in (f"{prefix}-%_", str(first_id), f"display-{prefix}"):
        result = auditor.get("/api/audit", params={"q": term.upper(), "project": "ludarium"}).json()
        assert [item["id"] for item in result["rows"]] == [str(first_id)]
        assert "capped" not in result["page"]
    for term in (f"internal-{prefix}", f"excluded-{prefix}"):
        assert auditor.get("/api/audit", params={"q": term}).json()["rows"] == []

    exactly = auditor.get("/api/audit", params={"q": f"{prefix}-new-"}).json()
    assert exactly["page"]["total"] == 1000
    assert "capped" not in exactly["page"]
    capped = auditor.get("/api/audit", params={"q": prefix, "limit": 1}).json()
    assert capped["page"]["total"] == 1000
    assert capped["page"]["capped"] is True
    assert capped["rows"][0]["traceId"] == f"{prefix}-new-1000"


def test_servers_list_virtual_server_identities_and_apply_project_environment_scope(
    role_sessions: dict[ManagementRole, RoleSession],
) -> None:
    viewer = role_sessions[ManagementRole.VIEWER]

    scoped = viewer.get(
        "/api/servers",
        params={"project": "forgeflow", "environment": "prod", "limit": 1},
    )
    assert scoped.status_code == 200
    scoped_body = scoped.json()
    assert scoped_body["page"]["total"] == 1
    assert scoped_body["rows"] == [
        {
            "id": "forgeflow-prod-readonly",
            "name": "forgeflow-prod-readonly",
            "status": "unknown",
            "summary": "Catalog registered; live runtime health has not been observed.",
            "project": "forgeflow",
            "environment": "prod",
            "risk": None,
            "canonicalName": None,
        }
    ]

    wrong_environment = viewer.get(
        "/api/servers", params={"project": "forgeflow", "environment": "dev"}
    )
    assert wrong_environment.status_code == 200
    assert wrong_environment.json()["page"]["total"] == 0
    assert wrong_environment.json()["rows"] == []

    wrong_project = viewer.get(
        "/api/servers",
        params={"project": "mobilityops", "environment": "prod", "q": "forgeflow-prod-readonly"},
    )
    assert wrong_project.status_code == 200
    assert wrong_project.json()["page"]["total"] == 0
    assert wrong_project.json()["rows"] == []
