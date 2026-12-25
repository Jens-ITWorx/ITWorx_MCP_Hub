from __future__ import annotations

from copy import deepcopy
from pathlib import Path
from typing import Any
from uuid import uuid4

import pytest
from sqlalchemy import select

from services.control_api.catalog import CatalogLoader
from services.control_api.contextforge import (
    ContextForgeClient,
    ContextForgeSettings,
    FakeContextForge,
)
from services.control_api.contextforge.models import GatewayDesiredState
from services.control_api.persistence import Base, create_engine_from_url, session_factory
from services.control_api.persistence.models import (
    EnvironmentRow,
    ProjectRow,
    VirtualServerRow,
    WorkspaceRow,
)
from services.runtime import project_reconcile
from services.runtime.project_reconcile import ProjectReconcileError, apply_project, preview_project
from services.runtime.state_sync import PASSTHROUGH_HEADERS, reconcile_runtime_state

ROOT = Path(__file__).resolve().parents[1]


@pytest.fixture(scope="module")
def catalog_report() -> Any:
    report = CatalogLoader(ROOT / "catalog").load()
    assert report.valid
    return report


@pytest.fixture
def setup(catalog_report: Any, monkeypatch: pytest.MonkeyPatch) -> Any:
    report = deepcopy(catalog_report)
    project = next(
        item.payload
        for item in report.documents
        if item.kind == "Project" and item.slug == "server-ops"
    )
    spec = project["spec"]
    second = deepcopy(spec["virtualServers"][0])
    second.update(slug="server-ops-test", environment="test", endpointAlias="/mcp/server-ops/test")
    spec["virtualServers"].append(second)
    spec["environments"]["test"] = {"classification": "internal"}
    spec["connectorBindings"][0]["environments"].append("test")
    monkeypatch.setattr(project_reconcile.CatalogLoader, "load", lambda _: report)
    engine = create_engine_from_url("sqlite:///:memory:")
    Base.metadata.create_all(engine)
    sessions = session_factory(engine)
    fake = FakeContextForge()
    client = ContextForgeClient(
        ContextForgeSettings(
            base_url="https://contextforge.test",
            auth_token_env="CTX_TOKEN",  # noqa: S106
        ),
        transport=fake.transport(),
        environ={"CTX_TOKEN": "fixture-token"},
    )
    handle = client.ensure_gateway(
        GatewayDesiredState(
            slug="itworx-appops",
            url="http://connector-appops:8080/mcp",
            passthrough_headers=PASSTHROUGH_HEADERS,
        )
    )
    schemas = {
        item.payload["spec"]["canonicalName"]: item.payload["spec"]["inputSchema"]
        for item in report.documents
        if item.kind == "ToolManifest" and item.payload["spec"].get("connectorType") == "appops"
    }
    for tool in fake.tools[handle.external_id]:
        tool["inputSchema"] = deepcopy(schemas[tool["name"]])
        tool["customName"] = tool["name"]
    workspace = uuid4()
    project_id = uuid4()
    with sessions() as session, session.begin():
        session.add(WorkspaceRow(id=workspace, slug="itworx", name="Test"))
        session.flush()
        session.add(
            ProjectRow(
                id=project_id, workspace_id=workspace, slug="server-ops", name="Server Operations"
            )
        )
        session.flush()
        for name in ("prod", "test"):
            env_id, server_id = uuid4(), uuid4()
            session.add(
                EnvironmentRow(
                    id=env_id,
                    workspace_id=workspace,
                    project_id=project_id,
                    name=name,
                    classification="internal",
                )
            )
            session.flush()
            session.add(
                VirtualServerRow(
                    id=server_id,
                    workspace_id=workspace,
                    project_id=project_id,
                    environment_id=env_id,
                    slug=f"server-ops-{name}",
                    enabled=True,
                    gateway_external_id=server_id.hex,
                    desired_hash="a" * 64,
                )
            )
            fake.servers[server_id.hex] = {
                "id": server_id.hex,
                "name": f"server-ops-{name}",
                "associated_tool_ids": [],
                "associated_prompt_ids": [],
                "enabled": True,
                "visibility": "public",
            }
    foreign_id = uuid4().hex
    with sessions() as session, session.begin():
        foreign_project, foreign_env = uuid4(), uuid4()
        session.add(
            ProjectRow(id=foreign_project, workspace_id=workspace, slug="foreign", name="Foreign")
        )
        session.flush()
        session.add(
            EnvironmentRow(
                id=foreign_env,
                workspace_id=workspace,
                project_id=foreign_project,
                name="prod",
                classification="internal",
            )
        )
        session.flush()
        from uuid import UUID

        session.add(
            VirtualServerRow(
                id=UUID(foreign_id),
                workspace_id=workspace,
                project_id=foreign_project,
                environment_id=foreign_env,
                slug="foreign-prod",
                enabled=True,
                gateway_external_id=foreign_id,
                desired_hash="b" * 64,
                health_state="degraded",
            )
        )
    fake.servers[foreign_id] = {
        "id": foreign_id,
        "name": "foreign-prod",
        "associated_tool_ids": ["foreign-tool"],
        "associated_prompt_ids": [],
        "enabled": True,
        "visibility": "public",
    }
    fake.requests.clear()
    yield client, sessions, fake, report, handle, project_id, foreign_id
    client.close()
    engine.dispose()


def mutations(fake: FakeContextForge) -> list[Any]:
    return [item for item in fake.requests if item[0] not in {"GET", "HEAD"}]


def test_preview_read_only_apply_scoped_readback_and_idempotent_retry(setup: Any) -> None:
    client, sessions, fake, _, _, _, foreign_id = setup
    original = deepcopy(fake.servers[foreign_id])
    preview = preview_project(client, sessions, ROOT / "catalog", "server-ops")
    assert preview["valid"], preview
    assert len(preview["changes"]) == 2
    assert all(isinstance(change, str) for change in preview["changes"])
    assert not mutations(fake)
    result = apply_project(client, sessions, ROOT / "catalog", "server-ops", preview["planHash"])
    assert result["appliedCount"] == 2
    assert fake.servers[foreign_id] == original
    with sessions() as session:
        foreign = session.query(VirtualServerRow).filter_by(slug="foreign-prod").one()
        assert foreign.health_state == "degraded"
        assert foreign.desired_hash == "b" * 64
        assert foreign.gateway_external_id == foreign_id
    first_mutations = mutations(fake)
    assert len(first_mutations) == 2
    assert all(
        method == "PUT" and path.startswith("/servers/") for method, path, _ in first_mutations
    )
    again = apply_project(client, sessions, ROOT / "catalog", "server-ops", preview["planHash"])
    assert again["idempotent"] is True
    assert mutations(fake) == first_mutations


@pytest.mark.parametrize("drift", ["route", "tool_id", "catalog"])
def test_stale_plan_is_rejected_before_any_mutation(setup: Any, drift: str) -> None:
    client, sessions, fake, report, handle, _, _ = setup
    preview = preview_project(client, sessions, ROOT / "catalog", "server-ops")
    assert preview["valid"], preview
    if drift == "route":
        next(item for item in fake.servers.values() if item["name"] == "server-ops-prod")[
            "visibility"
        ] = "private"
    elif drift == "tool_id":
        fake.tools[handle.external_id][0]["id"] = uuid4().hex
    else:
        next(
            item.payload
            for item in report.documents
            if item.kind == "Project" and item.slug == "server-ops"
        )["spec"]["description"] += " changed"
    with pytest.raises(ProjectReconcileError) as error:
        apply_project(client, sessions, ROOT / "catalog", "server-ops", preview["planHash"])
    assert error.value.code == "stale_plan"
    assert not mutations(fake)


@pytest.mark.parametrize("project", ["unknown", "../server-ops", "server-ops/prod"])
def test_invalid_or_unknown_scope_never_mutates(setup: Any, project: str) -> None:
    client, sessions, fake, *_ = setup
    result = preview_project(client, sessions, ROOT / "catalog", project)
    assert result["valid"] is False
    assert result["planHash"] is None
    assert not mutations(fake)


def test_disabled_project_blocked(setup: Any) -> None:
    client, sessions, fake, _, _, project_id, _ = setup
    with sessions() as session, session.begin():
        session.get(ProjectRow, project_id).status = "disabled"
    assert preview_project(client, sessions, ROOT / "catalog", "server-ops")["errors"] == [
        "disabled_project"
    ]
    assert not mutations(fake)


def test_server_that_left_the_catalog_blocks_only_while_it_is_enabled(setup: Any) -> None:
    client, sessions, _, _, _, project_id, _ = setup
    with sessions() as session, session.begin():
        served = session.scalars(
            select(VirtualServerRow).where(VirtualServerRow.project_id == project_id)
        ).first()
        leftover = VirtualServerRow(
            id=uuid4(),
            workspace_id=served.workspace_id,
            project_id=project_id,
            environment_id=served.environment_id,
            slug="server-ops-old",
            enabled=True,
            gateway_external_id=uuid4().hex,
            desired_hash="a" * 64,
        )
        session.add(leftover)
        leftover_id = leftover.id
    result = preview_project(client, sessions, ROOT / "catalog", "server-ops")
    assert result["errors"] == ["unregistered_route"]
    with sessions() as session, session.begin():
        session.get(VirtualServerRow, leftover_id).enabled = False
    result = preview_project(client, sessions, ROOT / "catalog", "server-ops")
    assert result["errors"] == []


def test_a_connector_without_a_gateway_blocks_the_project(setup: Any) -> None:
    client, sessions, fake, report, *_ = setup
    project = next(
        item.payload
        for item in report.documents
        if item.kind == "Project" and item.slug == "server-ops"
    )
    project["spec"]["connectorBindings"].append(
        {"ref": "database-metadata-default", "environments": ["prod"], "verification": "verified"}
    )
    result = preview_project(client, sessions, ROOT / "catalog", "server-ops")
    assert result["errors"] == ["disabled_connector"]
    assert not mutations(fake)


def test_missing_external_registration_is_not_created(setup: Any) -> None:
    client, sessions, fake, *_ = setup
    key = next(key for key, value in fake.servers.items() if value["name"] == "server-ops-prod")
    del fake.servers[key]
    result = preview_project(client, sessions, ROOT / "catalog", "server-ops")
    assert result["errors"] == ["unregistered_route"]
    assert not mutations(fake)


def test_ambiguous_gateway_registration_fails_closed(setup: Any) -> None:
    client, sessions, fake, _, handle, *_ = setup
    duplicate = deepcopy(fake.gateways[handle.external_id])
    duplicate["id"] = uuid4().hex
    fake.gateways[duplicate["id"]] = duplicate
    assert preview_project(client, sessions, ROOT / "catalog", "server-ops")["valid"] is False
    assert not mutations(fake)


def test_external_readback_failure_does_not_mark_database_healthy(
    setup: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    client, sessions, fake, *_ = setup
    preview = preview_project(client, sessions, ROOT / "catalog", "server-ops")
    monkeypatch.setattr(
        client,
        "update_registered_virtual_server",
        lambda desired, expected, *, before_write=None: None,
    )
    with pytest.raises(ProjectReconcileError) as failure:
        apply_project(client, sessions, ROOT / "catalog", "server-ops", preview["planHash"])
    assert failure.value.code == "readback_failed"
    with sessions() as session:
        assert all(item.health_state != "healthy" for item in session.query(VirtualServerRow).all())


@pytest.mark.parametrize("drift", ["foreign_tool", "schema", "collision", "disabled_gateway"])
def test_inventory_or_identity_drift_cannot_be_repaired_by_scoped_apply(
    setup: Any, drift: str
) -> None:
    client, sessions, fake, _, handle, _, _ = setup
    if drift == "foreign_tool":
        fake.tools[handle.external_id][0]["name"] = "Authorization: private-canary"
        fake.tools[handle.external_id][0]["originalName"] = "Authorization: private-canary"
    elif drift == "schema":
        fake.tools[handle.external_id][0]["inputSchema"] = {"type": "string"}
    elif drift == "collision":
        current = next(item for item in fake.servers.values() if item["name"] == "server-ops-prod")
        current["id"] = uuid4().hex
    else:
        fake.gateways[handle.external_id]["enabled"] = False
    result = preview_project(client, sessions, ROOT / "catalog", "server-ops")
    assert result["valid"] is False
    assert "private-canary" not in str(result)
    assert not mutations(fake)


def test_partial_external_failure_can_resume_from_a_fresh_preview(
    setup: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    client, sessions, fake, _, _, _, foreign_id = setup
    original = deepcopy(fake.servers[foreign_id])
    preview = preview_project(client, sessions, ROOT / "catalog", "server-ops")
    update = client.update_registered_virtual_server
    calls = 0

    def fail_second(desired: Any, expected: Any, *, before_write: Any = None) -> Any:
        nonlocal calls
        calls += 1
        if calls == 2:
            from services.control_api.contextforge.errors import ContextForgeError

            raise ContextForgeError("gateway_unavailable", "private-canary")
        return update(desired, expected, before_write=before_write)

    monkeypatch.setattr(client, "update_registered_virtual_server", fail_second)
    with pytest.raises(ProjectReconcileError) as failure:
        apply_project(client, sessions, ROOT / "catalog", "server-ops", preview["planHash"])
    assert failure.value.code == "partial_apply"
    assert len(mutations(fake)) == 1
    monkeypatch.setattr(client, "update_registered_virtual_server", update)
    refreshed = preview_project(client, sessions, ROOT / "catalog", "server-ops")
    assert refreshed["planHash"] != preview["planHash"]
    result = apply_project(client, sessions, ROOT / "catalog", "server-ops", refreshed["planHash"])
    assert result["appliedCount"] == 1
    assert len(mutations(fake)) == 2
    assert fake.servers[foreign_id] == original


@pytest.mark.parametrize("race", ["before_adapter_read", "after_adapter_read"])
def test_replaced_same_name_route_never_receives_a_foreign_put(
    setup: Any, monkeypatch: pytest.MonkeyPatch, race: str
) -> None:
    client, sessions, fake, *_ = setup
    preview = preview_project(client, sessions, ROOT / "catalog", "server-ops")
    old_id = next(key for key, value in fake.servers.items() if value["name"] == "server-ops-prod")
    replacement_id = uuid4().hex
    replacement = deepcopy(fake.servers[old_id])
    replacement["id"] = replacement_id
    replacement["associated_tool_ids"] = ["foreign-owner-tool"]
    replaced = False

    def replace() -> None:
        nonlocal replaced
        del fake.servers[old_id]
        fake.servers[replacement_id] = deepcopy(replacement)
        replaced = True

    if race == "before_adapter_read":
        update = client.update_registered_virtual_server

        def update_after_replacement(
            desired: Any, expected: Any, *, before_write: Any = None
        ) -> Any:
            replace()
            return update(desired, expected, before_write=before_write)

        monkeypatch.setattr(client, "update_registered_virtual_server", update_after_replacement)
    else:
        request = client._request

        def request_after_replacement(method: str, path: str, **kwargs: Any) -> Any:
            if method == "PUT" and not replaced:
                replace()
            return request(method, path, **kwargs)

        monkeypatch.setattr(client, "_request", request_after_replacement)
    with pytest.raises(ProjectReconcileError):
        apply_project(client, sessions, ROOT / "catalog", "server-ops", preview["planHash"])
    assert replaced
    assert fake.servers[replacement_id] == replacement
    writes = mutations(fake)
    assert all(method == "PUT" and path == f"/servers/{old_id}" for method, path, _ in writes)
    assert len(writes) == (0 if race == "before_adapter_read" else 1)


def test_all_project_previews_after_normal_bootstrap_require_complete_schema_evidence(
    catalog_report: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("MCP_CLIENT_BINDINGS_JSON", "[]")
    monkeypatch.setattr(CatalogLoader, "load", lambda _: catalog_report)
    engine = create_engine_from_url("sqlite:///:memory:")
    Base.metadata.create_all(engine)
    sessions = session_factory(engine)
    fake = FakeContextForge()
    client = ContextForgeClient(
        ContextForgeSettings(
            base_url="https://contextforge.test",
            auth_token_env="CTX_TOKEN",  # noqa: S106
        ),
        transport=fake.transport(),
        environ={"CTX_TOKEN": "fixture-token"},
    )
    try:
        reconcile_runtime_state(client, sessions, ROOT / "catalog", "https://issuer.test")
        assert preview_project(client, sessions, ROOT / "catalog", "devrunbook")["errors"] == [
            "schema_parity_failed"
        ]
        schemas = {
            item.payload["spec"].get(
                "connectorToolName", item.payload["spec"]["canonicalName"]
            ): item.payload["spec"]["inputSchema"]
            for item in catalog_report.documents
            if item.kind == "ToolManifest"
        }
        for tools in fake.tools.values():
            for tool in tools:
                tool["inputSchema"] = deepcopy(schemas[tool.get("originalName", tool["name"])])
        fake.requests.clear()
        results = {
            item.slug: preview_project(client, sessions, ROOT / "catalog", item.slug)
            for item in catalog_report.documents
            if item.kind == "Project"
        }
        assert {name for name, result in results.items() if result["valid"]} == {
            "devrunbook",
            "forgeflow",
            "general-infrastructure",
            "geointel",
            "gitea-all",
            "gitea-analysis",
            "gitea-loop",
            "ludarium",
            "mobilityops",
            "server-ops",
            "stitch-design",
            "vacatureradar",
        }
        assert results["knowledge-hub"]["errors"] == ["unknown_project"]
        assert results["rombuilder"]["errors"] == ["activation_unavailable"]
        assert not mutations(fake)
    finally:
        client.close()
        engine.dispose()
