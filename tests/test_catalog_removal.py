"""What leaves the catalog leaves the public surface, whatever else is wrong."""

from __future__ import annotations

import json
import shutil
from collections.abc import Iterator
from pathlib import Path
from typing import Any
from uuid import UUID, uuid4

import httpx
import pytest
from sqlalchemy import select

from services.control_api.contextforge import (
    ContextForgeClient,
    ContextForgeSettings,
    FakeContextForge,
)
from services.control_api.contextforge.models import GatewayTestResult
from services.control_api.persistence import (
    Base,
    SqlAlchemyAliasSource,
    create_engine_from_url,
    session_factory,
)
from services.control_api.persistence.models import (
    ClientBindingRow,
    ClientRow,
    EnvironmentRow,
    ProjectRow,
    VirtualServerRow,
    WorkspaceRow,
)
from services.runtime.state_sync import reconcile_runtime_state

ROOT = Path(__file__).resolve().parents[1]
ISSUER = "https://auth.itworx.test/application/o/itworx/"
CONFIGURED = "11111111-1111-4111-8111-111111111111"
PROVISIONED = UUID("22222222-2222-4222-8222-222222222222")
ADDON_SERVER = "ab" * 16


class _StableGateway(FakeContextForge):
    """Keeps the id of a tool or prompt across a refresh; the shared fake hands out new ones."""

    def _handle(self, request: httpx.Request) -> httpx.Response:
        known = {
            item["name"]: item["id"]
            for rows in (*self.tools.values(), *self.prompts.values())
            for item in rows
        }
        response = super()._handle(request)
        for rows in (*self.tools.values(), *self.prompts.values()):
            for item in rows:
                item["id"] = known.get(item["name"], item["id"])
        return response


class _Hub:
    def __init__(self, root: Path) -> None:
        shutil.copytree(ROOT / "catalog", root / "catalog")
        shutil.copytree(ROOT / "contracts", root / "contracts")
        self.catalog = root / "catalog"
        self.engine = create_engine_from_url("sqlite:///:memory:")
        Base.metadata.create_all(self.engine)
        self.sessions = session_factory(self.engine)
        self.fake = _StableGateway()
        self.tool_names: dict[str, str] = {}
        self.fake._gateway_tools = dict(self.fake._gateway_tools)
        self.client = ContextForgeClient(
            ContextForgeSettings(
                base_url="https://contextforge.test",
                auth_token_env="CTX_TOKEN",  # noqa: S106
            ),
            transport=self.fake.transport(),
            environ={"CTX_TOKEN": "fixture-token"},
        )

    def close(self) -> None:
        self.client.close()
        self.engine.dispose()

    def reconcile(self) -> UUID:
        return reconcile_runtime_state(self.client, self.sessions, self.catalog, ISSUER)

    def aliases(self, workspace: str = "itworx") -> dict[str, tuple[UUID, ...]]:
        """Route to the clients the router would admit there."""
        with self.sessions() as session:
            workspace_id = session.scalar(
                select(WorkspaceRow.id).where(WorkspaceRow.slug == workspace)
            )
            return {
                item.alias: tuple(binding.client_id for binding in item.bindings)
                for item in SqlAlchemyAliasSource(
                    session,
                    workspace_id=workspace_id,
                    gateway_base_url="http://contextforge-control:4444/mcp",
                ).aliases()
            }

    def published_tools(self, server_name: str) -> set[str]:
        server = next(row for row in self.fake.servers.values() if row["name"] == server_name)
        # Remembered, because a published tool may have disappeared from its gateway since.
        self.tool_names |= {
            tool["id"]: tool["name"] for tools in self.fake.tools.values() for tool in tools
        }
        return {self.tool_names[item] for item in server["associated_tool_ids"]}

    def remove_tool(self, canonical_name: str) -> None:
        """Retire one tool the way a catalog change does: manifest, packs and allowlists."""
        (self.catalog / "tools" / f"{canonical_name.replace('.', '-')}.yaml").unlink()
        for path in [
            *(self.catalog / "projects").glob("*.yaml"),
            *(self.catalog / "capability-packs").glob("*.yaml"),
        ]:
            document = json.loads(path.read_text(encoding="utf-8"))
            path.write_text(json.dumps(_without(document, canonical_name)), encoding="utf-8")


def _without(value: Any, name: str) -> Any:
    if isinstance(value, dict):
        return {key: _without(item, name) for key, item in value.items()}
    if isinstance(value, list):
        return [_without(item, name) for item in value if item != name]
    return value


def _bind(monkeypatch: pytest.MonkeyPatch, *projects: str) -> None:
    monkeypatch.setenv(
        "MCP_CLIENT_BINDINGS_JSON",
        json.dumps(
            [
                {
                    "clientId": CONFIGURED,
                    "subject": "svc-configured",
                    "project": project,
                    "environment": "prod",
                    "enabled": True,
                }
                for project in projects
            ]
        ),
    )


@pytest.fixture
def hub(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Iterator[_Hub]:
    _bind(monkeypatch, "ludarium")
    value = _Hub(tmp_path)
    yield value
    value.close()


def _provisioned_client(hub: _Hub, server_slug: str) -> UUID:
    """A client an operator onboarded: its bindings survive every reconciliation."""
    with hub.sessions() as session, session.begin():
        server = session.scalars(
            select(VirtualServerRow).where(VirtualServerRow.slug == server_slug)
        ).one()
        if session.get(ClientRow, PROVISIONED) is None:
            session.add(
                ClientRow(
                    id=PROVISIONED,
                    workspace_id=server.workspace_id,
                    subject="svc-provisioned",
                    issuer=ISSUER,
                    status="active",
                    record_metadata={"managedBy": "runtime-onboarding"},
                )
            )
            session.flush()
        binding = ClientBindingRow(
            workspace_id=server.workspace_id,
            project_id=server.project_id,
            client_id=PROVISIONED,
            virtual_server_id=server.id,
            enabled=True,
        )
        session.add(binding)
        session.flush()
        return binding.id


def test_a_project_removed_from_the_catalog_stops_serving(
    hub: _Hub, monkeypatch: pytest.MonkeyPatch
) -> None:
    hub.reconcile()
    removed_binding = _provisioned_client(hub, "ludarium-prod-readonly")
    kept_binding = _provisioned_client(hub, "geointel-prod-readonly")
    before = hub.aliases()
    assert set(before["/mcp/ludarium/prod"]) == {UUID(CONFIGURED), PROVISIONED}

    (hub.catalog / "projects" / "ludarium.yaml").unlink()
    _bind(monkeypatch)
    hub.reconcile()

    after = hub.aliases()
    assert "/mcp/ludarium/prod" not in after
    assert set(before) - set(after) == {"/mcp/ludarium/prod"}
    with hub.sessions() as session:
        server = session.scalars(
            select(VirtualServerRow).where(VirtualServerRow.slug == "ludarium-prod-readonly")
        ).one()
        assert (server.enabled, server.health_state) == (False, "disabled")
        assert session.get(ClientBindingRow, removed_binding).enabled is False
        assert session.get(ClientBindingRow, kept_binding).enabled is True

    # Bringing the project back restores what was provisioned for it.
    shutil.copy(ROOT / "catalog" / "projects" / "ludarium.yaml", hub.catalog / "projects")
    hub.reconcile()
    assert hub.aliases()["/mcp/ludarium/prod"] == (PROVISIONED,)


def test_a_leftover_client_binding_does_not_keep_a_removed_project_alive(hub: _Hub) -> None:
    hub.reconcile()
    before = hub.aliases()
    assert before["/mcp/ludarium/prod"] == (UUID(CONFIGURED),)

    # The environment still binds the client to ludarium.
    (hub.catalog / "projects" / "ludarium.yaml").unlink()
    hub.reconcile()

    assert set(before) - set(hub.aliases()) == {"/mcp/ludarium/prod"}
    with hub.sessions() as session:
        assert session.get(ClientRow, UUID(CONFIGURED)).status == "disabled"


@pytest.mark.parametrize("workspace", ["itworx", "itworx-hermes"])
def test_the_hermes_addon_keeps_its_server(hub: _Hub, workspace: str) -> None:
    """Hermes comes from an add-on outside the catalog, in either workspace."""
    hub.reconcile()
    with hub.sessions() as session, session.begin():
        workspace_id = session.scalar(select(WorkspaceRow.id).where(WorkspaceRow.slug == workspace))
        if workspace_id is None:
            workspace_id = uuid4()
            session.add(
                WorkspaceRow(id=workspace_id, slug=workspace, name=workspace, status="active")
            )
            session.flush()
        project = ProjectRow(id=uuid4(), workspace_id=workspace_id, slug="hermes", name="Hermes")
        session.add(project)
        session.flush()
        environment = EnvironmentRow(
            id=uuid4(),
            workspace_id=workspace_id,
            project_id=project.id,
            name="prod",
            classification="internal",
        )
        session.add(environment)
        session.flush()
        server = VirtualServerRow(
            id=uuid4(),
            workspace_id=workspace_id,
            project_id=project.id,
            environment_id=environment.id,
            slug="hermes-prod",
            desired_hash="0" * 64,
            enabled=True,
            health_state="healthy",
            gateway_external_id=ADDON_SERVER,
            record_metadata={"toolAllowPatterns": ["hermes.task.*"]},
        )
        session.add(server)
        session.flush()
        server_id = server.id

    (hub.catalog / "projects" / "geointel.yaml").unlink()
    hub.reconcile()

    with hub.sessions() as session:
        kept = session.get(VirtualServerRow, server_id)
        assert (kept.enabled, kept.health_state) == (True, "healthy")
        assert kept.gateway_external_id == ADDON_SERVER
    assert "/mcp/hermes/prod" in hub.aliases(workspace)
    assert "/mcp/geointel/prod" not in hub.aliases()


def test_an_empty_catalog_does_not_switch_everything_off(
    hub: _Hub, monkeypatch: pytest.MonkeyPatch
) -> None:
    hub.reconcile()
    before = hub.aliases()
    _bind(monkeypatch)
    for path in (hub.catalog / "projects").glob("*.yaml"):
        path.unlink()
    with pytest.raises(ValueError, match="catalog"):
        hub.reconcile()
    assert hub.aliases() == before


def _break_parity(hub: _Hub, name: str = "itworx-stitch") -> None:
    hub.fake._gateway_tools[name] = hub.fake._gateway_tools[name][:-1]
    for gateway_id, gateway in hub.fake.gateways.items():
        if gateway["name"] == name:
            hub.fake.tools[gateway_id].pop()


def test_removals_apply_while_another_connector_fails_parity(hub: _Hub) -> None:
    hub.reconcile()
    before = hub.aliases()
    server = "geointel-prod-readonly"
    tools = hub.published_tools(server)

    hub.remove_tool("unraid.container.logs")
    # Checked before the unraid connector, so the cycle stops before it gets there.
    _break_parity(hub, "itworx-knowledge")
    for _ in range(2):
        with pytest.raises(ValueError, match="itworx-knowledge tool inventory parity failed"):
            hub.reconcile()

    assert hub.published_tools(server) == tools - {"unraid.container.logs"}
    assert hub.aliases() == before


def test_a_removal_applies_while_its_own_connector_still_offers_the_tool(hub: _Hub) -> None:
    hub.reconcile()
    server = "geointel-prod-readonly"
    hub.remove_tool("unraid.container.logs")
    with pytest.raises(ValueError, match="itworx-unraid tool inventory parity failed"):
        hub.reconcile()
    assert "unraid.container.logs" not in hub.published_tools(server)


def test_removals_apply_while_a_connector_is_offline(
    hub: _Hub, monkeypatch: pytest.MonkeyPatch
) -> None:
    hub.reconcile()
    server = "geointel-prod-readonly"
    hub.remove_tool("unraid.container.logs")
    monkeypatch.setattr(
        hub.client,
        "test_gateway",
        lambda handle: GatewayTestResult(reachable=False, status="offline", detail="down"),
    )
    with pytest.raises(ValueError, match="failed connector preflight"):
        hub.reconcile()
    assert "unraid.container.logs" not in hub.published_tools(server)


def test_a_narrowed_allowlist_applies_and_an_addition_waits(hub: _Hub) -> None:
    hub.reconcile()
    server = "geointel-prod-readonly"
    tools = hub.published_tools(server)
    assert "unraid.container.logs" in tools
    path = hub.catalog / "projects" / "geointel.yaml"
    text = path.read_text(encoding="utf-8")
    path.write_text(
        text.replace('"unraid.container.logs"', '"stitch.project.list"'), encoding="utf-8"
    )
    _break_parity(hub)
    with pytest.raises(ValueError, match="parity failed"):
        hub.reconcile()
    assert hub.published_tools(server) == tools - {"unraid.container.logs"}


def test_a_failed_cycle_without_removals_writes_no_server(hub: _Hub) -> None:
    hub.reconcile()
    _break_parity(hub)
    hub.fake.requests.clear()
    with pytest.raises(ValueError, match="parity failed"):
        hub.reconcile()
    assert not [
        path for method, path, _ in hub.fake.requests if method == "PUT" and "/servers/" in path
    ]
