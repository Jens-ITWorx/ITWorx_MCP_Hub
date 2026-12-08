from __future__ import annotations

import json
import traceback
from collections.abc import Callable
from copy import deepcopy
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any
from uuid import uuid4

import httpx
import pytest
from sqlalchemy import select

from packages.hub_clients import ClientKind
from packages.hub_runtime.rombuilder_activation import (
    ActivationCheckpoint,
    ActivationReceiptError,
    VerifiedActivation,
)
from services.control_api.catalog import CatalogLoader
from services.control_api.contextforge import (
    ContextForgeClient,
    ContextForgeSettings,
    FakeContextForge,
)
from services.control_api.contextforge.client import (
    ROMBUILDER_PRODUCTION_SERVER_ID,
    ROMBUILDER_PRODUCTION_SERVER_NAME,
)
from services.control_api.contextforge.errors import ContextForgeError
from services.control_api.contextforge.models import GatewayDesiredState, VirtualServerDesiredState
from services.control_api.persistence import Base, create_engine_from_url, session_factory
from services.control_api.persistence.machine_client import provision_machine_client
from services.control_api.persistence.models import (
    ClientBindingRow,
    ClientRow,
    EnvironmentRow,
    ProjectRow,
    VirtualServerRow,
)
from services.runtime import project_reconcile, state_sync
from services.runtime.client_service import PersistentClientService
from services.runtime.common import deterministic_id
from services.runtime.project_reconcile import ProjectReconcileError, apply_project, preview_project
from services.runtime.rombuilder_activation_runtime import ManagedActivationPreview

ROOT = Path(__file__).resolve().parents[1]


class _StatefulFakeContextForge(FakeContextForge):
    def __init__(self) -> None:
        super().__init__()
        self.server_list_reads = 0
        self.before_server_list_read: Callable[[int], None] | None = None

    def _handle(self, request: httpx.Request) -> httpx.Response:
        path = request.url.path[3:] if request.url.path.startswith("/v1/") else request.url.path
        if request.method == "GET" and path == "/servers":
            self.server_list_reads += 1
            if self.before_server_list_read is not None:
                self.before_server_list_read(self.server_list_reads)
        parts = request.url.path.strip("/").split("/")
        if (
            request.method == "POST"
            and len(parts) == 3
            and parts[0] == "servers"
            and parts[2] == "state"
        ):
            self.requests.append(
                (
                    request.method,
                    request.url.path,
                    {
                        key: "<redacted>" if key.lower() == "authorization" else value
                        for key, value in request.headers.items()
                    },
                )
            )
            server = self.servers.get(parts[1])
            if server is None:
                return self._response(request, 404, {"error": "not_found"})
            activate = request.url.params.get("activate")
            if activate not in {"true", "false"}:
                return self._response(request, 400, {"error": "invalid_state"})
            server["enabled"] = activate == "true"
            return self._response(request, 200, deepcopy(server))
        return super()._handle(request)


class _Guard:
    def __init__(self, activation: VerifiedActivation, *, deny_at: int | None = None) -> None:
        self.activation = activation
        self.deny_at = deny_at
        self.calls = 0

    def require_active(self) -> VerifiedActivation:
        self.calls += 1
        if self.deny_at is not None and self.calls >= self.deny_at:
            raise ActivationReceiptError("activation_receipt_revoked")
        return self.activation


def _preview() -> ManagedActivationPreview:
    verified = VerifiedActivation(
        ActivationCheckpoint(1, "a" * 32, "b" * 64),
        "active",
        datetime.now(UTC) + timedelta(minutes=10),
    )
    return ManagedActivationPreview(verified, "c" * 64, "d" * 64)


def _new_database() -> tuple[Any, Any]:
    engine = create_engine_from_url("sqlite:///:memory:")
    Base.metadata.create_all(engine)
    return engine, session_factory(engine)


def _client_and_rombuilder_route(
    sessions: Any,
) -> tuple[ContextForgeClient, _StatefulFakeContextForge]:
    report = CatalogLoader(ROOT / "catalog").load()
    assert report.valid
    tool_specs = {
        item.payload["spec"].get(
            "connectorToolName", item.payload["spec"]["canonicalName"]
        ): item.payload["spec"]
        for item in report.documents
        if item.kind == "ToolManifest" and item.payload["spec"].get("connectorType") == "rombuilder"
    }
    fake = _StatefulFakeContextForge()
    fake._gateway_tools = dict(fake._gateway_tools)
    fake._gateway_tools["itworx-rombuilder"] = tuple(tool_specs)
    fake._gateway_prompts = dict(fake._gateway_prompts)
    fake._gateway_prompts["itworx-rombuilder"] = ("rombuilder-authoring-loop",)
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
            slug="itworx-rombuilder",
            url="http://connector-rombuilder:8080/mcp",
            passthrough_headers=state_sync.PASSTHROUGH_HEADERS,
        )
    )
    for tool in fake.tools[handle.external_id]:
        spec = tool_specs[tool["name"]]
        tool["originalName"] = tool["name"]
        tool["customName"] = tool["name"]
        tool["inputSchema"] = deepcopy(spec["inputSchema"])
    server_id = deterministic_id("virtual-server", "rombuilder/prod")
    with sessions() as session, session.begin():
        row = session.get(VirtualServerRow, server_id)
        assert row is not None and row.slug == ROMBUILDER_PRODUCTION_SERVER_NAME
        row.gateway_external_id = server_id.hex
    fake.servers[server_id.hex] = {
        "id": server_id.hex,
        "name": ROMBUILDER_PRODUCTION_SERVER_NAME,
        "associated_tool_ids": [],
        "associated_prompt_ids": [],
        "enabled": True,
        "visibility": "public",
    }
    fake.requests.clear()
    return client, fake


def _seed_rombuilder_database(monkeypatch: pytest.MonkeyPatch) -> tuple[Any, Any]:
    monkeypatch.setenv("MCP_CLIENT_BINDINGS_JSON", "[]")
    monkeypatch.setattr(state_sync, "APP_ENV", "production")
    monkeypatch.setattr(state_sync, "ROMBUILDER_CONNECTOR_ENABLED", False)
    monkeypatch.setattr(project_reconcile, "APP_ENV", "production")
    engine, sessions = _new_database()
    with sessions() as session, session.begin():
        state_sync.sync_runtime_state(
            session,
            ROOT / "catalog",
            "https://issuer.test",
            rombuilder_activation=_preview().verified,
        )
    project_reconcile._SUCCEEDED.clear()
    return engine, sessions


def _mutations(fake: FakeContextForge) -> list[tuple[str, str, dict[str, str]]]:
    return [request for request in fake.requests if request[0] not in {"GET", "HEAD"}]


def _production_server_desired() -> VirtualServerDesiredState:
    return VirtualServerDesiredState(
        external_id=ROMBUILDER_PRODUCTION_SERVER_ID,
        name=ROMBUILDER_PRODUCTION_SERVER_NAME,
        description="ITWorx managed ROMbuilder production MCP server",
        associated_tool_ids=("expected-tool",),
        associated_prompt_ids=("expected-prompt",),
        visibility="public",
    )


def _production_server_client(
    fake: _StatefulFakeContextForge,
) -> ContextForgeClient:
    return ContextForgeClient(
        ContextForgeSettings(
            base_url="https://contextforge.test",
            auth_token_env="CTX_TOKEN",  # noqa: S106
        ),
        transport=fake.transport(),
        environ={"CTX_TOKEN": "fixture-token"},
    )


def test_rombuilder_publication_rechecks_guard_after_confirmation_read() -> None:
    fake = _StatefulFakeContextForge()
    client = _production_server_client(fake)
    server_id = ROMBUILDER_PRODUCTION_SERVER_ID.hex
    fake.servers[server_id] = {
        "id": server_id,
        "name": ROMBUILDER_PRODUCTION_SERVER_NAME,
        "associated_tool_ids": ["old-tool"],
        "associated_prompt_ids": ["old-prompt"],
        "enabled": True,
        "visibility": "public",
    }
    revoked = False

    def revoke_during_confirmation(read_number: int) -> None:
        nonlocal revoked
        if read_number == 2:
            revoked = True

    fake.before_server_list_read = revoke_during_confirmation

    def require_active() -> None:
        if revoked:
            raise ContextForgeError("activation_unavailable", "Activation is no longer active.")

    try:
        with pytest.raises(ContextForgeError) as error:
            client.publish_rombuilder_production_server(
                _production_server_desired(), before_write=require_active
            )
        assert error.value.code == "activation_unavailable"
        assert fake.server_list_reads == 2
        assert _mutations(fake) == []
        assert fake.servers[server_id]["associated_tool_ids"] == ["old-tool"]
    finally:
        client.close()


def test_rombuilder_publication_withdraws_on_foreign_association_before_activation() -> None:
    fake = _StatefulFakeContextForge()
    client = _production_server_client(fake)
    server_id = ROMBUILDER_PRODUCTION_SERVER_ID.hex
    fake.servers[server_id] = {
        "id": server_id,
        "name": ROMBUILDER_PRODUCTION_SERVER_NAME,
        "associated_tool_ids": ["old-tool"],
        "associated_prompt_ids": ["old-prompt"],
        "enabled": False,
        "visibility": "public",
    }

    def add_foreign_association_after_update(read_number: int) -> None:
        if read_number == 3:
            fake.servers[server_id]["associated_tool_ids"] = ["expected-tool", "foreign-tool"]

    fake.before_server_list_read = add_foreign_association_after_update

    try:
        with pytest.raises(ContextForgeError) as error:
            client.publish_rombuilder_production_server(
                _production_server_desired(), before_write=lambda: None
            )
        assert error.value.code == "gateway_identity_conflict"
        server = fake.servers[server_id]
        assert server["enabled"] is False
        assert server["associated_tool_ids"] == []
        assert server["associated_prompt_ids"] == []
        state_mutations = [
            (request[0], request[1], request[2])
            for request in _mutations(fake)
            if request[1].endswith("/state")
        ]
        assert len(state_mutations) == 1
        assert state_mutations[0][:2] == ("POST", f"/servers/{server_id}/state")
    finally:
        client.close()


def test_missing_managed_activation_keeps_rombuilder_preview_read_only(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    engine, sessions = _seed_rombuilder_database(monkeypatch)
    client, fake = _client_and_rombuilder_route(sessions)

    def missing_checkpoint(_sessions: Any) -> ManagedActivationPreview:
        raise ActivationReceiptError("activation_checkpoint_missing")

    monkeypatch.setattr(project_reconcile, "preview_rombuilder_activation", missing_checkpoint)
    try:
        result = preview_project(client, sessions, ROOT / "catalog", "rombuilder")
        assert result["valid"] is False
        assert result["errors"] == ["activation_unavailable"]
        assert result["planHash"] is None
        assert _mutations(fake) == []
    finally:
        client.close()
        engine.dispose()


def test_missing_managed_activation_disables_only_rombuilder_local_routes(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    rom_client_id = "11111111-1111-4111-8111-111111111111"
    other_client_id = "22222222-2222-4222-8222-222222222222"
    monkeypatch.setenv(
        "MCP_CLIENT_BINDINGS_JSON",
        json.dumps(
            [
                {
                    "clientId": rom_client_id,
                    "subject": "rombuilder-fixture",
                    "project": "rombuilder",
                    "environment": "prod",
                },
                {
                    "clientId": other_client_id,
                    "subject": "server-ops-fixture",
                    "project": "server-ops",
                    "environment": "prod",
                },
            ]
        ),
    )
    monkeypatch.setattr(state_sync, "APP_ENV", "production")
    monkeypatch.setattr(state_sync, "ROMBUILDER_CONNECTOR_ENABLED", False)
    engine, sessions = _new_database()
    try:
        with sessions() as session, session.begin():
            state_sync.sync_runtime_state(
                session,
                ROOT / "catalog",
                "https://issuer.test",
                rombuilder_activation=_preview().verified,
            )
        with sessions() as session:
            before = {
                project.slug: server.enabled
                for project, server in session.query(ProjectRow, VirtualServerRow).join(
                    VirtualServerRow, ProjectRow.id == VirtualServerRow.project_id
                )
            }
        assert before["rombuilder"] is True

        with sessions() as session, session.begin():
            state_sync.sync_runtime_state(session, ROOT / "catalog", "https://issuer.test")
        with sessions() as session:
            after = {
                project.slug: server.enabled
                for project, server in session.query(ProjectRow, VirtualServerRow).join(
                    VirtualServerRow, ProjectRow.id == VirtualServerRow.project_id
                )
            }
        assert after["rombuilder"] is False
        assert {slug: enabled for slug, enabled in after.items() if slug != "rombuilder"} == {
            slug: enabled for slug, enabled in before.items() if slug != "rombuilder"
        }
        with sessions() as session:
            rombuilder = session.get(
                VirtualServerRow, deterministic_id("virtual-server", "rombuilder/prod")
            )
            assert rombuilder is not None and rombuilder.health_state == "unavailable"
            rom_binding = session.scalar(
                select(ClientBindingRow).where(
                    ClientBindingRow.virtual_server_id
                    == deterministic_id("virtual-server", "rombuilder/prod")
                )
            )
            server_ops_binding = session.scalar(
                select(ClientBindingRow).where(
                    ClientBindingRow.virtual_server_id
                    == deterministic_id("virtual-server", "server-ops/prod")
                )
            )
            assert rom_binding is not None and rom_binding.enabled is False
            assert server_ops_binding is not None and server_ops_binding.enabled is True
    finally:
        engine.dispose()


def test_contextforge_withdrawal_clears_only_exact_rombuilder_server() -> None:
    fake = _StatefulFakeContextForge()
    client = ContextForgeClient(
        ContextForgeSettings(
            base_url="https://contextforge.test",
            auth_token_env="CTX_TOKEN",  # noqa: S106
        ),
        transport=fake.transport(),
        environ={"CTX_TOKEN": "fixture-token"},
    )
    server_id = ROMBUILDER_PRODUCTION_SERVER_ID.hex
    fake.servers[server_id] = {
        "id": server_id,
        "name": ROMBUILDER_PRODUCTION_SERVER_NAME,
        "associated_tool_ids": ["rom-tool"],
        "associated_prompt_ids": ["rom-prompt"],
        "enabled": True,
        "visibility": "private",
    }
    try:
        assert client.withdraw_rombuilder_production_server() is True
        assert fake.servers[server_id]["enabled"] is False
        assert fake.servers[server_id]["associated_tool_ids"] == []
        assert fake.servers[server_id]["associated_prompt_ids"] == []
        assert fake.servers[server_id]["visibility"] == "private"
        writes = _mutations(fake)
        assert [(method, path) for method, path, _ in writes] == [
            ("PUT", f"/servers/{server_id}"),
            ("POST", f"/servers/{server_id}/state"),
        ]
    finally:
        client.close()


def test_contextforge_withdrawal_refuses_same_name_foreign_identity() -> None:
    fake = _StatefulFakeContextForge()
    client = ContextForgeClient(
        ContextForgeSettings(
            base_url="https://contextforge.test",
            auth_token_env="CTX_TOKEN",  # noqa: S106
        ),
        transport=fake.transport(),
        environ={"CTX_TOKEN": "fixture-token"},
    )
    foreign_id = uuid4().hex
    fake.servers[foreign_id] = {
        "id": foreign_id,
        "name": ROMBUILDER_PRODUCTION_SERVER_NAME,
        "associated_tool_ids": ["foreign-tool"],
        "associated_prompt_ids": ["foreign-prompt"],
        "enabled": True,
        "visibility": "public",
    }
    try:
        with pytest.raises(ContextForgeError):
            client.withdraw_rombuilder_production_server()
        assert fake.servers[foreign_id]["associated_tool_ids"] == ["foreign-tool"]
        assert fake.servers[foreign_id]["associated_prompt_ids"] == ["foreign-prompt"]
        assert fake.servers[foreign_id]["enabled"] is True
        assert _mutations(fake) == []
    finally:
        client.close()


def test_rombuilder_apply_revocation_after_external_put_withdraws_and_disables_locally(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    engine, sessions = _seed_rombuilder_database(monkeypatch)
    client, fake = _client_and_rombuilder_route(sessions)
    activation = _preview()
    guard = _Guard(activation.verified, deny_at=3)
    monkeypatch.setattr(
        project_reconcile, "preview_rombuilder_activation", lambda _sessions: activation
    )
    monkeypatch.setattr(
        project_reconcile, "build_rombuilder_activation_guard", lambda _sessions: guard
    )
    try:
        preview = preview_project(client, sessions, ROOT / "catalog", "rombuilder")
        assert preview["valid"] is True, preview
        assert _mutations(fake) == []
        with pytest.raises(ProjectReconcileError) as error:
            apply_project(client, sessions, ROOT / "catalog", "rombuilder", preview["planHash"])
        assert error.value.code == "activation_unavailable"
        assert guard.calls == 3
        writes = _mutations(fake)
        assert any(
            method == "PUT" and path == f"/servers/{ROMBUILDER_PRODUCTION_SERVER_ID.hex}"
            for method, path, _ in writes
        )
        assert writes[-2][0:2] == ("PUT", f"/servers/{ROMBUILDER_PRODUCTION_SERVER_ID.hex}")
        assert writes[-1][0:2] == ("POST", f"/servers/{ROMBUILDER_PRODUCTION_SERVER_ID.hex}/state")
        external = fake.servers[ROMBUILDER_PRODUCTION_SERVER_ID.hex]
        assert external["enabled"] is False
        assert external["associated_tool_ids"] == []
        assert external["associated_prompt_ids"] == []
        with sessions() as session:
            local = session.get(VirtualServerRow, ROMBUILDER_PRODUCTION_SERVER_ID)
            assert local is not None
            assert local.enabled is False and local.health_state == "unavailable"
    finally:
        client.close()
        engine.dispose()


def test_rombuilder_success_cache_requires_a_fresh_activation_guard(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    engine, sessions = _seed_rombuilder_database(monkeypatch)
    client, fake = _client_and_rombuilder_route(sessions)
    activation = _preview()
    guard = _Guard(activation.verified)
    monkeypatch.setattr(
        project_reconcile, "preview_rombuilder_activation", lambda _sessions: activation
    )
    monkeypatch.setattr(
        project_reconcile, "build_rombuilder_activation_guard", lambda _sessions: guard
    )
    try:
        preview = preview_project(client, sessions, ROOT / "catalog", "rombuilder")
        assert preview["valid"] is True, preview
        first = apply_project(client, sessions, ROOT / "catalog", "rombuilder", preview["planHash"])
        assert first["status"] == "succeeded"
        writes_before = len(_mutations(fake))

        guard.deny_at = guard.calls + 1
        with pytest.raises(ProjectReconcileError) as error:
            apply_project(client, sessions, ROOT / "catalog", "rombuilder", preview["planHash"])
        assert error.value.code == "activation_unavailable"
        assert len(_mutations(fake)) > writes_before
        assert fake.servers[ROMBUILDER_PRODUCTION_SERVER_ID.hex]["enabled"] is False
        with sessions() as session:
            local = session.get(VirtualServerRow, ROMBUILDER_PRODUCTION_SERVER_ID)
            assert local is not None and local.enabled is False
    finally:
        client.close()
        engine.dispose()


@pytest.mark.parametrize("failure_stage", ["initial-read", "writes", "readback"])
def test_direct_withdrawal_transport_failure_redacts_complete_traceback(failure_stage: str) -> None:
    fake = _StatefulFakeContextForge()
    server_id = ROMBUILDER_PRODUCTION_SERVER_ID.hex
    fake.servers[server_id] = {
        "id": server_id,
        "name": ROMBUILDER_PRODUCTION_SERVER_NAME,
        "associated_tool_ids": ["old-tool"],
        "associated_prompt_ids": [],
        "enabled": True,
        "visibility": "private",
    }
    reads = 0

    def transport(request: httpx.Request) -> httpx.Response:
        nonlocal reads
        if request.method == "GET":
            reads += 1
        if (
            (failure_stage == "initial-read" and request.method == "GET")
            or (failure_stage == "writes" and request.method != "GET")
            or (failure_stage == "readback" and reads >= 2)
        ):
            raise httpx.ConnectError("fixture-sensitive-withdrawal-transport", request=request)
        return fake._handle(request)

    client = ContextForgeClient(
        ContextForgeSettings(
            base_url="https://contextforge.test",
            auth_token_env="CTX_TOKEN",  # noqa: S106 - environment variable name, no credential
            retries=0,
        ),
        transport=httpx.MockTransport(transport),
        environ={"CTX_TOKEN": "fixture-token"},
    )
    try:
        with pytest.raises(ContextForgeError) as error:
            client.withdraw_rombuilder_production_server()
        trace = "".join(traceback.format_exception(error.value))
        assert "fixture-sensitive-withdrawal-transport" not in trace
        assert "fixture-token" not in trace
        assert "withdrawal did not verify" in str(error.value)
    finally:
        client.close()


@pytest.mark.parametrize("cleanup_fails", [False, True])
def test_confirmation_association_race_withdraws_or_reports_cleanup_failure(
    cleanup_fails: bool,
) -> None:
    fake = _StatefulFakeContextForge()
    server_id = ROMBUILDER_PRODUCTION_SERVER_ID.hex
    foreign_id = uuid4().hex
    fake.servers[server_id] = {
        "id": server_id,
        "name": ROMBUILDER_PRODUCTION_SERVER_NAME,
        "associated_tool_ids": ["old-tool"],
        "associated_prompt_ids": [],
        "enabled": True,
        "visibility": "private",
    }
    fake.servers[foreign_id] = {
        "id": foreign_id,
        "name": "unrelated-prod",
        "associated_tool_ids": ["unrelated-tool"],
        "associated_prompt_ids": [],
        "enabled": True,
        "visibility": "public",
    }
    foreign_before = deepcopy(fake.servers[foreign_id])
    mutations: list[tuple[str, str, dict[str, Any]]] = []

    def changed(read_number: int) -> None:
        if read_number == 2:
            fake.servers[server_id]["associated_tool_ids"] = ["concurrently-unapproved-tool"]

    fake.before_server_list_read = changed

    def transport(request: httpx.Request) -> httpx.Response:
        if request.method != "GET":
            body = json.loads(request.content) if request.content else {}
            mutations.append((request.method, request.url.path, body))
            if cleanup_fails:
                raise httpx.ConnectError("fixture-sensitive-cleanup-transport", request=request)
        return fake._handle(request)

    client = ContextForgeClient(
        ContextForgeSettings(
            base_url="https://contextforge.test",
            auth_token_env="CTX_TOKEN",  # noqa: S106 - environment variable name, no credential
            retries=0,
        ),
        transport=httpx.MockTransport(transport),
        environ={"CTX_TOKEN": "fixture-token"},
    )

    def no_publication_admission() -> None:
        pytest.fail("Changed inventory must not reach publication admission")

    try:
        with pytest.raises(ContextForgeError) as error:
            client.publish_rombuilder_production_server(
                _production_server_desired(),
                before_write=no_publication_admission,
            )
        assert "fixture-sensitive-cleanup-transport" not in "".join(
            traceback.format_exception(error.value)
        )
        assert fake.servers[foreign_id] == foreign_before
        assert [(method, path) for method, path, _ in mutations] == [
            ("PUT", f"/servers/{server_id}"),
            ("POST", f"/servers/{server_id}/state"),
        ]
        assert mutations[0][2]["associated_tools"] == []
        assert mutations[0][2]["visibility"] == "private"
        if cleanup_fails:
            assert "withdrawal did not verify" in str(error.value)
        else:
            assert fake.servers[server_id]["enabled"] is False
            assert fake.servers[server_id]["associated_tool_ids"] == []
            assert fake.servers[server_id]["associated_prompt_ids"] == []
    finally:
        client.close()


@pytest.mark.parametrize("configured_rom", [False, True])
def test_fresh_inactive_rombuilder_catalog_stages_only_disabled_identity(
    monkeypatch: pytest.MonkeyPatch, configured_rom: bool
) -> None:
    client_id = uuid4()
    monkeypatch.setenv(
        "MCP_CLIENT_BINDINGS_JSON",
        json.dumps(
            [
                {
                    "clientId": str(client_id),
                    "subject": "fixture-only",
                    "project": "rombuilder",
                    "environment": "prod",
                    "enabled": True,
                }
            ]
            if configured_rom
            else []
        ),
    )
    monkeypatch.setattr(state_sync, "APP_ENV", "production")
    monkeypatch.setattr(state_sync, "ROMBUILDER_CONNECTOR_ENABLED", False)
    engine, sessions = _new_database()
    try:
        with sessions() as session, session.begin():
            state_sync.sync_runtime_state(session, ROOT / "catalog", "https://issuer.test")
        with sessions() as session:
            project = session.get(ProjectRow, deterministic_id("project", "rombuilder"))
            environment = session.get(
                EnvironmentRow, deterministic_id("environment", "rombuilder/prod")
            )
            server = session.get(VirtualServerRow, ROMBUILDER_PRODUCTION_SERVER_ID)
            assert project is not None and project.status == "active"
            assert environment is not None and environment.project_id == project.id
            assert server is not None and server.enabled is False
            assert server.health_state == "unavailable" and server.gateway_external_id is None
            assert session.get(ClientRow, client_id) is None
            assert (
                session.scalar(
                    select(ClientBindingRow).where(ClientBindingRow.virtual_server_id == server.id)
                )
                is None
            )
        assert all(
            document["metadata"]["slug"] != "rombuilder"
            for document in state_sync._project_documents(ROOT / "catalog")
        )
    finally:
        engine.dispose()


def test_fresh_rombuilder_pending_identity_survives_sync_but_cannot_activate(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("MCP_CLIENT_BINDINGS_JSON", "[]")
    monkeypatch.setattr(state_sync, "APP_ENV", "production")
    monkeypatch.setattr(state_sync, "ROMBUILDER_CONNECTOR_ENABLED", False)
    engine, sessions = _new_database()
    try:
        with sessions() as session, session.begin():
            state_sync.sync_runtime_state(session, ROOT / "catalog", "https://issuer.test")
        service = PersistentClientService(
            sessions, issuer="https://issuer.test", public_host="mcp.example.com"
        )
        record, _bootstrap, _config = service.create(
            name="ROM staged fixture",
            project="rombuilder",
            environment="prod",
            kind=ClientKind.STDIO_BRIDGE,
        )
        with sessions() as session, session.begin():
            state_sync.sync_runtime_state(session, ROOT / "catalog", "https://issuer.test")
            with pytest.raises(ValueError, match="externally-routed servers"):
                provision_machine_client(
                    session,
                    issuer="https://issuer.test",
                    subject=str(uuid4()),
                    oauth_username="fixture-rom",
                    name=record.name,
                    project_slug="rombuilder",
                    client_id=record.id,
                )
        with sessions() as session:
            row = session.get(ClientRow, record.id)
            binding = session.scalar(
                select(ClientBindingRow).where(ClientBindingRow.client_id == record.id)
            )
            assert row is not None and row.status == "pending"
            assert binding is not None and binding.enabled is False
            assert binding.virtual_server_id == ROMBUILDER_PRODUCTION_SERVER_ID
    finally:
        engine.dispose()
