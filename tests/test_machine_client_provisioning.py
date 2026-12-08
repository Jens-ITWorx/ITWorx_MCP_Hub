from __future__ import annotations

from uuid import uuid4

import pytest
from fastapi import Request

from packages.hub_clients import ClientKind, generate_config
from services.control_api.persistence.db import Base, create_engine_from_url, session_factory
from services.control_api.persistence.machine_client import provision_machine_client
from services.control_api.persistence.models import (
    ClientBindingRow,
    ClientRow,
    EnvironmentRow,
    ProjectRow,
    VirtualServerRow,
    WorkspaceRow,
)
from services.runtime.client_service import PersistentClientService


@pytest.fixture
def database():  # type: ignore[no-untyped-def]
    engine = create_engine_from_url("sqlite:///:memory:")
    Base.metadata.create_all(engine)
    sessions = session_factory(engine)
    workspace_id, project_id, environment_id = uuid4(), uuid4(), uuid4()
    with sessions() as session, session.begin():
        session.add(WorkspaceRow(id=workspace_id, slug="itworx", name="ITWorx"))
        session.flush()
        session.add(
            ProjectRow(
                id=project_id,
                workspace_id=workspace_id,
                slug="ludarium",
                name="Ludarium",
            )
        )
        session.flush()
        session.add(
            EnvironmentRow(
                id=environment_id,
                workspace_id=workspace_id,
                project_id=project_id,
                name="prod",
                classification="production",
            )
        )
        session.flush()
        session.add(
            VirtualServerRow(
                workspace_id=workspace_id,
                project_id=project_id,
                environment_id=environment_id,
                slug="ludarium-prod-readonly",
                desired_hash="a" * 64,
                enabled=True,
                gateway_external_id="a" * 32,
            )
        )
    yield sessions
    engine.dispose()


def _provision(sessions):  # type: ignore[no-untyped-def]
    with sessions() as session, session.begin():
        return provision_machine_client(
            session,
            issuer="https://auth.itworx.test/application/o/itworx-mcp-hub/",
            subject="6f865098-6d67-4ee6-b0fe-b0173cc74e23",
            oauth_username="svc-mcp-codex-ludarium",
            name="Codex workstation",
            project_slug="ludarium",
        )


def test_real_machine_client_provisioning_is_idempotent_and_project_bound(database) -> None:  # type: ignore[no-untyped-def]
    first = _provision(database)
    second = _provision(database)
    assert first == second
    assert first.endpoint == "https://mcp.example.com/mcp/ludarium/prod"
    with database() as session:
        client = session.get(ClientRow, first.client_id)
        binding = session.get(ClientBindingRow, first.binding_id)
        assert client is not None and binding is not None
        assert client.status == "active"
        assert client.record_metadata["identityProvisioned"] is True
        assert binding.enabled is True


def test_real_machine_client_fails_closed_on_ambiguous_route(database) -> None:  # type: ignore[no-untyped-def]
    with database() as session, session.begin():
        project = session.query(ProjectRow).filter_by(slug="ludarium").one()
        environment = session.query(EnvironmentRow).filter_by(name="prod").one()
        session.add(
            VirtualServerRow(
                workspace_id=project.workspace_id,
                project_id=project.id,
                environment_id=environment.id,
                slug="ludarium-prod-other",
                desired_hash="b" * 64,
                enabled=True,
                gateway_external_id="b" * 32,
            )
        )
    with pytest.raises(ValueError, match="not uniquely determined"):
        _provision(database)


def test_revoked_machine_client_cannot_be_silently_reactivated(database) -> None:  # type: ignore[no-untyped-def]
    result = _provision(database)
    with database() as session, session.begin():
        client = session.get(ClientRow, result.client_id)
        assert client is not None
        client.status = "revoked"
    with pytest.raises(ValueError, match="cannot be reprovisioned"):
        _provision(database)


@pytest.mark.parametrize("profile", [*ClientKind, None])
def test_pending_ui_client_is_activated_in_place_with_selected_profile(
    database, profile: ClientKind | None
) -> None:  # type: ignore[no-untyped-def]
    pending_id = uuid4()
    expected_profile = profile or ClientKind.STDIO_BRIDGE
    metadata = {
        "managedBy": "runtime-onboarding",
        "project": "ludarium",
        "environment": "prod",
    }
    if profile is not None:
        metadata["kind"] = profile.value
    with database() as session, session.begin():
        workspace = session.query(WorkspaceRow).filter_by(slug="itworx").one()
        project = session.query(ProjectRow).filter_by(slug="ludarium").one()
        server = session.query(VirtualServerRow).filter_by(slug="ludarium-prod-readonly").one()
        session.add(
            ClientRow(
                id=pending_id,
                workspace_id=workspace.id,
                subject=f"pending-{pending_id}",
                issuer="https://auth.itworx.test/application/o/itworx-mcp-hub/",
                status="pending",
                record_metadata=metadata,
            )
        )
        session.flush()
        session.add(
            ClientBindingRow(
                workspace_id=workspace.id,
                project_id=project.id,
                client_id=pending_id,
                virtual_server_id=server.id,
                enabled=False,
            )
        )
    with database() as session, session.begin():
        result = provision_machine_client(
            session,
            issuer="https://auth.itworx.test/application/o/itworx-mcp-hub/",
            subject="b7f5d1aa-f199-4334-b077-f6be0870115f",
            oauth_username="svc-mcp-codex-ludarium",
            name="Codex workstation",
            project_slug="ludarium",
            client_id=pending_id,
        )
    assert result.client_id == pending_id
    with database() as session:
        client = session.get(ClientRow, pending_id)
        binding = session.get(ClientBindingRow, result.binding_id)
        assert client is not None and binding is not None
        assert client.status == "active"
        assert client.subject == "b7f5d1aa-f199-4334-b077-f6be0870115f"
        assert binding.enabled is True
        assert client.record_metadata["kind"] == expected_profile.value
        assert generate_config(PersistentClientService._record(client)).kind is expected_profile


def test_pending_ui_client_rejects_unknown_profile(database) -> None:  # type: ignore[no-untyped-def]
    pending_id = uuid4()
    with database() as session, session.begin():
        workspace = session.query(WorkspaceRow).filter_by(slug="itworx").one()
        project = session.query(ProjectRow).filter_by(slug="ludarium").one()
        server = session.query(VirtualServerRow).filter_by(slug="ludarium-prod-readonly").one()
        session.add(
            ClientRow(
                id=pending_id,
                workspace_id=workspace.id,
                subject=f"pending-{pending_id}",
                issuer="https://auth.itworx.test/application/o/itworx-mcp-hub/",
                status="pending",
                record_metadata={
                    "managedBy": "runtime-onboarding",
                    "project": "ludarium",
                    "environment": "prod",
                    "kind": "arbitrary-profile",
                },
            )
        )
        session.flush()
        session.add(
            ClientBindingRow(
                workspace_id=workspace.id,
                project_id=project.id,
                client_id=pending_id,
                virtual_server_id=server.id,
                enabled=False,
            )
        )
    with database() as session:
        with pytest.raises(ValueError, match="invalid client kind"):
            with session.begin():
                provision_machine_client(
                    session,
                    issuer="https://auth.itworx.test/application/o/itworx-mcp-hub/",
                    subject="b7f5d1aa-f199-4334-b077-f6be0870115f",
                    oauth_username="svc-mcp-codex-ludarium",
                    name="Codex workstation",
                    project_slug="ludarium",
                    client_id=pending_id,
                )
    with database() as session:
        client = session.get(ClientRow, pending_id)
        assert client is not None
        assert client.status == "pending"
        assert client.record_metadata["kind"] == "arbitrary-profile"


@pytest.fixture
def rom_pending_database(tmp_path):  # type: ignore[no-untyped-def]
    from services.control_api.persistence.seed import seed_database
    from services.runtime.common import deterministic_id

    engine = create_engine_from_url(f"sqlite:///{tmp_path / 'rom-pending.db'}")
    Base.metadata.create_all(engine)
    sessions = session_factory(engine)
    with sessions() as session, session.begin():
        workspace = seed_database(session).workspace_id
        project = deterministic_id("project", "rombuilder")
        environment = deterministic_id("environment", "rombuilder/prod")
        session.add(ProjectRow(id=project, workspace_id=workspace, slug="rombuilder", name="ROM"))
        session.flush()
        session.add(
            EnvironmentRow(
                id=environment,
                workspace_id=workspace,
                project_id=project,
                name="prod",
                classification="production",
            )
        )
        session.flush()
        session.add(
            VirtualServerRow(
                id=deterministic_id("virtual-server", "rombuilder/prod"),
                workspace_id=workspace,
                project_id=project,
                environment_id=environment,
                slug="rombuilder-prod",
                desired_hash="a" * 64,
                enabled=False,
                gateway_external_id=None,
            )
        )
    yield sessions
    engine.dispose()


def _create_rom_pending(sessions):  # type: ignore[no-untyped-def]
    return PersistentClientService(
        sessions, issuer="https://issuer.test", public_host="mcp.example.com"
    ).create(
        name="ROM Codex", project="rombuilder", environment="prod", kind=ClientKind.STDIO_BRIDGE
    )


def test_rom_pending_cycle_reserves_real_identity_without_grant(rom_pending_database) -> None:  # type: ignore[no-untyped-def]
    sessions = rom_pending_database
    record, _, config = _create_rom_pending(sessions)
    assert record.id.version == 4 and record.status.value == "pending"
    assert config.endpoint == "https://mcp.example.com/mcp/rombuilder/prod"
    with sessions() as session:
        binding = session.query(ClientBindingRow).filter_by(client_id=record.id).one()
        server = session.get(VirtualServerRow, binding.virtual_server_id)
        client = session.get(ClientRow, record.id)
        assert not binding.enabled and server is not None and not server.enabled
        assert server.gateway_external_id is None
        assert client is not None and not client.record_metadata.get("identityProvisioned")
    # Real subject provisioning remains blocked both before publication and with
    # an enabled local row that has no externally verified route yet.
    for enabled in (False, True):
        with sessions() as session, session.begin():
            session.query(VirtualServerRow).one().enabled = enabled
        with sessions() as session, pytest.raises(ValueError, match="not uniquely determined"):
            with session.begin():
                provision_machine_client(
                    session,
                    issuer="https://issuer.test",
                    subject=str(uuid4()),
                    oauth_username="svc-mcp-codex-rombuilder",
                    name="ROM Codex",
                    project_slug="rombuilder",
                    client_id=record.id,
                )
        with sessions() as session:
            assert session.get(ClientRow, record.id).status == "pending"
            assert not session.query(ClientBindingRow).one().enabled
    subject = str(uuid4())
    with sessions() as session, session.begin():
        session.query(VirtualServerRow).one().gateway_external_id = "b" * 32
        session.flush()
        result = provision_machine_client(
            session,
            issuer="https://issuer.test",
            subject=subject,
            oauth_username="svc-mcp-codex-rombuilder",
            name="ROM Codex",
            project_slug="rombuilder",
            client_id=record.id,
        )
    assert result.client_id == record.id
    with sessions() as session:
        client = session.get(ClientRow, record.id)
        assert client.status == "active" and client.subject == subject
        assert session.query(ClientBindingRow).one().enabled


@pytest.mark.parametrize(
    "mutation",
    [
        "missing",
        "ambiguous",
        "wrong-id",
        "wrong-name",
        "foreign-project",
        "foreign-environment",
        "disabled-project",
        "disabled-environment",
    ],
)
def test_rom_pending_rejects_unregistered_or_ambiguous_scope(
    rom_pending_database, mutation
) -> None:  # type: ignore[no-untyped-def]
    sessions = rom_pending_database
    with sessions() as session, session.begin():
        server = session.query(VirtualServerRow).one()
        if mutation == "missing":
            session.delete(server)
        elif mutation == "ambiguous":
            session.add(
                VirtualServerRow(
                    workspace_id=server.workspace_id,
                    project_id=server.project_id,
                    environment_id=server.environment_id,
                    slug="other",
                    desired_hash="b" * 64,
                    enabled=True,
                )
            )
        elif mutation == "wrong-id":
            server.id = uuid4()
        elif mutation == "wrong-name":
            server.slug = "other"
        elif mutation == "foreign-project":
            session.query(ProjectRow).one().slug = "other"
        elif mutation == "foreign-environment":
            session.query(EnvironmentRow).one().name = "dev"
        elif mutation == "disabled-project":
            session.query(ProjectRow).one().status = "disabled"
        else:
            session.query(EnvironmentRow).one().status = "disabled"
    with pytest.raises(ValueError):
        _create_rom_pending(sessions)
    with sessions() as session:
        assert session.query(ClientRow).count() == session.query(ClientBindingRow).count() == 0


def test_other_project_disabled_server_cannot_reserve_pending_client(database) -> None:  # type: ignore[no-untyped-def]
    with database() as session, session.begin():
        session.query(VirtualServerRow).one().enabled = False
    with pytest.raises(ValueError):
        PersistentClientService(
            database, issuer="https://issuer.test", public_host="mcp.example.com"
        ).create(name="Other", project="ludarium", environment="prod", kind=ClientKind.STDIO_BRIDGE)
    with database() as session:
        assert session.query(ClientRow).count() == 0


def test_pending_rom_survives_normal_denied_catalog_sync(rom_pending_database, monkeypatch) -> None:  # type: ignore[no-untyped-def]
    from pathlib import Path

    from services.runtime import state_sync

    monkeypatch.setattr(state_sync, "APP_ENV", "production")
    monkeypatch.setattr(state_sync, "ROMBUILDER_CONNECTOR_ENABLED", False)
    monkeypatch.setenv("MCP_CLIENT_BINDINGS_JSON", "[]")
    record, _, _ = _create_rom_pending(rom_pending_database)
    with rom_pending_database() as session, session.begin():
        state_sync.sync_runtime_state(
            session, Path(__file__).parents[1] / "catalog", "https://issuer.test"
        )
    with rom_pending_database() as session:
        client = session.get(ClientRow, record.id)
        binding = session.query(ClientBindingRow).filter_by(client_id=record.id).one()
        server = session.get(VirtualServerRow, binding.virtual_server_id)
        assert client is not None and client.status == "pending"
        assert not binding.enabled and server is not None and not server.enabled
        assert server.gateway_external_id is None


def test_pending_rom_api_denies_unauthenticated_creation(rom_pending_database) -> None:  # type: ignore[no-untyped-def]
    from fastapi import FastAPI
    from fastapi.testclient import TestClient

    from services.control_api.clients.router import build_client_router

    service = PersistentClientService(
        rom_pending_database, issuer="https://issuer.test", public_host="mcp.example.com"
    )
    app = FastAPI()
    app.include_router(build_client_router(service, prefix="/api/client-management"))
    response = TestClient(app).post(
        "/api/client-management",
        json={
            "name": "ROM",
            "project": "rombuilder",
            "environment": "prod",
            "kind": "stdio-bridge",
        },
    )
    assert response.status_code == 403
    with rom_pending_database() as session:
        assert session.query(ClientRow).count() == session.query(ClientBindingRow).count() == 0


@pytest.mark.parametrize("role", ["viewer", "auditor", "operator", "admin"])
def test_pending_rom_api_retains_create_role_boundary(rom_pending_database, role) -> None:  # type: ignore[no-untyped-def]
    from datetime import UTC, datetime, timedelta

    from fastapi import FastAPI, HTTPException
    from fastapi.testclient import TestClient

    from services.control_api.auth.models import (
        AuthenticatedPrincipal,
        ManagementRole,
        PrincipalKind,
    )
    from services.control_api.authz import InsufficientRole, check_role
    from services.control_api.clients.router import build_client_router

    now = datetime.now(UTC)
    principal = AuthenticatedPrincipal(
        subject="fixture-management",
        issuer="https://issuer.test",
        audience=("hub",),
        kind=PrincipalKind.MANAGEMENT_USER,
        roles=frozenset({ManagementRole(role)}),
        issued_at=now,
        expires_at=now + timedelta(minutes=5),
    )

    def authenticate(_: Request) -> AuthenticatedPrincipal:
        return principal

    def authorize(value: AuthenticatedPrincipal, action: str) -> None:
        try:
            check_role(value, action)
        except InsufficientRole:
            raise HTTPException(403, "Forbidden") from None

    service = PersistentClientService(
        rom_pending_database, issuer="https://issuer.test", public_host="mcp.example.com"
    )
    app = FastAPI()
    app.include_router(
        build_client_router(
            service, authenticate=authenticate, authorize=authorize, prefix="/api/client-management"
        )
    )
    response = TestClient(app).post(
        "/api/client-management",
        json={
            "name": "ROM",
            "project": "rombuilder",
            "environment": "prod",
            "kind": "stdio-bridge",
        },
    )
    assert response.status_code == (201 if role == "admin" else 403)
    with rom_pending_database() as session:
        assert session.query(ClientRow).count() == (1 if role == "admin" else 0)
        assert all(row.status == "pending" for row in session.query(ClientRow))
        assert not any(row.enabled for row in session.query(ClientBindingRow))
