from __future__ import annotations

from collections.abc import Sequence
from datetime import UTC, datetime, timedelta
from typing import Any
from uuid import UUID, uuid4

from sqlalchemy import select

from packages.hub_clients import (
    BootstrapHandle,
    ClientConfig,
    ClientKind,
    ClientRecord,
    ClientStatus,
    generate_config,
)
from services.control_api.auth.models import AuthenticatedPrincipal
from services.control_api.contextforge.client import (
    ROMBUILDER_PRODUCTION_SERVER_ID,
    ROMBUILDER_PRODUCTION_SERVER_NAME,
)
from services.control_api.persistence.models import (
    ClientBindingRow,
    ClientRow,
    EnvironmentRow,
    ProjectRow,
    VirtualServerRow,
    WorkspaceRow,
)

from .audit import management_audit_row


class PersistentClientService:
    """Database-backed production lifecycle shared by the control API and dataplane."""

    def __init__(self, sessions: Any, *, issuer: str, public_host: str) -> None:
        self.sessions = sessions
        self.issuer = issuer
        self.public_host = public_host

    @staticmethod
    def _record(row: ClientRow) -> ClientRecord:
        metadata = row.record_metadata if isinstance(row.record_metadata, dict) else {}
        client_status = {
            "active": ClientStatus.ENABLED,
            "disabled": ClientStatus.DISABLED,
            "pending": ClientStatus.PENDING,
            "revoked": ClientStatus.REVOKED,
        }.get(row.status, ClientStatus.DISABLED)
        return ClientRecord(
            id=row.id,
            name=str(metadata.get("name", row.subject)),
            project=str(metadata.get("project", "unknown")),
            environment=str(metadata.get("environment", "prod")),
            kind=ClientKind(str(metadata.get("kind", ClientKind.NATIVE_2026.value))),
            status=client_status,
            credential_reference=str(
                metadata.get("credentialReference", f"authentik://mcp-client/{row.id}")
            ),
            created_at=row.created_at,
            last_seen_at=row.last_seen_at,
            disabled_at=metadata.get("disabledAt"),
            revoked_at=row.revoked_at,
        )

    def create(
        self,
        *,
        name: str,
        project: str,
        environment: str,
        kind: ClientKind,
        actor: AuthenticatedPrincipal | None = None,
    ) -> tuple[ClientRecord, BootstrapHandle, ClientConfig]:
        now = datetime.now(UTC)
        client_id = uuid4()
        bootstrap = BootstrapHandle(
            client_id=client_id,
            reference=f"authentik-bootstrap://{uuid4()}",
            expires_at=now + timedelta(minutes=5),
        )
        credential_reference = f"authentik://mcp-client/{client_id}"
        with self.sessions() as session, session.begin():
            workspace_id = session.scalar(
                select(WorkspaceRow.id).where(WorkspaceRow.slug == "itworx")
            )
            if workspace_id is None:
                raise ValueError("client workspace is not initialized")
            project_row = session.scalar(
                select(ProjectRow).where(
                    ProjectRow.workspace_id == workspace_id,
                    ProjectRow.slug == project,
                    ProjectRow.status == "active",
                )
            )
            if project_row is None:
                raise ValueError("client project is not registered")
            environment_row = session.scalar(
                select(EnvironmentRow).where(
                    EnvironmentRow.workspace_id == workspace_id,
                    EnvironmentRow.project_id == project_row.id,
                    EnvironmentRow.name == environment,
                    EnvironmentRow.status == "active",
                )
            )
            if environment_row is None:
                raise ValueError("client environment is not registered")
            scope = select(VirtualServerRow).where(
                VirtualServerRow.workspace_id == workspace_id,
                VirtualServerRow.project_id == project_row.id,
                VirtualServerRow.environment_id == environment_row.id,
            )
            if project == "rombuilder" and environment == "prod":
                # Reserve a real pending identity before signed activation can
                # publish ROM. Neither this row nor its binding grants access.
                servers = session.scalars(scope).all()
                if (
                    len(servers) != 1
                    or servers[0].id != ROMBUILDER_PRODUCTION_SERVER_ID
                    or servers[0].slug != ROMBUILDER_PRODUCTION_SERVER_NAME
                ):
                    raise ValueError("client ROM production server is not uniquely registered")
            else:
                enabled_server = session.scalar(scope.where(VirtualServerRow.enabled.is_(True)))
                servers = [enabled_server] if enabled_server is not None else []
            if len(servers) != 1:
                raise ValueError("client environment has no enabled virtual server")
            server = servers[0]
            row = ClientRow(
                id=client_id,
                workspace_id=workspace_id,
                subject=f"itworx-mcp-client-{client_id}",
                issuer=self.issuer,
                status="pending",
                record_metadata={
                    "managedBy": "runtime-onboarding",
                    "name": name,
                    "project": project,
                    "environment": environment,
                    "kind": kind.value,
                    "credentialReference": credential_reference,
                    "bootstrapReference": bootstrap.reference,
                    "bootstrapExpiresAt": bootstrap.expires_at.isoformat(),
                    "operatorDisabled": False,
                },
            )
            session.add(row)
            session.flush()
            session.add(
                ClientBindingRow(
                    workspace_id=workspace_id,
                    project_id=project_row.id,
                    client_id=client_id,
                    virtual_server_id=server.id,
                    enabled=False,
                )
            )
            session.flush()
            if actor is not None:
                session.add(
                    management_audit_row(
                        "client.create",
                        workspace_id=workspace_id,
                        issuer=actor.issuer,
                        subject=actor.subject,
                        arguments={
                            "action": "client.create",
                            "clientId": str(client_id),
                            "project": project,
                            "environment": environment,
                            "kind": kind.value,
                        },
                        now=now,
                        project_id=project_row.id,
                        environment_id=environment_row.id,
                        virtual_server_id=server.id,
                        client_id=client_id,
                    )
                )
            record = self._record(row)
        return record, bootstrap, generate_config(record, public_host=self.public_host)

    def list(self) -> tuple[ClientRecord, ...]:
        with self.sessions() as session:
            rows = session.scalars(
                select(ClientRow)
                .join(WorkspaceRow, WorkspaceRow.id == ClientRow.workspace_id)
                .where(WorkspaceRow.slug == "itworx")
                .order_by(ClientRow.created_at, ClientRow.id)
            ).all()
            return tuple(self._record(row) for row in rows)

    def _get(self, client_id: UUID) -> ClientRecord:
        with self.sessions() as session:
            row = session.get(ClientRow, client_id)
            if row is None:
                raise KeyError(client_id)
            return self._record(row)

    def config(self, client_id: UUID, kind: ClientKind | None = None) -> ClientConfig:
        record = self._get(client_id)
        selected = record if kind is None else record.model_copy(update={"kind": kind})
        return generate_config(selected, public_host=self.public_host)

    @staticmethod
    def _single_scope(
        session: Any, bindings: Sequence[ClientBindingRow]
    ) -> tuple[ClientBindingRow | None, VirtualServerRow | None]:
        """The binding and server of a client that has exactly one, else nothing."""
        if len(bindings) != 1:
            return None, None
        return bindings[0], session.get(VirtualServerRow, bindings[0].virtual_server_id)

    def transition(
        self, client_id: UUID, status: ClientStatus, actor: AuthenticatedPrincipal | None = None
    ) -> ClientRecord:
        now = datetime.now(UTC)
        with self.sessions() as session, session.begin():
            row = session.scalar(
                select(ClientRow)
                .join(WorkspaceRow, WorkspaceRow.id == ClientRow.workspace_id)
                .where(ClientRow.id == client_id, WorkspaceRow.slug == "itworx")
            )
            if row is None:
                raise KeyError(client_id)
            metadata = dict(row.record_metadata or {})
            if row.status == "revoked" and status is ClientStatus.DISABLED:
                raise ValueError("revoked clients cannot be changed to disabled")
            metadata["operatorDisabled"] = True
            if status is ClientStatus.DISABLED:
                metadata["disabledAt"] = now.isoformat()
                row.status = "disabled"
            else:
                row.status = "revoked"
                row.revoked_at = now
            row.record_metadata = metadata
            bindings = session.scalars(
                select(ClientBindingRow).where(ClientBindingRow.client_id == client_id)
            ).all()
            for binding in bindings:
                binding.enabled = False
            scope_binding, scope_server = self._single_scope(session, bindings)
            session.flush()
            action = "client.disable" if status is ClientStatus.DISABLED else "client.revoke"
            session.add(
                management_audit_row(
                    action,
                    workspace_id=row.workspace_id,
                    issuer=actor.issuer if actor is not None else self.issuer,
                    subject=actor.subject if actor is not None else "runtime-client-management",
                    arguments={"clientId": str(client_id), "action": action},
                    now=now,
                    # A client bound to several servers has no single scope to name.
                    project_id=scope_binding.project_id if scope_binding else None,
                    environment_id=scope_server.environment_id if scope_server else None,
                    virtual_server_id=scope_server.id if scope_server else None,
                    client_id=row.id,
                )
            )
            return self._record(row)

    def disable(self, client_id: UUID) -> ClientRecord:
        return self.transition(client_id, ClientStatus.DISABLED)

    def revoke(self, client_id: UUID) -> ClientRecord:
        return self.transition(client_id, ClientStatus.REVOKED)

    def bootstrap(
        self, client_id: UUID, actor: AuthenticatedPrincipal | None = None
    ) -> BootstrapHandle:
        record = self._get(client_id)
        if record.status is ClientStatus.REVOKED:
            raise PermissionError("revoked clients cannot receive a bootstrap reference")
        handle = BootstrapHandle(
            client_id=client_id,
            reference=f"authentik-bootstrap://{uuid4()}",
            expires_at=datetime.now(UTC) + timedelta(minutes=5),
        )
        with self.sessions() as session, session.begin():
            row = session.get(ClientRow, client_id)
            if row is None:
                raise KeyError(client_id)
            metadata = dict(row.record_metadata or {})
            metadata["bootstrapReference"] = handle.reference
            metadata["bootstrapExpiresAt"] = handle.expires_at.isoformat()
            row.record_metadata = metadata
            if actor is not None:
                binding, server = self._single_scope(
                    session,
                    session.scalars(
                        select(ClientBindingRow).where(ClientBindingRow.client_id == client_id)
                    ).all(),
                )
                # The reference is a credential handle: only its expiry is recorded.
                session.add(
                    management_audit_row(
                        "client.bootstrap",
                        workspace_id=row.workspace_id,
                        issuer=actor.issuer,
                        subject=actor.subject,
                        arguments={
                            "action": "client.bootstrap",
                            "clientId": str(client_id),
                            "expiresAt": handle.expires_at.isoformat(),
                        },
                        now=datetime.now(UTC),
                        project_id=binding.project_id if binding else None,
                        environment_id=server.environment_id if server else None,
                        virtual_server_id=server.id if server else None,
                        client_id=client_id,
                    )
                )
        return handle
