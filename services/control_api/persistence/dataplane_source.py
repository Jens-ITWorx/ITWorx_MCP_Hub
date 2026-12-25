"""Read-only alias projection from Hub-owned persistence."""

from __future__ import annotations

import re
from collections import defaultdict
from typing import Any, cast
from urllib.parse import urlsplit

from pydantic import AnyHttpUrl, TypeAdapter
from sqlalchemy import select
from sqlalchemy.orm import Session

from packages.hub_contracts.dataplane import (
    SUPPORTED_PROTOCOLS,
    AliasRecord,
    ClientBinding,
    EnvironmentName,
)

from .models import (
    ClientBindingRow,
    ClientRow,
    EnvironmentRow,
    ProjectRow,
    VirtualServerRow,
)

_URL = TypeAdapter(AnyHttpUrl)


class SqlAlchemyAliasSource:
    """Projects only enabled Hub virtual servers and active explicit bindings."""

    def __init__(self, session: Session, *, workspace_id: Any, gateway_base_url: str) -> None:
        self.session = session
        self.workspace_id = workspace_id
        base = _URL.validate_python(gateway_base_url)
        internal_contextforge = (
            base.scheme == "http"
            and base.host in {"contextforge", "contextforge-control"}
            and base.port == 4444
            and (base.path or "").rstrip("/") == "/mcp"
        )
        if (
            base.username is not None
            or base.password is not None
            or (base.scheme != "https" and not internal_contextforge)
        ):
            raise ValueError("gateway URL must be HTTPS or the fixed internal gateway")
        self.gateway_base_url = str(base).rstrip("/")
        self.internal_contextforge = internal_contextforge

    def aliases(self) -> tuple[AliasRecord, ...]:
        # Keep the workspace constraint on each joined table, even with valid foreign keys.
        bindings_by_server: dict[Any, list[ClientBinding]] = defaultdict(list)
        bindings = (
            select(
                ClientBindingRow.virtual_server_id,
                ClientRow.id,
                ClientRow.issuer,
                ClientRow.subject,
            )
            .join(ClientRow, ClientRow.id == ClientBindingRow.client_id)
            .where(
                ClientBindingRow.workspace_id == self.workspace_id,
                ClientBindingRow.enabled.is_(True),
                ClientRow.workspace_id == self.workspace_id,
                ClientRow.status == "active",
            )
        )
        for binding in self.session.execute(bindings):
            bindings_by_server[binding.virtual_server_id].append(
                ClientBinding(
                    client_id=binding.id,
                    issuer=binding.issuer,
                    subject=binding.subject,
                    enabled=True,
                )
            )
        values: list[AliasRecord] = []
        servers = (
            select(
                VirtualServerRow.id,
                VirtualServerRow.project_id,
                VirtualServerRow.gateway_external_id,
                VirtualServerRow.record_metadata,
                ProjectRow.slug,
                EnvironmentRow.name,
            )
            .select_from(VirtualServerRow)
            .join(ProjectRow, ProjectRow.id == VirtualServerRow.project_id)
            .join(EnvironmentRow, EnvironmentRow.id == VirtualServerRow.environment_id)
            .where(
                VirtualServerRow.workspace_id == self.workspace_id,
                ProjectRow.workspace_id == self.workspace_id,
                EnvironmentRow.workspace_id == self.workspace_id,
                VirtualServerRow.enabled.is_(True),
                VirtualServerRow.health_state.in_(("healthy", "degraded")),
                EnvironmentRow.name.in_(("dev", "test", "staging", "prod")),
            )
        )
        for server in self.session.execute(servers):
            if self.internal_contextforge and not server.gateway_external_id:
                continue
            metadata = server.record_metadata
            endpoint_alias = metadata.get("endpointAlias") if isinstance(metadata, dict) else None
            if not isinstance(endpoint_alias, str):
                endpoint_alias = f"/mcp/{server.slug}/{server.name}"
            try:
                if self.internal_contextforge:
                    external_id = server.gateway_external_id or ""
                    if not re.fullmatch(r"[0-9a-f]{32}", external_id):
                        raise ValueError("invalid ContextForge server route identifier")
                    parsed = urlsplit(self.gateway_base_url)
                    upstream = f"{parsed.scheme}://{parsed.netloc}/servers/{external_id}/mcp"
                else:
                    upstream = f"{self.gateway_base_url}{endpoint_alias}"
                values.append(
                    AliasRecord(
                        project_slug=server.slug,
                        workspace_id=self.workspace_id,
                        project_id=server.project_id,
                        environment=cast(EnvironmentName, server.name),
                        alias=endpoint_alias,
                        upstream_url=_URL.validate_python(upstream),
                        enabled=True,
                        protocol_revisions=tuple(SUPPORTED_PROTOCOLS),
                        bindings=tuple(bindings_by_server.get(server.id, ())),
                    )
                )
            except ValueError:
                continue
        return tuple(sorted(values, key=lambda item: (item.project_slug, item.environment)))
