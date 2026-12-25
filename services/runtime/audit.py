from __future__ import annotations

import hashlib
import json
import threading
import time
from datetime import datetime
from typing import Any
from uuid import UUID, uuid4

from sqlalchemy import select

from packages.hub_policy import AuditEvent, AuditPage
from packages.hub_policy.audit import audit_retention_until
from services.control_api.persistence.models import (
    AuditEventRow,
    EnvironmentRow,
    ProjectRow,
    WorkspaceRow,
)


def management_audit_row(
    action: str,
    *,
    workspace_id: UUID,
    issuer: str,
    subject: str,
    arguments: dict[str, Any],
    now: datetime,
    outcome: str = "success",
    error_code: str | None = None,
    project_id: UUID | None = None,
    environment_id: UUID | None = None,
    virtual_server_id: UUID | None = None,
    client_id: UUID | None = None,
) -> AuditEventRow:
    """The audit row of one management action. ``arguments`` must not hold a secret."""
    decision = "deny" if outcome == "denied" else "allow"
    return AuditEventRow(
        id=uuid4(),
        occurred_at=now,
        trace_id=str(uuid4()),
        workspace_id=workspace_id,
        project_id=project_id,
        environment_id=environment_id,
        virtual_server_id=virtual_server_id,
        client_id=client_id,
        event_type=action,
        tool_name=action,
        principal_issuer=issuer[:512],
        principal_subject=subject[:256],
        policy_decision=decision,
        matched_rule_ids=[action],
        policy_trace=[{"action": action, "decision": decision}],
        arguments_hash=hashlib.sha256(
            json.dumps(arguments, sort_keys=True).encode("utf-8")
        ).hexdigest(),
        sanitized_arguments=arguments,
        duration_ms=0,
        outcome=outcome,
        error_code=error_code,
        retention_until=audit_retention_until(action, now),
    )


class SqlAlchemyAuditLog:
    """Append-only production audit sink backed by the Hub-owned database."""

    # Every MCP call appends at least one event. The registered identifiers of a
    # (workspace, project, environment) triple change only on reconciliation, so
    # positive lookups are reused briefly; an unregistered triple is never cached.
    _SCOPE_CACHE_SECONDS = 60.0
    _SCOPE_CACHE_LIMIT = 256

    def __init__(self, sessions: Any, *, issuer: str) -> None:
        self.sessions = sessions
        self.issuer = issuer
        self._scopes: dict[tuple[str, str, str], tuple[float, UUID, UUID, UUID]] = {}
        self._scope_lock = threading.Lock()

    @staticmethod
    def _workspace_id(session: Any, workspace: str) -> UUID | None:
        try:
            identifier = UUID(workspace)
        except ValueError:
            identifier = None
        if identifier is not None and session.get(WorkspaceRow, identifier) is not None:
            return identifier
        value = session.scalar(select(WorkspaceRow.id).where(WorkspaceRow.slug == workspace))
        return value if isinstance(value, UUID) else None

    def _scope(self, session: Any, event: AuditEvent) -> tuple[UUID, UUID, UUID]:
        key = (event.workspace, event.project, event.environment)
        now = time.monotonic()
        with self._scope_lock:
            cached = self._scopes.get(key)
        if cached is not None and now - cached[0] < self._SCOPE_CACHE_SECONDS:
            return cached[1], cached[2], cached[3]
        workspace_id = self._workspace_id(session, event.workspace)
        if workspace_id is None:
            raise RuntimeError("audit workspace is not registered")
        project_id = session.scalar(
            select(ProjectRow.id).where(
                ProjectRow.workspace_id == workspace_id,
                ProjectRow.slug == event.project,
            )
        )
        if project_id is None:
            raise RuntimeError("audit project is not registered")
        environment_id = session.scalar(
            select(EnvironmentRow.id).where(
                EnvironmentRow.workspace_id == workspace_id,
                EnvironmentRow.project_id == project_id,
                EnvironmentRow.name == event.environment,
            )
        )
        if environment_id is None:
            raise RuntimeError("audit environment is not registered")
        with self._scope_lock:
            if len(self._scopes) >= self._SCOPE_CACHE_LIMIT:
                self._scopes.clear()
            self._scopes[key] = (now, workspace_id, project_id, environment_id)
        return workspace_id, project_id, environment_id

    def append(self, event: AuditEvent) -> None:
        with self.sessions() as session, session.begin():
            workspace_id, project_id, environment_id = self._scope(session, event)
            session.add(
                AuditEventRow(
                    id=event.id,
                    occurred_at=event.occurred_at,
                    trace_id=event.trace_id,
                    workspace_id=workspace_id,
                    project_id=project_id,
                    environment_id=environment_id,
                    event_type=event.event_type,
                    # The router accepts several issuers; the log's own is the fallback.
                    principal_issuer=event.principal_issuer or self.issuer,
                    principal_subject=event.principal,
                    client_id=event.client_id,
                    tool_name=event.tool,
                    policy_decision=event.policy_decision,
                    matched_rule_ids=list(event.matched_rule_ids),
                    policy_trace=list(event.policy_trace),
                    arguments_hash=event.arguments_hash,
                    sanitized_arguments=event.sanitized_arguments,
                    duration_ms=event.duration_ms,
                    outcome=event.outcome,
                    error_code=event.error_code,
                    retention_until=event.retention_until,
                    repository_ref=event.repository_ref,
                    branch=event.branch,
                    pull_request=event.pull_request,
                    commit_sha=event.commit_sha,
                )
            )

    def search(
        self, *, workspace: str, project: str, limit: int = 100, offset: int = 0
    ) -> AuditPage:
        if not 1 <= limit <= 500 or offset < 0:
            raise ValueError("invalid audit pagination")
        with self.sessions() as session:
            workspace_id = self._workspace_id(session, workspace)
            if workspace_id is None:
                return AuditPage(items=())
            project_row = session.scalar(
                select(ProjectRow).where(
                    ProjectRow.workspace_id == workspace_id,
                    ProjectRow.slug == project,
                )
            )
            if project_row is None:
                return AuditPage(items=())
            rows = session.scalars(
                select(AuditEventRow)
                .where(
                    AuditEventRow.workspace_id == workspace_id,
                    AuditEventRow.project_id == project_row.id,
                )
                .order_by(AuditEventRow.occurred_at, AuditEventRow.id)
                .offset(offset)
                .limit(limit + 1)
            ).all()
            selected = rows[:limit]
            environments = {
                row.id: row.name
                for row in session.scalars(
                    select(EnvironmentRow).where(EnvironmentRow.workspace_id == workspace_id)
                ).all()
            }
            items = tuple(
                AuditEvent(
                    id=row.id,
                    occurred_at=row.occurred_at,
                    trace_id=row.trace_id,
                    event_type=row.event_type,
                    workspace=workspace,
                    project=project,
                    environment=environments.get(row.environment_id, "unknown"),
                    principal=row.principal_subject or "unknown",
                    client_id=row.client_id,
                    tool=row.tool_name or "mcp.request",
                    policy_decision=row.policy_decision or "deny",
                    matched_rule_ids=tuple(row.matched_rule_ids),
                    policy_trace=tuple(row.policy_trace),
                    arguments_hash=row.arguments_hash or "0" * 64,
                    sanitized_arguments=dict(row.sanitized_arguments),
                    duration_ms=row.duration_ms or 0,
                    outcome=row.outcome,
                    error_code=row.error_code,
                    retention_until=row.retention_until,
                    repository_ref=row.repository_ref,
                    branch=row.branch,
                    pull_request=row.pull_request,
                    commit_sha=row.commit_sha,
                )
                for row in selected
            )
            return AuditPage(
                items=items,
                next_offset=offset + limit if len(rows) > limit else None,
            )

    def export_metadata(self, *, workspace: str, project: str) -> dict[str, Any]:
        page = self.search(workspace=workspace, project=project, limit=500)
        return {
            "workspace": workspace,
            "project": project,
            "eventCount": len(page.items),
            "lastEventAt": page.items[-1].occurred_at.isoformat() if page.items else None,
            "format": "audit-event-v1",
            "access": "policy-restricted",
        }
