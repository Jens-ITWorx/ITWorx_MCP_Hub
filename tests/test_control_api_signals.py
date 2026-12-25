"""What the management API reports about itself: audit rows, counts, health, sessions."""

from __future__ import annotations

import logging
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlparse
from uuid import uuid4

import httpx
import pytest
from fastapi.testclient import TestClient
from sqlalchemy import delete, select, text

from services.control_api.auth.bff import SessionStore
from services.control_api.auth.config import OIDCSettings
from services.control_api.auth.errors import SessionExpired
from services.control_api.auth.fake_provider import FakeOIDCProvider
from services.control_api.auth.models import ManagementRole
from services.control_api.contextforge import ContextForgeSettings, FakeContextForge
from services.control_api.persistence import Base, create_engine_from_url, session_factory
from services.control_api.persistence.models import AuditEventRow, ClientBindingRow, WorkspaceRow
from services.runtime import control_api
from services.runtime.control_api import build_app, operations_snapshot
from services.runtime.state_sync import sync_runtime_state

ROOT = Path(__file__).resolve().parents[1]
ISSUER = "https://auth.itworx.test/application/o/itworx/"


class _Components:
    """Answers the readiness probes of the router and the worker."""

    def __init__(self) -> None:
        self.answers: dict[str, httpx.Response | Exception] = {}
        self.reset()

    def reset(self) -> None:
        self.answers = {
            "router.test": httpx.Response(200, json={"status": "ready"}),
            "worker.test": httpx.Response(200, json={"status": "ready", "detail": "all passed"}),
        }

    def __call__(self, request: httpx.Request) -> httpx.Response:
        assert request.url.path == "/health/ready"
        answer = self.answers[request.url.host]
        if isinstance(answer, Exception):
            raise answer
        return httpx.Response(answer.status_code, content=answer.content)


class _Hub:
    def __init__(self, path: Path) -> None:
        self.engine = create_engine_from_url(f"sqlite:///{path}")
        Base.metadata.create_all(self.engine)
        self.sessions = session_factory(self.engine)
        with self.sessions() as session, session.begin():
            sync_runtime_state(session, ROOT / "catalog", ISSUER)
        self.components = _Components()
        self.clients: dict[str, TestClient] = {}

    def login(self, group: str) -> TestClient:
        if group in self.clients:
            return self.clients[group]
        provider = FakeOIDCProvider(issuer=ISSUER, user_groups=(group,), token_ttl_seconds=28_800)
        app = build_app(
            oidc=OIDCSettings(
                issuer=ISSUER,
                audience=provider.audience,
                client_id="hub-bff",
                redirect_uri="https://hub.test/auth/callback",
                role_group_map={
                    "hub-viewer": ManagementRole.VIEWER,
                    "hub-admin": ManagementRole.ADMIN,
                },
            ),
            provider_transport=provider.transport(),
            contextforge_settings=ContextForgeSettings(
                base_url="https://contextforge.test",
                auth_token_env="SIGNALS_CONTEXTFORGE_TOKEN",  # noqa: S106
            ),
            contextforge_transport=FakeContextForge().transport(),
            component_transport=httpx.MockTransport(self.components),
            engine=self.engine,
            catalog_root=ROOT / "catalog",
        )
        client = TestClient(app, base_url="https://hub.test")
        location = client.get("/auth/login", follow_redirects=False).headers["location"]
        callback = client.get(
            "/auth/callback",
            params={
                "code": provider.authorize(location),
                "state": parse_qs(urlparse(location).query)["state"][0],
            },
            follow_redirects=False,
        )
        assert callback.status_code == 303
        client.headers["X-CSRF-Token"] = client.get("/auth/session").json()["csrf_token"]
        self.clients[group] = client
        return client

    def add_event(self, *, outcome: str = "success", age: timedelta, count: int = 1) -> None:
        now = datetime.now(UTC)
        with self.sessions() as session, session.begin():
            workspace_id = session.scalar(select(WorkspaceRow.id))
            session.add_all(
                AuditEventRow(
                    id=uuid4(),
                    occurred_at=now - age,
                    trace_id=uuid4().hex,
                    workspace_id=workspace_id,
                    event_type="mcp.tool.invoked",
                    tool_name="gitea.repository.list",
                    principal_issuer=ISSUER,
                    principal_subject="fixture",
                    policy_decision="deny" if outcome == "denied" else "allow",
                    outcome=outcome,
                )
                for _ in range(count)
            )

    def audit(self, event_type: str) -> list[AuditEventRow]:
        with self.sessions() as session:
            return list(
                session.scalars(
                    select(AuditEventRow)
                    .where(AuditEventRow.event_type == event_type)
                    .order_by(AuditEventRow.occurred_at)
                )
            )


@pytest.fixture(scope="module")
def shared(tmp_path_factory: pytest.TempPathFactory) -> Iterator[_Hub]:
    with pytest.MonkeyPatch.context() as patch:
        patch.setenv("MCP_CLIENT_BINDINGS_JSON", "[]")
        patch.setenv("SIGNALS_CONTEXTFORGE_TOKEN", "fake-token")
        patch.setenv("HUB_DATAPLANE_URL", "http://router.test")
        patch.setenv("HUB_WORKER_URL", "http://worker.test")
        value = _Hub(tmp_path_factory.mktemp("signals") / "hub.db")
        yield value
        for client in value.clients.values():
            client.close()
        value.engine.dispose()


@pytest.fixture
def hub(shared: _Hub) -> _Hub:
    with shared.sessions() as session, session.begin():
        session.execute(delete(AuditEventRow))
    shared.components.reset()
    for client in shared.clients.values():
        client.app.state.component_monitor.forget()  # type: ignore[attr-defined]
    return shared


CLIENT = {
    "name": "Signals fixture",
    "project": "ludarium",
    "environment": "prod",
    "kind": "stdio-bridge",
}


# --- audit rows for management actions ----------------------------------


def test_creating_and_bootstrapping_a_client_is_audited_without_the_reference(hub: _Hub) -> None:
    admin = hub.login("hub-admin")
    created = admin.post("/api/client-management", json=CLIENT)
    assert created.status_code == 201, created.text
    client_id = created.json()["client"]["id"]
    handle = admin.post(f"/api/client-management/{client_id}/bootstrap")
    assert handle.status_code == 200

    subject = admin.get("/auth/session").json()["session"]["subject"]
    for action, reference in (
        ("client.create", created.json()["bootstrap"]["reference"]),
        ("client.bootstrap", handle.json()["reference"]),
    ):
        (row,) = hub.audit(action)
        assert str(row.client_id) == client_id
        assert (row.principal_subject, row.principal_issuer) == (subject, ISSUER)
        assert (row.policy_decision, row.outcome) == ("allow", "success")
        assert row.project_id is not None and row.environment_id is not None
        assert row.retention_until is not None
        assert reference not in repr(row.sanitized_arguments) + repr(row.policy_trace)


def test_a_refused_management_action_is_audited(
    hub: _Hub, caplog: pytest.LogCaptureFixture
) -> None:
    viewer = hub.login("hub-viewer")
    with caplog.at_level(logging.WARNING, logger="itworx_mcp_hub.management_authz"):
        assert viewer.post("/api/client-management", json=CLIENT).status_code == 403
        assert viewer.post("/api/catalog/apply", json={"project": "ludarium"}).status_code == 403
    for action in ("client.create", "catalog.apply"):
        (row,) = hub.audit(action)
        assert (row.policy_decision, row.outcome) == ("deny", "denied")
        assert row.error_code == "ROLE_NOT_PERMITTED"
        assert row.principal_subject
    assert viewer.get("/api/dashboard").json()["denials"]["count"] == 2


def test_a_refusal_stands_when_it_cannot_be_audited(
    hub: _Hub, monkeypatch: pytest.MonkeyPatch
) -> None:
    viewer = hub.login("hub-viewer")

    def broken(*_: Any, **__: Any) -> Any:
        raise RuntimeError("database is gone")

    monkeypatch.setattr(control_api, "management_audit_row", broken)
    assert viewer.post("/api/client-management", json=CLIENT).status_code == 403


def test_catalog_apply_is_audited_when_it_works_and_when_it_fails(
    hub: _Hub, monkeypatch: pytest.MonkeyPatch
) -> None:
    admin = hub.login("hub-admin")
    monkeypatch.setattr(control_api, "reconcile_runtime_state", lambda *_: None)
    assert admin.post("/api/catalog/apply", json={"project": "ludarium"}).status_code == 200

    def broken(*_: Any) -> None:
        raise ValueError("ContextForge gateway itworx-stitch tool inventory parity failed")

    monkeypatch.setattr(control_api, "reconcile_runtime_state", broken)
    with pytest.raises(ValueError, match="parity failed"):
        admin.post("/api/catalog/apply", json={"project": "ludarium"})

    applied, failed = hub.audit("catalog.apply")
    assert (applied.outcome, applied.error_code) == ("success", None)
    assert applied.sanitized_arguments == {
        "action": "catalog.apply",
        "project": "ludarium",
        "scope": "catalog",
    }
    assert applied.project_id is not None
    assert (failed.outcome, failed.error_code) == ("error", "CATALOG_APPLY_FAILED")


def test_a_scoped_catalog_apply_is_audited(hub: _Hub, monkeypatch: pytest.MonkeyPatch) -> None:
    admin = hub.login("hub-admin")
    plan = "a" * 64
    monkeypatch.setattr(control_api, "apply_project", lambda *_: {"accepted": True})
    path = "/api/catalog/projects/ludarium/apply"
    assert admin.post(path, json={"planHash": plan}).status_code == 200

    def refused(*_: Any) -> None:
        raise control_api.ProjectReconcileError("plan_changed", "plan changed")

    monkeypatch.setattr(control_api, "apply_project", refused)
    assert admin.post(path, json={"planHash": plan}).status_code == 409
    applied, failed = hub.audit("catalog.apply")
    assert applied.sanitized_arguments["planHash"] == plan
    assert applied.sanitized_arguments["scope"] == "project"
    assert (failed.outcome, failed.error_code) == ("error", "CATALOG_APPLY_CONFLICT")


def test_a_revoke_with_several_bindings_shows_on_the_audit_page(hub: _Hub) -> None:
    admin = hub.login("hub-admin")
    client_id = admin.post("/api/client-management", json=CLIENT).json()["client"]["id"]
    with hub.sessions() as session, session.begin():
        own = session.scalars(
            select(ClientBindingRow).where(ClientBindingRow.client_id.is_not(None))
        ).all()
        first = next(row for row in own if str(row.client_id) == client_id)
        other = session.scalars(
            select(control_api.VirtualServerRow).where(
                control_api.VirtualServerRow.enabled.is_(True),
                control_api.VirtualServerRow.id != first.virtual_server_id,
            )
        ).first()
        assert other is not None
        session.add(
            ClientBindingRow(
                workspace_id=first.workspace_id,
                project_id=other.project_id,
                client_id=first.client_id,
                virtual_server_id=other.id,
                enabled=True,
            )
        )
    assert admin.post(f"/api/client-management/{client_id}/revoke").status_code == 200

    rows = admin.get("/api/audit").json()["rows"]
    (revoke,) = [row for row in rows if row["name"] == "client.revoke"]
    assert revoke["project"] is None
    assert [row["name"] for row in admin.get("/api/audit?q=client.revoke").json()["rows"]] == [
        "client.revoke"
    ]
    scoped = admin.get("/api/audit?project=ludarium").json()["rows"]
    assert "client.revoke" not in {row["name"] for row in scoped}


# --- counts -------------------------------------------------------------


def test_the_24_hour_view_counts_every_event(hub: _Hub, tmp_path: Path) -> None:
    hub.add_event(age=timedelta(hours=3), count=5_100)
    hub.add_event(outcome="error", age=timedelta(minutes=1), count=7)
    hub.add_event(outcome="error", age=timedelta(hours=30))
    summary = operations_snapshot(hub.sessions, tmp_path / "backup-status.json")
    assert summary["audit24h"] == {"success": 5_100, "denied": 0, "error": 7, "rate_limited": 0}
    assert "TOOL_ERRORS" in {alert["code"] for alert in summary["alerts"]}
    assert "auditTruncated" not in summary
    hours = [bucket["hour"] for bucket in summary["trend"]]
    assert hours == sorted(hours)
    assert sum(bucket["success"] for bucket in summary["trend"]) == 5_100
    expected = (datetime.now(UTC) - timedelta(minutes=1)).replace(minute=0, second=0, microsecond=0)
    assert datetime.fromisoformat(hours[-1]) == expected


def test_the_hourly_count_groups_by_one_expression_on_postgresql() -> None:
    from sqlalchemy.dialects import postgresql

    hour = control_api._utc_hour(AuditEventRow.occurred_at, sqlite=False)
    statement = select(hour, AuditEventRow.outcome).group_by(hour, AuditEventRow.outcome)
    compiled = statement.compile(dialect=postgresql.psycopg.dialect())
    expression = """to_char(timezone('UTC', audit_events.occurred_at), 'YYYY-MM-DD"T"HH24')"""
    assert str(compiled).count(expression) == 2
    assert compiled.params == {}


def test_recent_denials_cover_the_last_24_hours(hub: _Hub) -> None:
    hub.add_event(outcome="denied", age=timedelta(days=200))
    hub.add_event(outcome="denied", age=timedelta(hours=2))
    hub.add_event(outcome="rate_limited", age=timedelta(hours=23))
    denials = hub.login("hub-viewer").get("/api/dashboard").json()["denials"]
    assert denials == {"count": 2, "window": "last 24 hours"}


def test_the_schema_version_is_the_applied_migration(hub: _Hub) -> None:
    viewer = hub.login("hub-viewer")
    assert viewer.get("/api/dashboard").json()["version"]["schema"] == "unknown"
    with hub.engine.begin() as connection:
        connection.execute(text("CREATE TABLE alembic_version (version_num VARCHAR(32))"))
        connection.execute(text("INSERT INTO alembic_version VALUES ('0007_work_outcomes')"))
    try:
        version = viewer.get("/api/dashboard").json()["version"]
        assert version["schema"] == "0007_work_outcomes"
    finally:
        with hub.engine.begin() as connection:
            connection.execute(text("DROP TABLE alembic_version"))


def test_recorded_connector_health_is_shown(hub: _Hub) -> None:
    from services.runtime.connector_health import record_connector_health

    updated = record_connector_health(
        hub.sessions,
        connector_type="gitea",
        healthy=True,
        latency_ms=12,
        error_code=None,
        # A worker cycle takes its 30-second pause plus the work itself.
        observed_at=datetime.now(UTC) - timedelta(seconds=100),
    )
    assert updated > 0
    readiness = hub.login("hub-viewer").get("/api/connectors/gitea-default").json()["readiness"]
    assert (readiness["source"], readiness["status"]) == ("persisted", "healthy")
    assert (readiness["reachable"], readiness["stale"]) == (True, False)


# --- health of the policy gate ------------------------------------------


@pytest.mark.parametrize(
    ("router", "worker", "expected"),
    [
        ("ready", "ready", "healthy"),
        ("not-ready", "ready", "unavailable"),
        ("down", "ready", "unavailable"),
        ("ready", "not-ready", "degraded"),
        ("ready", "down", "degraded"),
    ],
)
def test_the_policy_gate_state_is_measured(
    hub: _Hub, router: str, worker: str, expected: str
) -> None:
    def answer(state: str, **extra: str) -> httpx.Response | Exception:
        if state == "down":
            return httpx.ConnectError("refused")
        return httpx.Response(200 if state == "ready" else 503, json={"status": state, **extra})

    hub.components.answers = {
        "router.test": answer(router),
        "worker.test": answer(worker, detail="runtime-reconciliation:tool-inventory-parity"),
    }
    viewer = hub.login("hub-viewer")
    viewer.app.state.component_monitor.forget()  # type: ignore[attr-defined]
    health = viewer.get("/api/dashboard").json()["health"]
    assert health["hub"] == expected
    assert health["components"]["router"]["state"] == (
        "healthy" if router == "ready" else "unavailable"
    )
    assert health["components"]["worker"]["state"] == (
        "healthy" if worker == "ready" else "unavailable"
    )
    if worker == "not-ready":
        assert "tool-inventory-parity" in health["hubDetail"]


def test_an_unmeasured_policy_gate_is_unknown() -> None:
    from services.runtime.component_health import ComponentMonitor

    monitor = ComponentMonitor({"router": "", "worker": ""})
    observed = monitor.snapshot()
    assert {item["state"] for item in observed.values()} == {"unknown"}
    assert monitor.policy_gate(observed)[0] == "unknown"


# --- expired sessions ---------------------------------------------------


@pytest.mark.parametrize("method", ["GET", "POST"])
def test_an_expired_session_is_401_on_every_method(
    hub: _Hub, monkeypatch: pytest.MonkeyPatch, method: str
) -> None:
    viewer = hub.login("hub-viewer")

    def expired(*_: Any, **__: Any) -> Any:
        raise SessionExpired()

    path = "/api/dashboard" if method == "GET" else "/api/catalog/preview"
    body = None if method == "GET" else {"project": "ludarium"}
    with monkeypatch.context() as patch:
        patch.setattr(SessionStore, "get", expired)
        response = viewer.request(method, path, json=body)
    assert response.status_code == 401
    assert response.json()["detail"]["code"] == "session_expired"


def test_a_wrong_csrf_token_stays_403(hub: _Hub) -> None:
    viewer = hub.login("hub-viewer")
    response = viewer.post(
        "/api/catalog/preview", json={"project": "ludarium"}, headers={"X-CSRF-Token": "wrong"}
    )
    assert response.status_code == 403
    assert response.json()["detail"]["code"] == "csrf_failed"
