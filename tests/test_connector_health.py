from __future__ import annotations

import json
import shutil
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest
from sqlalchemy import select

from services.control_api.persistence.db import Base, create_engine_from_url, session_factory
from services.control_api.persistence.models import ConnectorRow, ProjectRow, WorkspaceRow
from services.runtime import reconcile_cycle
from services.runtime.connector_health import record_connector_health
from services.runtime.state_sync import sync_runtime_state


def _sessions_with_gitea_connectors() -> Any:
    engine = create_engine_from_url("sqlite:///:memory:")
    Base.metadata.create_all(engine)
    sessions = session_factory(engine)
    with sessions() as session, session.begin():
        workspace = WorkspaceRow(slug="itworx", name="ITWorx")
        session.add(workspace)
        session.flush()
        project = ProjectRow(workspace_id=workspace.id, slug="hub", name="Hub")
        session.add(project)
        session.flush()
        for slug, enabled in (("gitea-on", True), ("gitea-off", False)):
            session.add(
                ConnectorRow(
                    workspace_id=workspace.id,
                    project_id=project.id,
                    type="gitea",
                    slug=slug,
                    enabled=enabled,
                )
            )
    return sessions


def _rows(sessions: Any) -> dict[str, ConnectorRow]:
    with sessions() as session:
        return {row.slug: row for row in session.scalars(select(ConnectorRow)).all()}


def test_records_healthy_probe_on_enabled_rows_only() -> None:
    sessions = _sessions_with_gitea_connectors()

    updated = record_connector_health(
        sessions,
        connector_type="gitea",
        healthy=True,
        latency_ms=42,
        error_code=None,
        observed_at=datetime(2026, 12, 22, tzinfo=UTC),
    )

    rows = _rows(sessions)
    assert updated == 1
    assert rows["gitea-on"].health_state == "healthy"
    assert rows["gitea-on"].latency_ms == 42
    assert rows["gitea-on"].last_check_at is not None
    assert rows["gitea-off"].health_state == "unconfigured"
    assert rows["gitea-off"].latency_ms is None


def _set_state(sessions: Any, slug: str, state: str) -> None:
    with sessions() as session, session.begin():
        row = session.scalars(select(ConnectorRow).where(ConnectorRow.slug == slug)).one()
        row.health_state = state


def _record(sessions: Any, *, healthy: bool) -> None:
    record_connector_health(
        sessions,
        connector_type="gitea",
        healthy=healthy,
        latency_ms=7 if healthy else None,
        error_code=None if healthy else "SYNTHETIC_PROBE_FAILED",
        observed_at=datetime(2026, 12, 22, tzinfo=UTC),
    )


def test_operator_states_survive_probe_but_observations_are_recorded() -> None:
    sessions = _sessions_with_gitea_connectors()
    for state in ("misconfigured", "disabled"):
        _set_state(sessions, "gitea-on", state)
        _record(sessions, healthy=True)
        row = _rows(sessions)["gitea-on"]
        assert row.health_state == state
        assert row.latency_ms == 7


def test_state_change_bumps_revision_but_repeat_probe_does_not() -> None:
    sessions = _sessions_with_gitea_connectors()
    before = _rows(sessions)["gitea-on"].revision
    _record(sessions, healthy=False)
    after_change = _rows(sessions)["gitea-on"].revision
    _record(sessions, healthy=False)
    after_repeat = _rows(sessions)["gitea-on"].revision
    assert after_change == before + 1
    assert after_repeat == after_change


def test_unavailable_recovers_to_healthy() -> None:
    sessions = _sessions_with_gitea_connectors()
    _record(sessions, healthy=False)
    _record(sessions, healthy=True)
    assert _rows(sessions)["gitea-on"].health_state == "healthy"


class _FailingMonitor:
    def probe(self) -> None:
        raise RuntimeError("Gitea synthetic readiness probe failed")


def test_sync_once_records_failure_and_reraises(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    sessions = _sessions_with_gitea_connectors()
    monkeypatch.setenv("HUB_OIDC_ISSUER", "https://issuer.example.test/")
    monkeypatch.setattr(reconcile_cycle, "reconcile_runtime_state", lambda *args: None)
    monkeypatch.setattr(
        reconcile_cycle, "reconcile_gitea_public_surface", lambda *args: {"status": "pass"}
    )

    with pytest.raises(RuntimeError, match="synthetic readiness probe failed"):
        reconcile_cycle.sync_once(object(), sessions, tmp_path, _FailingMonitor())  # type: ignore[arg-type]

    row = _rows(sessions)["gitea-on"]
    assert row.health_state == "unavailable"
    assert row.stable_error_code == "SYNTHETIC_PROBE_FAILED"
    assert row.latency_ms is None


ROOT = Path(__file__).resolve().parents[1]


def _sync(sessions: Any, catalog: Path = ROOT / "catalog") -> None:
    with sessions() as session, session.begin():
        sync_runtime_state(session, catalog, "https://issuer.example.test/")


def _gitea_rows(sessions: Any) -> dict[str, ConnectorRow]:
    with sessions() as session:
        return {
            slug: row
            for row, slug in session.execute(
                select(ConnectorRow, ProjectRow.slug)
                .join(ProjectRow, ProjectRow.id == ConnectorRow.project_id)
                .where(ConnectorRow.type == "gitea")
            ).tuples()
        }


def test_connectors_the_catalog_binds_have_a_row_to_record_health_on(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.setenv("MCP_CLIENT_BINDINGS_JSON", "[]")
    engine = create_engine_from_url("sqlite:///:memory:")
    Base.metadata.create_all(engine)
    sessions = session_factory(engine)
    _sync(sessions)
    rows = _gitea_rows(sessions)
    assert {"ludarium", "geointel", "gitea-all"} <= set(rows)
    assert {(row.enabled, row.health_state) for row in rows.values()} == {(True, "unconfigured")}

    _record(sessions, healthy=True)
    with sessions() as session, session.begin():
        session.get(ConnectorRow, rows["geointel"].id).health_state = "disabled"  # type: ignore[union-attr]
    # A later cycle keeps what was measured and what an operator decided.
    _sync(sessions)
    states = {slug: row.health_state for slug, row in _gitea_rows(sessions).items()}
    assert states.pop("geointel") == "disabled"
    assert set(states.values()) == {"healthy"}
    assert len(states) + 1 == len(rows)

    # What the catalog no longer binds is no longer reported as healthy.
    shutil.copytree(ROOT / "catalog", tmp_path / "catalog")
    shutil.copytree(ROOT / "contracts", tmp_path / "contracts")
    path = tmp_path / "catalog" / "projects" / "ludarium.yaml"
    document = json.loads(path.read_text(encoding="utf-8"))
    document["spec"]["connectorBindings"] = [
        item for item in document["spec"]["connectorBindings"] if item["ref"] != "gitea-default"
    ]
    path.write_text(json.dumps(document), encoding="utf-8")
    _sync(sessions, tmp_path / "catalog")
    assert {slug for slug, row in _gitea_rows(sessions).items() if not row.enabled} == {"ludarium"}
    engine.dispose()
