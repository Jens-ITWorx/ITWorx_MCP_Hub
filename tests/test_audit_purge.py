from __future__ import annotations

from datetime import UTC, date, datetime, timedelta
from typing import Any

import pytest
from sqlalchemy import select

from services.control_api.persistence.db import Base, create_engine_from_url, session_factory
from services.control_api.persistence.models import AnalyticsDayRow, AuditEventRow, WorkspaceRow
from services.runtime.audit_purge import purge_expired

NOW = datetime(2026, 12, 22, 12, tzinfo=UTC)


def _sessions(events_per_day: dict[date, int], *, expired: bool = True) -> Any:
    engine = create_engine_from_url("sqlite:///:memory:")
    Base.metadata.create_all(engine)
    sessions = session_factory(engine)
    with sessions() as session, session.begin():
        workspace = WorkspaceRow(slug="itworx", name="ITWorx")
        session.add(workspace)
        session.flush()
        for day, count in events_per_day.items():
            for index in range(count):
                occurred = datetime(day.year, day.month, day.day, 8, tzinfo=UTC) + timedelta(
                    seconds=index
                )
                session.add(
                    AuditEventRow(
                        occurred_at=occurred,
                        trace_id=f"{day}-{index}",
                        workspace_id=workspace.id,
                        event_type="mcp.tool.invoked",
                        outcome="success",
                        retention_until=NOW - timedelta(days=1) if expired else NOW + timedelta(1),
                    )
                )
    return sessions


def _mark(sessions: Any, *days: date, final: bool = True) -> None:
    with sessions() as session, session.begin():
        for day in days:
            session.add(AnalyticsDayRow(day=day, event_count=0, computed_at=NOW, final=final))


def _remaining_days(sessions: Any) -> dict[date, int]:
    with sessions() as session:
        days: dict[date, int] = {}
        for occurred in session.scalars(select(AuditEventRow.occurred_at)):
            days[occurred.date()] = days.get(occurred.date(), 0) + 1
        return days


def test_purge_skips_rows_of_non_final_days() -> None:
    first, second, third = date(2026, 11, 1), date(2026, 11, 2), date(2026, 11, 3)
    sessions = _sessions({first: 2, second: 2, third: 2})
    _mark(sessions, first, third)
    _mark(sessions, second, final=False)
    assert purge_expired(sessions, NOW) == 2
    assert _remaining_days(sessions) == {second: 2, third: 2}


def test_purge_skips_unexpired_rows() -> None:
    day = date(2026, 11, 1)
    sessions = _sessions({day: 3}, expired=False)
    _mark(sessions, day)
    assert purge_expired(sessions, NOW) == 0
    assert _remaining_days(sessions) == {day: 3}


def test_purge_nothing_without_rollups() -> None:
    sessions = _sessions({date(2026, 11, 1): 3})
    assert purge_expired(sessions, NOW) == 0


def test_purge_respects_batch_budget() -> None:
    days = [date(2026, 11, 1), date(2026, 11, 2)]
    sessions = _sessions(dict.fromkeys(days, 5))
    _mark(sessions, *days)
    assert purge_expired(sessions, NOW, batch=3, max_batches=2) == 6
    assert sum(_remaining_days(sessions).values()) == 4
    assert purge_expired(sessions, NOW, batch=3, max_batches=2) == 4
    assert _remaining_days(sessions) == {}


def test_purge_disabled_by_env(monkeypatch: pytest.MonkeyPatch) -> None:
    day = date(2026, 11, 1)
    sessions = _sessions({day: 2})
    _mark(sessions, day)
    monkeypatch.setenv("HUB_AUDIT_PURGE_ENABLED", "false")
    assert purge_expired(sessions, NOW) == 0
    monkeypatch.setenv("HUB_AUDIT_PURGE_ENABLED", "true")
    assert purge_expired(sessions, NOW) == 2


def test_purge_keeps_other_event_types_for_a_year() -> None:
    """Rows written before per-category retention carry +30d whatever their type."""
    day = date(2026, 11, 1)
    sessions = _sessions({day: 1})
    with sessions() as session, session.begin():
        workspace_id = session.scalars(select(WorkspaceRow.id)).one()
        for trace, occurred in (
            ("recent-revoke", NOW - timedelta(days=40)),
            ("old-revoke", NOW - timedelta(days=400)),
        ):
            session.add(
                AuditEventRow(
                    occurred_at=occurred,
                    trace_id=trace,
                    workspace_id=workspace_id,
                    event_type="client.revoke",
                    outcome="success",
                    retention_until=occurred + timedelta(days=30),
                )
            )
    _mark(sessions, *(date(2026, 11, 1) + timedelta(days=offset) for offset in range(60)))
    purge_expired(sessions, NOW)
    with sessions() as session:
        kept = set(session.scalars(select(AuditEventRow.trace_id)))
    assert kept == {"recent-revoke"}
