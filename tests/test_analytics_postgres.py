from __future__ import annotations

import os
import unittest
from datetime import UTC, datetime, timedelta
from pathlib import Path
from uuid import uuid4

from alembic import command
from alembic.config import Config
from sqlalchemy import delete, select, text, update
from sqlalchemy.exc import DBAPIError

from packages.hub_policy.audit import TOOL_INVOCATION_EVENT
from services.control_api.persistence.db import create_engine_from_url, session_factory
from services.control_api.persistence.models import (
    AnalyticsDayRow,
    AuditEventRow,
    WorkOutcomeRow,
    WorkspaceRow,
)
from services.runtime.analytics_rollups import run_rollups
from services.runtime.audit_purge import purge_expired
from services.runtime.control_api import operations_snapshot


@unittest.skipUnless(
    os.getenv("WP030_DATABASE_URL"),
    "set WP030_DATABASE_URL to run the disposable PostgreSQL acceptance test",
)
class AnalyticsPostgresTests(unittest.TestCase):
    def setUp(self) -> None:
        url = os.environ["WP030_DATABASE_URL"]
        config = Config("infrastructure/database/alembic.ini")
        config.set_main_option("sqlalchemy.url", url)
        command.upgrade(config, "head")
        self.engine = create_engine_from_url(url)
        self.addCleanup(self.engine.dispose)
        self.factory = session_factory(self.engine)
        self.workspace_id = uuid4()
        with self.factory() as session, session.begin():
            session.add(
                WorkspaceRow(
                    id=self.workspace_id,
                    slug=f"pg-{self.workspace_id.hex[:12]}",
                    name="Analytics acceptance workspace",
                    status="active",
                )
            )

    def _event(self, retention_until: datetime | None) -> AuditEventRow:
        return AuditEventRow(
            workspace_id=self.workspace_id,
            trace_id=f"retention-{uuid4().hex[:8]}",
            event_type="mcp.tool.invoked",
            outcome="success",
            sanitized_arguments={},
            retention_until=retention_until,
        )

    def test_audit_delete_allowed_only_after_retention(self) -> None:
        now = datetime.now(UTC)
        expired, fresh, unset = (
            self._event(now - timedelta(days=1)),
            self._event(now + timedelta(days=1)),
            self._event(None),
        )
        with self.factory() as session, session.begin():
            session.add_all([expired, fresh, unset])
        with self.factory() as session, session.begin():
            session.execute(delete(AuditEventRow).where(AuditEventRow.id == expired.id))
        for row in (fresh, unset):
            with self.factory() as session:
                with self.assertRaises(DBAPIError):
                    session.execute(delete(AuditEventRow).where(AuditEventRow.id == row.id))
                session.rollback()
        with self.factory() as session:
            with self.assertRaises(DBAPIError):
                session.execute(
                    update(AuditEventRow)
                    .where(AuditEventRow.id == fresh.id)
                    .values(outcome="tampered")
                )
            session.rollback()
        with self.factory() as session:
            remaining = set(
                session.scalars(
                    select(AuditEventRow.id).where(
                        AuditEventRow.id.in_([expired.id, fresh.id, unset.id])
                    )
                )
            )
        self.assertEqual(remaining, {fresh.id, unset.id})

    def test_work_outcomes_append_only(self) -> None:
        outcome = WorkOutcomeRow(
            repository_ref=f"pg-{uuid4().hex[:8]}",
            pull_request=1,
            kind="pr_merged",
            observed_at=datetime.now(UTC),
        )
        with self.factory() as session, session.begin():
            session.add(outcome)
        for statement in (
            update(WorkOutcomeRow).where(WorkOutcomeRow.id == outcome.id).values(kind="ci_failed"),
            delete(WorkOutcomeRow).where(WorkOutcomeRow.id == outcome.id),
        ):
            with self.factory() as session:
                with self.assertRaises(DBAPIError):
                    session.execute(statement)
                session.rollback()

    def test_rollup_then_purge_through_the_trigger(self) -> None:
        with self.factory() as session, session.begin():
            session.execute(delete(AnalyticsDayRow))
            session.execute(
                delete(AuditEventRow).where(
                    AuditEventRow.retention_until < datetime.now(UTC),
                    AuditEventRow.event_type == TOOL_INVOCATION_EVENT,
                )
            )
        now = datetime.now(UTC)
        old = now - timedelta(days=40)
        events = [self._event(old + timedelta(days=30)) for _ in range(3)]
        events.append(self._event(now + timedelta(days=30)))
        for event in events[:3]:
            event.occurred_at = old
        with self.factory() as session, session.begin():
            session.add_all(events)
        while run_rollups(self.factory, now, max_days=50)["pending"]:
            pass
        with self.factory() as session:
            self.assertTrue(session.get(AnalyticsDayRow, old.date()).final)
        self.assertEqual(purge_expired(self.factory, now), 3)
        with self.factory() as session:
            ids = set(session.scalars(select(AuditEventRow.id)))
        self.assertNotIn(events[0].id, ids)
        self.assertIn(events[3].id, ids)

    def test_trigger_keeps_other_event_types_for_a_year(self) -> None:
        now = datetime.now(UTC)
        record = self._event(now - timedelta(days=10))
        record.event_type = "client.revoke"
        record.occurred_at = now - timedelta(days=40)
        with self.factory() as session, session.begin():
            session.add(record)
        with self.factory() as session:
            with self.assertRaises(DBAPIError):
                session.execute(delete(AuditEventRow).where(AuditEventRow.id == record.id))
            session.rollback()

    def test_the_last_day_is_counted_per_utc_hour(self) -> None:
        def counts() -> tuple[dict[str, int], dict[str, dict[str, int]]]:
            snapshot = operations_snapshot(self.factory, Path("no-backup-status.json"))
            return snapshot["audit24h"], {row.pop("hour"): row for row in snapshot["trend"]}

        before, _ = counts()
        now = datetime.now(UTC)
        events = []
        for age, outcome in ((0, "success"), (0, "denied"), (3, "success"), (30, "success")):
            event = self._event(now + timedelta(days=30))
            event.occurred_at = now - timedelta(hours=age)
            event.outcome = outcome
            events.append(event)
        with self.factory() as session, session.begin():
            # A session in another time zone must still report UTC hours.
            session.execute(text("SET LOCAL TIME ZONE 'Asia/Tokyo'"))
            session.add_all(events)
        after, trend = counts()
        self.assertEqual(after["success"] - before["success"], 2)
        self.assertEqual(after["denied"] - before["denied"], 1)
        hour = (now - timedelta(hours=3)).strftime("%Y-%m-%dT%H:00:00+00:00")
        self.assertGreaterEqual(trend[hour]["success"], 1)


if __name__ == "__main__":
    unittest.main()
