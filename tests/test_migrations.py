from __future__ import annotations

import tempfile
import unittest
from pathlib import Path
from typing import Any

from alembic import command
from alembic.config import Config
from sqlalchemy import inspect, select, text

from services.control_api.persistence.db import Base, create_engine_from_url, session_factory
from services.control_api.persistence.models import (
    RomBuilderActivationCheckpointRow,
    WorkspaceRow,
)

EXISTING_TABLES = {
    "workspaces",
    "projects",
    "environments",
    "connectors",
    "risk_classes",
    "capabilities",
    "tool_definitions",
    "virtual_servers",
    "virtual_server_capabilities",
    "clients",
    "client_bindings",
    "policies",
    "policy_decisions",
    "reconcile_runs",
    "operations",
    "approvals",
    "audit_events",
    "knowledge_sources",
    "knowledge_documents",
    "knowledge_chunks",
}
CHECKPOINT_TABLE = "rombuilder_activation_checkpoint"
ATTRIBUTION_COLUMNS = {"repository_ref", "branch", "pull_request", "commit_sha"}
ATTRIBUTION_INDEX = "ix_audit_events_repository_ref_occurred_at"
ANALYTICS_TABLES = {
    "work_outcomes",
    "usage_rollups_daily",
    "usage_work_keys_daily",
    "analytics_days",
    "analytics_repositories",
    "analytics_jobs",
}


def _drop_attribution_columns(engine: Any) -> None:
    """0001 builds current metadata; reproduce a real pre-0006 audit table."""
    with engine.begin() as connection:
        connection.execute(text(f"DROP INDEX IF EXISTS {ATTRIBUTION_INDEX}"))
        for column in sorted(ATTRIBUTION_COLUMNS):
            connection.execute(text(f"ALTER TABLE audit_events DROP COLUMN {column}"))


class MigrationTests(unittest.TestCase):
    def _config(self, database_path: Path) -> Config:
        config = Config("infrastructure/database/alembic.ini")
        config.set_main_option("sqlalchemy.url", f"sqlite:///{database_path.as_posix()}")
        return config

    def test_empty_upgrade_downgrade_and_reupgrade(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "migration.db"
            config = self._config(path)
            command.upgrade(config, "head")
            engine = create_engine_from_url(f"sqlite:///{path}")
            self.assertIn("workspaces", inspect(engine).get_table_names())
            self.assertIn(
                "retention_until",
                {column["name"] for column in inspect(engine).get_columns("audit_events")},
            )
            self.assertEqual(
                set(Base.metadata.tables), EXISTING_TABLES | {CHECKPOINT_TABLE} | ANALYTICS_TABLES
            )
            self.assertEqual(
                set(inspect(engine).get_table_names()),
                EXISTING_TABLES | {CHECKPOINT_TABLE, "alembic_version"} | ANALYTICS_TABLES,
            )
            with session_factory(engine)() as session:
                self.assertEqual(
                    session.scalars(select(RomBuilderActivationCheckpointRow)).all(), []
                )
            command.downgrade(config, "base")
            self.assertNotIn("workspaces", inspect(engine).get_table_names())
            engine.dispose()
            command.upgrade(config, "head")
            engine = create_engine_from_url(f"sqlite:///{path}")
            with session_factory(engine)() as session:
                self.assertEqual(session.scalars(select(WorkspaceRow)).all(), [])
                self.assertEqual(
                    session.scalars(select(RomBuilderActivationCheckpointRow)).all(), []
                )
            engine.dispose()

    def test_checkpoint_incremental_upgrade_and_downgrade_preserve_existing_tables(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "existing.db"
            config = self._config(path)
            command.upgrade(config, "0004_audit_retention")
            engine = create_engine_from_url(f"sqlite:///{path}")
            # 0001 uses current metadata; remove only the new table to reproduce
            # an actual pre-0005 installation before exercising its creation path.
            Base.metadata.tables[CHECKPOINT_TABLE].drop(engine)
            _drop_attribution_columns(engine)
            with session_factory(engine)() as session, session.begin():
                session.add(WorkspaceRow(slug="preserved", name="Preserved workspace"))
            before_columns = {
                table: inspect(engine).get_columns(table) for table in EXISTING_TABLES
            }
            command.upgrade(config, "head")
            self.assertIn(CHECKPOINT_TABLE, inspect(engine).get_table_names())
            self.assertEqual(
                {column["name"] for column in inspect(engine).get_columns(CHECKPOINT_TABLE)},
                {"id", "generation", "activation_id", "receipt_sha256", "rollback_receipt_sha256"},
            )
            with session_factory(engine)() as session:
                self.assertEqual(
                    session.scalars(select(RomBuilderActivationCheckpointRow)).all(), []
                )
            command.downgrade(config, "0004_audit_retention")
            self.assertEqual(
                set(inspect(engine).get_table_names()), EXISTING_TABLES | {"alembic_version"}
            )
            for table in EXISTING_TABLES:
                self.assertEqual(
                    [
                        (item["name"], str(item["type"]), item["nullable"])
                        for item in before_columns[table]
                    ],
                    [
                        (item["name"], str(item["type"]), item["nullable"])
                        for item in inspect(engine).get_columns(table)
                    ],
                )
            with session_factory(engine)() as session:
                self.assertEqual(session.scalars(select(WorkspaceRow.slug)).all(), ["preserved"])
            command.upgrade(config, "head")
            with session_factory(engine)() as session:
                self.assertEqual(
                    session.scalars(select(RomBuilderActivationCheckpointRow)).all(), []
                )
            engine.dispose()

    def test_audit_attribution_upgrade_keeps_existing_rows(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "existing.db"
            config = self._config(path)
            command.upgrade(config, "0005_rombuilder_checkpoint")
            engine = create_engine_from_url(f"sqlite:///{path}")
            _drop_attribution_columns(engine)
            with session_factory(engine)() as session, session.begin():
                session.add(WorkspaceRow(slug="preserved", name="Preserved workspace"))
            with engine.begin() as connection:
                workspace_id = connection.execute(text("SELECT id FROM workspaces")).scalar_one()
                connection.execute(
                    text(
                        "INSERT INTO audit_events (id, occurred_at, trace_id, workspace_id,"
                        " event_type, matched_rule_ids, policy_trace, sanitized_arguments,"
                        " outcome) VALUES ('00000000000000000000000000000001',"
                        " '2026-12-01 00:00:00', 'trace-kept', :workspace_id,"
                        " 'mcp.tool.invoked', '[]', '[]', '{}', 'success')"
                    ),
                    {"workspace_id": workspace_id},
                )
            command.upgrade(config, "head")
            columns = {column["name"] for column in inspect(engine).get_columns("audit_events")}
            self.assertTrue(ATTRIBUTION_COLUMNS <= columns)
            self.assertIn(
                ATTRIBUTION_INDEX,
                {index["name"] for index in inspect(engine).get_indexes("audit_events")},
            )
            with engine.connect() as connection:
                row = connection.execute(
                    text(
                        "SELECT trace_id, repository_ref, branch, pull_request, commit_sha"
                        " FROM audit_events"
                    )
                ).one()
            self.assertEqual(tuple(row), ("trace-kept", None, None, None, None))
            command.downgrade(config, "0005_rombuilder_checkpoint")
            columns = {column["name"] for column in inspect(engine).get_columns("audit_events")}
            self.assertFalse(ATTRIBUTION_COLUMNS & columns)
            engine.dispose()

    def test_work_outcomes_upgrade_keeps_audit_rows(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "existing.db"
            config = self._config(path)
            command.upgrade(config, "0006_audit_attribution")
            engine = create_engine_from_url(f"sqlite:///{path}")
            # 0001 builds current metadata; remove the 0007 tables to reproduce
            # a real installation at 0006.
            for table in ANALYTICS_TABLES:
                Base.metadata.tables[table].drop(engine)
            with session_factory(engine)() as session, session.begin():
                session.add(WorkspaceRow(slug="preserved", name="Preserved workspace"))
            with engine.begin() as connection:
                workspace_id = connection.execute(text("SELECT id FROM workspaces")).scalar_one()
                connection.execute(
                    text(
                        "INSERT INTO audit_events (id, occurred_at, trace_id, workspace_id,"
                        " event_type, matched_rule_ids, policy_trace, sanitized_arguments,"
                        " outcome) VALUES ('00000000000000000000000000000002',"
                        " '2026-12-01 00:00:00', 'trace-kept', :workspace_id,"
                        " 'mcp.tool.invoked', '[]', '[]', '{}', 'success')"
                    ),
                    {"workspace_id": workspace_id},
                )
            command.upgrade(config, "head")
            self.assertTrue(ANALYTICS_TABLES <= set(inspect(engine).get_table_names()))
            with engine.connect() as connection:
                kept = connection.execute(text("SELECT trace_id FROM audit_events")).scalars()
                self.assertEqual(list(kept), ["trace-kept"])
            command.downgrade(config, "0006_audit_attribution")
            self.assertFalse(ANALYTICS_TABLES & set(inspect(engine).get_table_names()))
            with engine.connect() as connection:
                kept = connection.execute(text("SELECT trace_id FROM audit_events")).scalars()
                self.assertEqual(list(kept), ["trace-kept"])
            engine.dispose()


if __name__ == "__main__":
    unittest.main()
