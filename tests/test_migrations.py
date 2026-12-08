from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from alembic import command
from alembic.config import Config
from sqlalchemy import inspect, select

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
            self.assertEqual(set(Base.metadata.tables), EXISTING_TABLES | {CHECKPOINT_TABLE})
            self.assertEqual(
                set(inspect(engine).get_table_names()),
                EXISTING_TABLES | {CHECKPOINT_TABLE, "alembic_version"},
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


if __name__ == "__main__":
    unittest.main()
