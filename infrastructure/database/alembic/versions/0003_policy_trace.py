"""Persist explainable policy traces for decisions and invocation audit events."""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op
from sqlalchemy import inspect

revision = "0003_policy_trace"
down_revision = "0002_knowledge_search"
branch_labels = None
depends_on = None


def upgrade() -> None:
    inspector = inspect(op.get_bind())
    if "decision_trace" not in {
        column["name"] for column in inspector.get_columns("policy_decisions")
    }:
        op.add_column(
            "policy_decisions",
            sa.Column("decision_trace", sa.JSON(), nullable=False, server_default="[]"),
        )
    if "policy_trace" not in {column["name"] for column in inspector.get_columns("audit_events")}:
        op.add_column(
            "audit_events",
            sa.Column("policy_trace", sa.JSON(), nullable=False, server_default="[]"),
        )


def downgrade() -> None:
    op.drop_column("audit_events", "policy_trace")
    op.drop_column("policy_decisions", "decision_trace")
