"""Persist the bounded retention deadline emitted by the governance audit lifecycle."""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op
from sqlalchemy import inspect

revision = "0004_audit_retention"
down_revision = "0003_policy_trace"
branch_labels = None
depends_on = None


def upgrade() -> None:
    columns = {column["name"] for column in inspect(op.get_bind()).get_columns("audit_events")}
    if "retention_until" not in columns:
        op.add_column(
            "audit_events",
            sa.Column("retention_until", sa.DateTime(timezone=True), nullable=True),
        )


def downgrade() -> None:
    op.drop_column("audit_events", "retention_until")
