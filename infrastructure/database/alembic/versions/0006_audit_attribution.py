"""Add indexed work-attribution columns to audit events."""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op

revision = "0006_audit_attribution"
down_revision = "0005_rombuilder_checkpoint"
branch_labels = None
depends_on = None

_INDEX = "ix_audit_events_repository_ref_occurred_at"


def _columns() -> tuple[sa.Column[object], ...]:
    return (
        sa.Column("repository_ref", sa.String(300), nullable=True),
        sa.Column("branch", sa.String(300), nullable=True),
        sa.Column("pull_request", sa.Integer(), nullable=True),
        sa.Column("commit_sha", sa.String(40), nullable=True),
    )


def upgrade() -> None:
    # 0001 creates current Base.metadata on a fresh installation, which already
    # carries these columns. Existing installations get them here; rows keep
    # their values and the new columns stay null for history.
    inspector = sa.inspect(op.get_bind())
    existing = {column["name"] for column in inspector.get_columns("audit_events")}
    for column in _columns():
        if column.name not in existing:
            op.add_column("audit_events", column)
    indexes = {index["name"] for index in inspector.get_indexes("audit_events")}
    if _INDEX not in indexes:
        op.create_index(_INDEX, "audit_events", ["repository_ref", "occurred_at"])


def downgrade() -> None:
    op.drop_index(_INDEX, table_name="audit_events")
    with op.batch_alter_table("audit_events") as batch:
        for column in reversed(_columns()):
            batch.drop_column(column.name)
