"""Add a schema-only singleton watermark for managed ROMbuilder activation."""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op

revision = "0005_rombuilder_checkpoint"
down_revision = "0004_audit_retention"
branch_labels = None
depends_on = None


def upgrade() -> None:
    # 0001 creates current Base.metadata on a fresh installation. Existing
    # installations still need this table; neither path creates bootstrap state.
    if sa.inspect(op.get_bind()).has_table("rombuilder_activation_checkpoint"):
        return
    op.create_table(
        "rombuilder_activation_checkpoint",
        sa.Column("id", sa.Integer(), primary_key=True, autoincrement=False),
        sa.Column("generation", sa.BigInteger(), nullable=False),
        sa.Column("activation_id", sa.String(32), nullable=False),
        sa.Column("receipt_sha256", sa.String(64), nullable=False),
        sa.Column("rollback_receipt_sha256", sa.String(64), nullable=True),
        sa.CheckConstraint("id = 1", name="ck_rombuilder_checkpoint_singleton"),
        sa.CheckConstraint("generation > 0", name="ck_rombuilder_checkpoint_generation"),
        sa.CheckConstraint(
            "length(activation_id) = 32", name="ck_rombuilder_checkpoint_activation"
        ),
        sa.CheckConstraint("length(receipt_sha256) = 64", name="ck_rombuilder_checkpoint_receipt"),
        sa.CheckConstraint(
            "rollback_receipt_sha256 IS NULL OR length(rollback_receipt_sha256) = 64",
            name="ck_rombuilder_checkpoint_rollback",
        ),
    )


def downgrade() -> None:
    op.drop_table("rombuilder_activation_checkpoint")
