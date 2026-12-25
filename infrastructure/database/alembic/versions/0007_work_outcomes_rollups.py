"""Add work outcomes, daily usage rollups and enforced audit retention.

Audit events stay append-only: UPDATE is always refused and DELETE only for a
row whose retention_until has passed. Work outcomes are append-only as well.
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op

from services.control_api.persistence.models import Base

revision = "0007_work_outcomes_rollups"
down_revision = "0006_audit_attribution"
branch_labels = None
depends_on = None

# Creation order respects nothing but readability: the tables have no foreign keys.
TABLES = (
    "work_outcomes",
    "usage_rollups_daily",
    "usage_work_keys_daily",
    "analytics_days",
    "analytics_repositories",
    "analytics_jobs",
)

_RETENTION_GUARD = """
CREATE OR REPLACE FUNCTION hub_prevent_audit_mutation()
RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF TG_OP = 'DELETE'
       AND OLD.retention_until IS NOT NULL
       AND OLD.retention_until < now()
       -- Rows from before per-category retention carry +30 days whatever their type:
       -- only tool invocations, or rows past the 365-day record retention, may go.
       AND (OLD.event_type = 'mcp.tool.invoked'
            OR OLD.occurred_at < now() - interval '365 days') THEN
        RETURN OLD;
    END IF;
    RAISE EXCEPTION 'audit_events are append-only';
END;
$$;
"""

_APPEND_ONLY_GUARD = """
CREATE OR REPLACE FUNCTION hub_prevent_audit_mutation()
RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    RAISE EXCEPTION 'audit_events are append-only';
END;
$$;
"""

_OUTCOME_GUARD = """
CREATE OR REPLACE FUNCTION hub_prevent_work_outcome_mutation()
RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    RAISE EXCEPTION 'work_outcomes are append-only';
END;
$$;
DROP TRIGGER IF EXISTS trg_work_outcomes_append_only ON work_outcomes;
CREATE TRIGGER trg_work_outcomes_append_only
BEFORE UPDATE OR DELETE ON work_outcomes
FOR EACH ROW EXECUTE FUNCTION hub_prevent_work_outcome_mutation();
"""


def upgrade() -> None:
    # 0001 creates current Base.metadata on a fresh installation, which already
    # holds these tables; existing installations get them here.
    bind = op.get_bind()
    for name in TABLES:
        Base.metadata.tables[name].create(bind=bind, checkfirst=True)
    if bind.dialect.name == "postgresql":
        op.execute(_RETENTION_GUARD)
        op.execute(_OUTCOME_GUARD)


def downgrade() -> None:
    bind = op.get_bind()
    if bind.dialect.name == "postgresql":
        op.execute("DROP TRIGGER IF EXISTS trg_work_outcomes_append_only ON work_outcomes")
        op.execute("DROP FUNCTION IF EXISTS hub_prevent_work_outcome_mutation()")
        op.execute(_APPEND_ONLY_GUARD)
    for name in reversed(TABLES):
        if sa.inspect(bind).has_table(name):
            op.drop_table(name)
