"""Create the Hub control-plane schema.

The metadata is deliberately Hub-only.  ContextForge has its own database and
its tables must never be imported into this migration.
"""

from __future__ import annotations

from alembic import op

from services.control_api.persistence.models import Base

revision = "0001_core_schema"
down_revision = None
branch_labels = None
depends_on = None


def upgrade() -> None:
    bind = op.get_bind()
    Base.metadata.create_all(bind=bind, checkfirst=True)
    if bind.dialect.name == "postgresql":
        op.execute(
            """
            CREATE OR REPLACE FUNCTION hub_prevent_audit_mutation()
            RETURNS trigger LANGUAGE plpgsql AS $$
            BEGIN
                RAISE EXCEPTION 'audit_events are append-only';
            END;
            $$;
            DROP TRIGGER IF EXISTS trg_audit_events_append_only ON audit_events;
            CREATE TRIGGER trg_audit_events_append_only
            BEFORE UPDATE OR DELETE ON audit_events
            FOR EACH ROW EXECUTE FUNCTION hub_prevent_audit_mutation();
            """
        )


def downgrade() -> None:
    bind = op.get_bind()
    if bind.dialect.name == "postgresql":
        op.execute("DROP TRIGGER IF EXISTS trg_audit_events_append_only ON audit_events")
        op.execute("DROP FUNCTION IF EXISTS hub_prevent_audit_mutation()")
    Base.metadata.drop_all(bind=bind, checkfirst=True)
