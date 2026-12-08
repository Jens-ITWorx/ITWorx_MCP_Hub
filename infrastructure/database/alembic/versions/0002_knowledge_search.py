"""Add PostgreSQL lexical search indexes for project knowledge."""

from __future__ import annotations

from alembic import op

revision = "0002_knowledge_search"
down_revision = "0001_core_schema"
branch_labels = None
depends_on = None


def upgrade() -> None:
    bind = op.get_bind()
    if bind.dialect.name != "postgresql":
        return
    op.execute("CREATE EXTENSION IF NOT EXISTS pg_trgm")
    op.execute(
        "CREATE INDEX IF NOT EXISTS ix_knowledge_chunks_text_fts "
        "ON knowledge_chunks USING gin (to_tsvector('simple', text))"
    )
    op.execute(
        "CREATE INDEX IF NOT EXISTS ix_knowledge_documents_title_trgm "
        "ON knowledge_documents USING gin (title gin_trgm_ops)"
    )
    op.execute(
        "CREATE INDEX IF NOT EXISTS ix_knowledge_documents_external_ref_trgm "
        "ON knowledge_documents USING gin (external_ref gin_trgm_ops)"
    )


def downgrade() -> None:
    bind = op.get_bind()
    if bind.dialect.name != "postgresql":
        return
    op.execute("DROP INDEX IF EXISTS ix_knowledge_chunks_text_fts")
    op.execute("DROP INDEX IF EXISTS ix_knowledge_documents_title_trgm")
    op.execute("DROP INDEX IF EXISTS ix_knowledge_documents_external_ref_trgm")
