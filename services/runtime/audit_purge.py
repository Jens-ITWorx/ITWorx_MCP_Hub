"""Enforce audit retention: delete expired detail rows once their day's rollup is final.

The database still guards the boundary: in PostgreSQL the audit trigger refuses to
delete a row whose ``retention_until`` has not passed, and refuses every UPDATE.
"""

from __future__ import annotations

import os
from collections.abc import Callable
from datetime import UTC, datetime, time, timedelta

from sqlalchemy import delete, func, or_, select
from sqlalchemy.orm import Session

from packages.hub_policy.audit import RECORD_RETENTION, TOOL_INVOCATION_EVENT
from services.control_api.persistence.models import AnalyticsDayRow, AuditEventRow

# Keeps the worker's clock from running ahead of the database's now() in the trigger.
CLOCK_MARGIN = timedelta(minutes=5)
_DISABLED = {"0", "false", "no", "off"}


def purge_enabled() -> bool:
    return os.environ.get("HUB_AUDIT_PURGE_ENABLED", "true").strip().lower() not in _DISABLED


def purge_cutoff(session: Session) -> datetime | None:
    """Start of the first day whose rollup is not final, or None without any rollup yet."""
    first: datetime | None = session.scalar(
        select(func.min(AuditEventRow.occurred_at)).where(
            AuditEventRow.event_type == TOOL_INVOCATION_EVENT
        )
    )
    if first is None:
        return None
    final_days = set(
        session.scalars(select(AnalyticsDayRow.day).where(AnalyticsDayRow.final.is_(True)))
    )
    day = (first.astimezone(UTC) if first.tzinfo else first).date()
    while day in final_days:
        day += timedelta(days=1)
    return datetime.combine(day, time.min, tzinfo=UTC)


def purge_expired(
    sessions: Callable[[], Session],
    now: datetime,
    *,
    batch: int = 5000,
    max_batches: int = 4,
) -> int:
    """Delete up to ``batch * max_batches`` expired audit rows of final days, oldest first."""
    if not purge_enabled():
        return 0
    with sessions() as session:
        cutoff = purge_cutoff(session)
    if cutoff is None:
        return 0
    expired_before = now - CLOCK_MARGIN
    deleted = 0
    for _ in range(max_batches):
        with sessions() as session, session.begin():
            ids = list(
                session.scalars(
                    select(AuditEventRow.id)
                    .where(
                        AuditEventRow.retention_until < expired_before,
                        AuditEventRow.occurred_at < cutoff,
                        # Rows written before per-category retention carry +30 days
                        # whatever their type; records other than tool calls keep a year.
                        or_(
                            AuditEventRow.event_type == TOOL_INVOCATION_EVENT,
                            AuditEventRow.occurred_at < now - RECORD_RETENTION,
                        ),
                    )
                    .order_by(AuditEventRow.occurred_at, AuditEventRow.id)
                    .limit(batch)
                )
            )
            if ids:
                session.execute(delete(AuditEventRow).where(AuditEventRow.id.in_(ids)))
        deleted += len(ids)
        if len(ids) < batch:
            break
    return deleted
