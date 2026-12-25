"""Analytics jobs run at the end of every worker reconcile cycle, each on its own cadence.

The jobs never raise and never change the reconcile result: a failing job records its
error type in ``analytics_jobs`` and the others still run. A per-cycle time budget keeps
the native scheduler's 30-second rhythm; a job that does not fit waits for the next cycle.
"""

from __future__ import annotations

import logging
import time
from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from typing import Any

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from packages.hub_policy.audit import TOOL_INVOCATION_EVENT
from services.control_api.persistence.models import AnalyticsDayRow, AnalyticsJobRow, AuditEventRow
from services.runtime.analytics_rollups import run_rollups
from services.runtime.audit_purge import purge_expired
from services.runtime.work_outcomes import link_outcomes, refresh_repositories, worker_gitea_client

LOGGER = logging.getLogger(__name__)
CADENCES = {
    "repositories": timedelta(hours=6),
    "outcomes": timedelta(minutes=15),
    "rollups": timedelta(minutes=10),
    "purge": timedelta(minutes=10),
}
ROLLUP_DAYS_PER_CYCLE = 7
PURGE_BATCH = 5000
PURGE_BATCHES_PER_CYCLE = 4
# Set when the last purge used its whole budget, so the next cycle continues at once.
_more_purge_work = False

Sessions = Callable[[], Session]


def _as_utc(value: datetime) -> datetime:
    return value.astimezone(UTC) if value.tzinfo else value.replace(tzinfo=UTC)


def _rollup_backlog(sessions: Sessions, now: datetime) -> int:
    """Number of past days since the first tool call whose rollup is not final yet."""
    with sessions() as session:
        first = session.scalar(
            select(func.min(AuditEventRow.occurred_at)).where(
                AuditEventRow.event_type == TOOL_INVOCATION_EVENT
            )
        )
        if first is None:
            return 0
        first_day = _as_utc(first).date()
        final = session.scalar(
            select(func.count())
            .select_from(AnalyticsDayRow)
            .where(AnalyticsDayRow.final.is_(True), AnalyticsDayRow.day >= first_day)
        )
    return max(0, (now.date() - first_day).days - int(final or 0))


def _due(sessions: Sessions, job: str, now: datetime) -> bool:
    with sessions() as session:
        row = session.get(AnalyticsJobRow, job)
    if row is None or row.last_started_at is None:
        return True
    return now - _as_utc(row.last_started_at) >= CADENCES[job]


def _mark(sessions: Sessions, job: str, now: datetime, error: str | None) -> None:
    try:
        with sessions() as session, session.begin():
            row = session.get(AnalyticsJobRow, job) or AnalyticsJobRow(job=job)
            row.last_started_at = now
            row.last_finished_at = datetime.now(UTC)
            row.last_error = error[:200] if error else None
            session.add(row)
    except Exception as exc:  # the state table must not break the cycle either
        LOGGER.warning("analytics job state of %s not saved: %s", job, type(exc).__name__)


def run_analytics_jobs(
    sessions: Sessions, now: datetime, *, budget_seconds: float = 20.0
) -> dict[str, str]:
    """Run every due analytics job once; returns a status per job and never raises."""
    global _more_purge_work
    started = time.monotonic()
    result: dict[str, str] = {}
    client = None
    try:
        client = worker_gitea_client()
    except Exception as exc:
        LOGGER.warning("analytics Gitea client unavailable: %s", type(exc).__name__)

    def run(job: str, action: Callable[[], Any], *, force: bool = False) -> Any:
        if time.monotonic() - started > budget_seconds:
            result[job] = "deferred"
            return None
        try:
            if not force and not _due(sessions, job, now):
                result[job] = "not-due"
                return None
            value = action()
        except Exception as exc:
            name = type(exc).__name__
            LOGGER.warning("analytics job %s failed: %s", job, name)
            result[job] = f"error:{name}"
            _mark(sessions, job, now, name)
            return None
        result[job] = "ran"
        _mark(sessions, job, now, None)
        return value

    if client is None:
        result["repositories"] = result["outcomes"] = "disabled"
    else:
        gitea = client
        run("repositories", lambda: refresh_repositories(sessions, gitea, now))
        run(
            "outcomes",
            lambda: link_outcomes(sessions, gitea, now, deadline=started + budget_seconds),
        )

    try:
        backlog = _rollup_backlog(sessions, now)
    except Exception as exc:
        LOGGER.warning("analytics rollup backlog unknown: %s", type(exc).__name__)
        backlog = 0
    rollups = run(
        "rollups",
        lambda: run_rollups(sessions, now, max_days=ROLLUP_DAYS_PER_CYCLE),
        force=backlog > 0,
    )
    rollup_pending = int(rollups.get("pending", 0)) if isinstance(rollups, dict) else None
    pending = backlog if rollup_pending is None else rollup_pending
    if result["rollups"].startswith("error") or pending > 0:
        # Purging before every expired day has a final rollup would lose its counts.
        result["purge"] = "waiting-for-rollups"
    else:
        deleted = run(
            "purge",
            lambda: purge_expired(
                sessions, now, batch=PURGE_BATCH, max_batches=PURGE_BATCHES_PER_CYCLE
            ),
            force=_more_purge_work,
        )
        if result.get("purge") == "ran":
            _more_purge_work = deleted == PURGE_BATCH * PURGE_BATCHES_PER_CYCLE
            if deleted:
                LOGGER.info("audit retention: %d expired rows purged", deleted)
    return result
