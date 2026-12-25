"""Daily usage rollups of governed tool calls, with the outcome of the work they touched.

A rollup row counts the calls of one UTC day per project, repository, tool and client.
The branches and pull requests those calls worked on are kept as work keys, so the
outcome counts can be refreshed from ``work_outcomes`` long after the raw audit events
are purged. A day is final one hour after it ends and is never recomputed after that.
"""

from __future__ import annotations

import math
from collections import Counter, defaultdict
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from datetime import UTC, date, datetime, time, timedelta
from typing import Any
from uuid import UUID

from sqlalchemy import delete, func, select
from sqlalchemy.orm import Session

from packages.hub_policy.audit import TOOL_INVOCATION_EVENT
from services.control_api.persistence.models import (
    NIL_UUID,
    AnalyticsDayRow,
    AnalyticsRepositoryRow,
    AuditEventRow,
    UsageRollupRow,
    UsageWorkKeyRow,
    WorkOutcomeRow,
)

FINAL_GRACE = timedelta(hours=1)
OUTCOME_WINDOW = timedelta(days=30)
TOP_ERROR_CODES = 5
OUTCOME_COLUMNS = ("prs_merged", "prs_closed_unmerged", "ci_passed", "ci_failed", "reverted")

Sessions = Callable[[], Session]
RollupKey = tuple[date, UUID, str, str, UUID]


def _repository_canon(session: Session) -> Callable[[str], tuple[str, str | None]]:
    """Map a recorded repository (ref or owner/name) to its connector ref and default branch."""
    rows = list(session.scalars(select(AnalyticsRepositoryRow)))
    by_ref = {row.repository_ref: row for row in rows}
    by_name = {f"{row.owner}/{row.name}".casefold(): row for row in rows}

    def canon(recorded: str) -> tuple[str, str | None]:
        row = by_ref.get(recorded) or by_name.get(recorded.casefold())
        return (row.repository_ref, row.default_branch) if row is not None else (recorded, None)

    return canon


@dataclass
class _Group:
    durations: list[int] = field(default_factory=list)
    outcomes: Counter[str] = field(default_factory=Counter)
    errors: Counter[str] = field(default_factory=Counter)
    branches: set[str] = field(default_factory=set)
    pull_requests: set[int] = field(default_factory=set)
    work_keys: set[tuple[str, int]] = field(default_factory=set)


def _day_bounds(day: date) -> tuple[datetime, datetime]:
    start = datetime.combine(day, time.min, tzinfo=UTC)
    return start, start + timedelta(days=1)


def _nearest_rank(values: list[int], percentile: float) -> int | None:
    if not values:
        return None
    ordered = sorted(values)
    return ordered[max(0, math.ceil(percentile * len(ordered)) - 1)]


def _as_utc(value: datetime) -> datetime:
    return value.astimezone(UTC) if value.tzinfo else value.replace(tzinfo=UTC)


def compute_day(sessions: Sessions, day: date, now: datetime) -> int:
    """Recompute the rollup and work keys of one UTC day; returns its tool-call count."""
    start, end = _day_bounds(day)
    groups: dict[RollupKey, _Group] = defaultdict(_Group)
    with sessions() as session, session.begin():
        existing = session.get(AnalyticsDayRow, day)
        if existing is not None and existing.final:
            # Its detail may already be purged: a recompute would shrink the counts.
            return existing.event_count
        canon = _repository_canon(session)
        rows = session.execute(
            select(
                AuditEventRow.project_id,
                AuditEventRow.repository_ref,
                AuditEventRow.tool_name,
                AuditEventRow.client_id,
                AuditEventRow.outcome,
                AuditEventRow.duration_ms,
                AuditEventRow.error_code,
                AuditEventRow.branch,
                AuditEventRow.pull_request,
            ).where(
                AuditEventRow.event_type == TOOL_INVOCATION_EVENT,
                AuditEventRow.occurred_at >= start,
                AuditEventRow.occurred_at < end,
            )
        )
        count = 0
        for project_id, recorded, tool, client, outcome, duration, error, raw_branch, pr in rows:
            count += 1
            repository, default_branch = canon(recorded) if recorded else ("", None)
            # A ref argument naming the default branch is not work on a branch of its own.
            branch = raw_branch if raw_branch and raw_branch != default_branch else None
            group = groups[
                (day, project_id or NIL_UUID, repository or "", tool or "", client or NIL_UUID)
            ]
            group.outcomes[outcome] += 1
            if duration is not None:
                group.durations.append(duration)
            if error:
                group.errors[error] += 1
            if repository and (branch or pr):
                group.branches.update([branch] if branch else [])
                group.pull_requests.update([pr] if pr else [])
                group.work_keys.add((branch or "", pr or 0))
        session.execute(delete(UsageRollupRow).where(UsageRollupRow.day == day))
        session.execute(delete(UsageWorkKeyRow).where(UsageWorkKeyRow.day == day))
        for key, group in groups.items():
            session.add(_rollup_row(key, group, now))
            for branch, pull_request in group.work_keys:
                session.add(
                    UsageWorkKeyRow(
                        day=key[0],
                        project_id=key[1],
                        repository_ref=key[2],
                        tool_name=key[3],
                        client_id=key[4],
                        branch=branch,
                        pull_request=pull_request,
                    )
                )
        state = session.get(AnalyticsDayRow, day) or AnalyticsDayRow(day=day)
        state.event_count = count
        state.computed_at = now
        state.final = now >= end + FINAL_GRACE
        session.add(state)
    refresh_outcome_counts(sessions, day, until=day)
    return count


def _rollup_row(key: RollupKey, group: _Group, now: datetime) -> UsageRollupRow:
    errors = sorted(group.errors.items(), key=lambda item: (-item[1], item[0]))
    return UsageRollupRow(
        day=key[0],
        project_id=key[1],
        repository_ref=key[2],
        tool_name=key[3],
        client_id=key[4],
        calls=sum(group.outcomes.values()),
        success=group.outcomes["success"],
        denied=group.outcomes["denied"],
        error=group.outcomes["error"],
        rate_limited=group.outcomes["rate_limited"],
        duration_p50_ms=_nearest_rank(group.durations, 0.50),
        duration_p95_ms=_nearest_rank(group.durations, 0.95),
        distinct_branches=len(group.branches),
        distinct_pull_requests=len(group.pull_requests),
        top_error_codes=[
            {"code": code, "count": count} for code, count in errors[:TOP_ERROR_CODES]
        ],
        computed_at=now,
        **dict.fromkeys(OUTCOME_COLUMNS, 0),
    )


@dataclass
class _PullRequestState:
    merged: bool = False
    closed_unmerged: bool = False
    reverted: bool = False
    ci: tuple[datetime, str] | None = None
    first_seen: datetime | None = None


def _pull_request_states(
    outcomes: Iterable[WorkOutcomeRow],
) -> tuple[dict[tuple[str, int], _PullRequestState], dict[tuple[str, str], set[int]]]:
    states: dict[tuple[str, int], _PullRequestState] = defaultdict(_PullRequestState)
    by_branch: dict[tuple[str, str], set[int]] = defaultdict(set)
    for outcome in outcomes:
        state = states[(outcome.repository_ref, outcome.pull_request)]
        seen = _as_utc(outcome.observed_at)
        if state.first_seen is None or seen < state.first_seen:
            state.first_seen = seen
        if outcome.branch:
            by_branch[(outcome.repository_ref, outcome.branch)].add(outcome.pull_request)
        if outcome.kind == "pr_merged":
            state.merged = True
        elif outcome.kind == "pr_closed_unmerged":
            state.closed_unmerged = True
        elif outcome.kind == "reverted":
            state.reverted = True
        else:
            observed = _as_utc(outcome.observed_at)
            if state.ci is None or observed >= state.ci[0]:
                state.ci = (observed, outcome.kind)
    return states, by_branch


def refresh_outcome_counts(sessions: Sessions, since: date, *, until: date | None = None) -> int:
    """Recompute outcome counts of rollup rows in [since, until]; returns rows changed."""
    changed = 0
    with sessions() as session, session.begin():
        key_query = select(UsageWorkKeyRow).where(UsageWorkKeyRow.day >= since)
        if until is not None:
            key_query = key_query.where(UsageWorkKeyRow.day <= until)
        work: dict[RollupKey, set[tuple[str, int]]] = defaultdict(set)
        for item in session.scalars(key_query):
            work[
                (item.day, item.project_id, item.repository_ref, item.tool_name, item.client_id)
            ].add((item.branch, item.pull_request))
        if not work:
            return 0
        repositories = {key[2] for key in work}
        states, by_branch = _pull_request_states(
            session.scalars(
                select(WorkOutcomeRow).where(WorkOutcomeRow.repository_ref.in_(repositories))
            )
        )
        for key, keys in work.items():
            pull_requests: set[int] = set()
            # A branch name can be reused: only pull requests first seen from the work day
            # on, within the outcome window, belong to that day's work on the branch.
            window_start = datetime.combine(key[0], time.min, tzinfo=UTC)
            window_end = window_start + OUTCOME_WINDOW
            for branch, pull_request in keys:
                if pull_request:
                    pull_requests.add(pull_request)
                if branch:
                    pull_requests |= {
                        number
                        for number in by_branch.get((key[2], branch), set())
                        if (seen := states[(key[2], number)].first_seen) is not None
                        and window_start <= seen < window_end
                    }
            counts = dict.fromkeys(OUTCOME_COLUMNS, 0)
            for pull_request in pull_requests:
                state = states.get((key[2], pull_request))
                if state is None:
                    continue
                counts["prs_merged"] += state.merged
                counts["prs_closed_unmerged"] += state.closed_unmerged
                counts["reverted"] += state.reverted
                if state.ci is not None:
                    counts["ci_passed" if state.ci[1] == "ci_passed" else "ci_failed"] += 1
            row = session.get(UsageRollupRow, key)
            if row is None:
                continue
            if any(getattr(row, column) != value for column, value in counts.items()):
                for column, value in counts.items():
                    setattr(row, column, value)
                changed += 1
    return changed


def run_rollups(sessions: Sessions, now: datetime, *, max_days: int = 7) -> dict[str, Any]:
    """Backfill unfinished days oldest first, recompute today, refresh recent outcomes."""
    today = now.date()
    with sessions() as session:
        first: datetime | None = session.scalar(
            select(func.min(AuditEventRow.occurred_at)).where(
                AuditEventRow.event_type == TOOL_INVOCATION_EVENT
            )
        )
        final_days = set(
            session.scalars(select(AnalyticsDayRow.day).where(AnalyticsDayRow.final.is_(True)))
        )
    if first is None:
        return {"computed": 0, "pending": 0, "outcome_rows": 0}
    first_day = _as_utc(first).date()
    pending = [
        first_day + timedelta(days=offset)
        for offset in range((today - first_day).days)
        if first_day + timedelta(days=offset) not in final_days
    ]
    for day in pending[:max_days]:
        compute_day(sessions, day, now)
    compute_day(sessions, today, now)
    outcome_rows = refresh_outcome_counts(sessions, today - OUTCOME_WINDOW)
    return {
        "computed": min(len(pending), max_days) + 1,
        "pending": max(0, len(pending) - max_days),
        "outcome_rows": outcome_rows,
    }
