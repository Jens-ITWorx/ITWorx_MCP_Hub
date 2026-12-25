from __future__ import annotations

from datetime import UTC, date, datetime, timedelta
from typing import Any
from uuid import UUID, uuid4

from sqlalchemy import select

from services.control_api.persistence.db import Base, create_engine_from_url, session_factory
from services.control_api.persistence.models import (
    NIL_UUID,
    AnalyticsDayRow,
    AnalyticsRepositoryRow,
    AuditEventRow,
    UsageRollupRow,
    UsageWorkKeyRow,
    WorkOutcomeRow,
    WorkspaceRow,
)
from services.runtime.analytics_rollups import compute_day, refresh_outcome_counts, run_rollups

DAY = date(2026, 12, 20)
PROJECT = UUID("11111111-1111-1111-1111-111111111111")
CLIENT = UUID("22222222-2222-2222-2222-222222222222")


def _sessions() -> Any:
    engine = create_engine_from_url("sqlite:///:memory:")
    Base.metadata.create_all(engine)
    sessions = session_factory(engine)
    with sessions() as session, session.begin():
        session.add(WorkspaceRow(slug="itworx", name="ITWorx"))
    return sessions


def _add_events(sessions: Any, *events: dict[str, Any]) -> None:
    with sessions() as session, session.begin():
        workspace_id = session.scalars(select(WorkspaceRow.id)).one()
        for index, event in enumerate(events):
            values: dict[str, Any] = {
                "occurred_at": datetime(DAY.year, DAY.month, DAY.day, 10, tzinfo=UTC)
                + timedelta(seconds=index),
                "trace_id": f"trace-{index}",
                "workspace_id": workspace_id,
                "project_id": PROJECT,
                "client_id": CLIENT,
                "event_type": "mcp.tool.invoked",
                "tool_name": "gitea.pullrequest.get",
                "outcome": "success",
                "duration_ms": 100,
                **event,
            }
            session.add(AuditEventRow(id=uuid4(), **values))


def _rollups(sessions: Any) -> list[UsageRollupRow]:
    with sessions() as session:
        return list(session.scalars(select(UsageRollupRow).order_by(UsageRollupRow.tool_name)))


def _after(day: date, hours: int = 2) -> datetime:
    return datetime(day.year, day.month, day.day, tzinfo=UTC) + timedelta(days=1, hours=hours)


def test_rollup_counts_outcomes_by_key() -> None:
    sessions = _sessions()
    _add_events(
        sessions,
        {"outcome": "success"},
        {"outcome": "success"},
        {"outcome": "denied"},
        {"outcome": "error", "error_code": "GITEA_NOT_FOUND"},
        {"outcome": "rate_limited"},
        {"tool_name": "gitea.branch.list"},
        {"event_type": "client.revoke", "tool_name": "client.revoke"},
    )
    assert compute_day(sessions, DAY, _after(DAY)) == 6
    rows = _rollups(sessions)
    assert [(row.tool_name, row.calls) for row in rows] == [
        ("gitea.branch.list", 1),
        ("gitea.pullrequest.get", 5),
    ]
    main = rows[1]
    assert (main.success, main.denied, main.error, main.rate_limited) == (2, 1, 1, 1)
    assert (main.project_id, main.client_id, main.repository_ref) == (PROJECT, CLIENT, "")


def test_rollup_percentiles_nearest_rank() -> None:
    sessions = _sessions()
    _add_events(sessions, *({"duration_ms": value} for value in range(10, 210, 10)))
    _add_events(sessions, {"tool_name": "no.duration", "duration_ms": None})
    compute_day(sessions, DAY, _after(DAY))
    timed, untimed = _rollups(sessions)
    assert (timed.duration_p50_ms, timed.duration_p95_ms) == (100, 190)
    assert (untimed.duration_p50_ms, untimed.duration_p95_ms) == (None, None)


def test_unattributed_calls_use_empty_repository_ref() -> None:
    sessions = _sessions()
    _add_events(
        sessions,
        {"repository_ref": None, "project_id": None, "client_id": None},
        {"repository_ref": "all-hub", "branch": "feature", "pull_request": 7},
    )
    compute_day(sessions, DAY, _after(DAY))
    keys = {(row.repository_ref, row.project_id, row.client_id) for row in _rollups(sessions)}
    assert keys == {("", NIL_UUID, NIL_UUID), ("all-hub", PROJECT, CLIENT)}
    for row in _rollups(sessions):
        if row.repository_ref == "":
            assert (row.distinct_branches, row.distinct_pull_requests, row.prs_merged) == (0, 0, 0)


def test_top_error_codes_bounded_to_five() -> None:
    sessions = _sessions()
    codes = ["A"] * 3 + ["B"] * 2 + ["C", "D", "E", "F", "G"]
    _add_events(sessions, *({"outcome": "error", "error_code": code} for code in codes))
    compute_day(sessions, DAY, _after(DAY))
    top = _rollups(sessions)[0].top_error_codes
    assert top == [
        {"code": "A", "count": 3},
        {"code": "B", "count": 2},
        {"code": "C", "count": 1},
        {"code": "D", "count": 1},
        {"code": "E", "count": 1},
    ]


def test_day_final_only_after_grace() -> None:
    sessions = _sessions()
    _add_events(sessions, {})
    compute_day(sessions, DAY, _after(DAY, hours=0) - timedelta(minutes=1))
    with sessions() as session:
        assert session.get(AnalyticsDayRow, DAY).final is False
    compute_day(sessions, DAY, _after(DAY, hours=1))
    with sessions() as session:
        day = session.get(AnalyticsDayRow, DAY)
        assert (day.final, day.event_count) == (True, 1)


def test_rollup_idempotent_on_recompute() -> None:
    sessions = _sessions()
    _add_events(sessions, {"repository_ref": "all-hub", "branch": "feature"}, {})
    compute_day(sessions, DAY, _after(DAY, hours=0) - timedelta(hours=1))
    first = [(row.tool_name, row.repository_ref, row.calls) for row in _rollups(sessions)]
    compute_day(sessions, DAY, _after(DAY))
    assert [(row.tool_name, row.repository_ref, row.calls) for row in _rollups(sessions)] == first
    with sessions() as session:
        assert len(session.scalars(select(UsageWorkKeyRow)).all()) == 1


def test_run_rollups_backfills_oldest_first_within_budget() -> None:
    sessions = _sessions()
    with sessions() as session, session.begin():
        workspace_id = session.scalars(select(WorkspaceRow.id)).one()
        for offset in range(10):
            session.add(
                AuditEventRow(
                    occurred_at=datetime(2026, 12, 1, 9, tzinfo=UTC) + timedelta(days=offset),
                    trace_id=f"t{offset}",
                    workspace_id=workspace_id,
                    event_type="mcp.tool.invoked",
                    tool_name="gitea.pullrequest.get",
                    outcome="success",
                )
            )
    now = datetime(2026, 12, 15, 12, tzinfo=UTC)
    result = run_rollups(sessions, now, max_days=4)
    with sessions() as session:
        days = {row.day: row.final for row in session.scalars(select(AnalyticsDayRow))}
    assert days == {
        date(2026, 12, 1): True,
        date(2026, 12, 2): True,
        date(2026, 12, 3): True,
        date(2026, 12, 4): True,
        date(2026, 12, 15): False,
    }
    assert result["pending"] == 10  # 5 .. 14 December still to compute
    while run_rollups(sessions, now, max_days=4)["pending"]:
        pass
    with sessions() as session:
        final_days = {row.day for row in session.scalars(select(AnalyticsDayRow)) if row.final}
    assert final_days == {date(2026, 12, 1) + timedelta(days=offset) for offset in range(14)}


def test_outcome_counts_match_branch_and_pr_keys() -> None:
    sessions = _sessions()
    _add_events(
        sessions,
        {"repository_ref": "all-hub", "branch": "feature"},
        {"repository_ref": "all-hub", "pull_request": 9},
        {"repository_ref": "all-hub", "pull_request": 10},
    )
    observed = datetime(2026, 12, 21, tzinfo=UTC)
    with sessions() as session, session.begin():
        for pull_request, branch, kind, minutes in (
            (8, "feature", "pr_merged", 0),
            (8, "feature", "ci_failed", 1),
            (8, "feature", "ci_passed", 2),
            (9, "other", "pr_closed_unmerged", 0),
            (9, "other", "ci_failed", 1),
            (10, "fix", "pr_merged", 0),
            (10, "fix", "reverted", 5),
            (11, "unrelated", "pr_merged", 0),
        ):
            session.add(
                WorkOutcomeRow(
                    repository_ref="all-hub",
                    branch=branch,
                    pull_request=pull_request,
                    commit_sha=f"{pull_request}{kind}"[:40],
                    kind=kind,
                    observed_at=observed + timedelta(minutes=minutes),
                )
            )
    compute_day(sessions, DAY, _after(DAY))
    row = _rollups(sessions)[0]
    assert (row.distinct_branches, row.distinct_pull_requests) == (1, 2)
    assert (row.prs_merged, row.prs_closed_unmerged, row.reverted) == (2, 1, 1)
    assert (row.ci_passed, row.ci_failed) == (1, 1)
    assert refresh_outcome_counts(sessions, DAY) == 0  # nothing changed since compute_day


def test_final_day_is_never_recomputed() -> None:
    sessions = _sessions()
    _add_events(sessions, {}, {})
    compute_day(sessions, DAY, _after(DAY))
    with sessions() as session, session.begin():
        for event in session.scalars(select(AuditEventRow)):
            session.delete(event)
    assert compute_day(sessions, DAY, _after(DAY, hours=30)) == 2
    assert _rollups(sessions)[0].calls == 2


def _repository(sessions: Any, ref: str = "all-hub", default_branch: str = "main") -> None:
    with sessions() as session, session.begin():
        session.add(
            AnalyticsRepositoryRow(
                repository_ref=ref,
                owner="Jens",
                name="ITWorx_MCP_Hub",
                default_branch=default_branch,
                refreshed_at=_after(DAY),
            )
        )


def test_owner_and_name_count_under_the_connector_ref() -> None:
    sessions = _sessions()
    _repository(sessions)
    _add_events(
        sessions,
        {"repository_ref": "all-hub", "branch": "feat/a"},
        {"repository_ref": "jens/itworx_mcp_hub", "branch": "feat/a"},
        {"repository_ref": "Unknown/Repo"},
    )
    compute_day(sessions, DAY, _after(DAY))
    by_ref = {row.repository_ref: row.calls for row in _rollups(sessions)}
    assert by_ref == {"all-hub": 2, "Unknown/Repo": 1}
    with sessions() as session:
        keys = {(k.repository_ref, k.branch) for k in session.scalars(select(UsageWorkKeyRow))}
    assert keys == {("all-hub", "feat/a")}


def test_default_branch_is_not_a_work_branch() -> None:
    sessions = _sessions()
    _repository(sessions)
    _add_events(
        sessions,
        {"repository_ref": "all-hub", "branch": "main"},
        {"repository_ref": "all-hub", "branch": "feat/b"},
    )
    compute_day(sessions, DAY, _after(DAY))
    (row,) = _rollups(sessions)
    assert row.distinct_branches == 1
    with sessions() as session:
        assert {k.branch for k in session.scalars(select(UsageWorkKeyRow))} == {"feat/b"}


def test_reused_branch_name_links_only_pull_requests_after_the_work() -> None:
    sessions = _sessions()
    _add_events(sessions, {"repository_ref": "all-hub", "branch": "fix"})
    work_day = datetime(DAY.year, DAY.month, DAY.day, tzinfo=UTC)
    with sessions() as session, session.begin():
        for pull_request, observed in (
            (1, work_day - timedelta(days=10)),
            (2, work_day + timedelta(days=1)),
            (3, work_day + timedelta(days=45)),
        ):
            session.add(
                WorkOutcomeRow(
                    repository_ref="all-hub",
                    branch="fix",
                    pull_request=pull_request,
                    commit_sha=f"{pull_request}" * 40,
                    kind="pr_merged",
                    observed_at=observed,
                )
            )
    compute_day(sessions, DAY, _after(DAY))
    (row,) = _rollups(sessions)
    assert row.prs_merged == 1
