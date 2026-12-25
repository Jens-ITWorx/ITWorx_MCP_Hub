from __future__ import annotations

from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
from sqlalchemy import select

from services.control_api.persistence.db import Base, create_engine_from_url, session_factory
from services.control_api.persistence.models import AnalyticsJobRow
from services.runtime import analytics_jobs, reconcile_cycle

NOW = datetime(2026, 12, 22, 12, tzinfo=UTC)


class _Recorder:
    def __init__(self, *, backlog: int = 0, purge_full: bool = False) -> None:
        self.calls: list[str] = []
        self.backlog = backlog
        self.purge_full = purge_full
        self.failing: set[str] = set()
        self.slow: dict[str, float] = {}

    def _maybe(self, name: str) -> None:
        self.calls.append(name)
        if name in self.failing:
            raise RuntimeError(f"{name} failed")

    def install(self, monkeypatch: pytest.MonkeyPatch, clock: list[float]) -> None:
        def repositories(sessions: Any, client: Any, now: datetime) -> int:
            self._maybe("repositories")
            clock[0] += self.slow.get("repositories", 0.0)
            return 1

        def outcomes(sessions: Any, client: Any, now: datetime, *, deadline: float) -> int:
            self._maybe("outcomes")
            clock[0] += self.slow.get("outcomes", 0.0)
            return 0

        def rollups(sessions: Any, now: datetime, *, max_days: int) -> dict[str, int]:
            self._maybe("rollups")
            self.backlog = max(0, self.backlog - max_days)
            clock[0] += self.slow.get("rollups", 0.0)
            return {"computed": 1, "pending": self.backlog, "outcome_rows": 0}

        def purge(sessions: Any, now: datetime, *, batch: int, max_batches: int) -> int:
            self._maybe("purge")
            return batch * max_batches if self.purge_full else 3

        monkeypatch.setattr(analytics_jobs, "refresh_repositories", repositories)
        monkeypatch.setattr(analytics_jobs, "link_outcomes", outcomes)
        monkeypatch.setattr(analytics_jobs, "run_rollups", rollups)
        monkeypatch.setattr(analytics_jobs, "purge_expired", purge)
        monkeypatch.setattr(analytics_jobs, "worker_gitea_client", lambda: "client")
        monkeypatch.setattr(analytics_jobs.time, "monotonic", lambda: clock[0])
        monkeypatch.setattr(analytics_jobs, "_rollup_backlog", lambda sessions, now: self.backlog)


def _sessions() -> Any:
    engine = create_engine_from_url("sqlite:///:memory:")
    Base.metadata.create_all(engine)
    return session_factory(engine)


def _setup(monkeypatch: pytest.MonkeyPatch, **kwargs: Any) -> tuple[_Recorder, Any]:
    recorder = _Recorder(**kwargs)
    recorder.install(monkeypatch, [0.0])
    monkeypatch.setattr(analytics_jobs, "_more_purge_work", False)
    return recorder, _sessions()


def test_jobs_respect_cadence(monkeypatch: pytest.MonkeyPatch) -> None:
    recorder, sessions = _setup(monkeypatch)
    analytics_jobs.run_analytics_jobs(sessions, NOW)
    assert recorder.calls == ["repositories", "outcomes", "rollups", "purge"]
    recorder.calls.clear()
    analytics_jobs.run_analytics_jobs(sessions, NOW + timedelta(seconds=30))
    assert recorder.calls == []
    analytics_jobs.run_analytics_jobs(sessions, NOW + timedelta(minutes=16))
    assert recorder.calls == ["outcomes", "rollups", "purge"]
    recorder.calls.clear()
    analytics_jobs.run_analytics_jobs(sessions, NOW + timedelta(hours=7))
    assert recorder.calls == ["repositories", "outcomes", "rollups", "purge"]


def test_job_error_is_recorded_and_others_run(monkeypatch: pytest.MonkeyPatch) -> None:
    recorder, sessions = _setup(monkeypatch)
    recorder.failing.add("outcomes")
    result = analytics_jobs.run_analytics_jobs(sessions, NOW)
    assert result["outcomes"] == "error:RuntimeError"
    assert recorder.calls == ["repositories", "outcomes", "rollups", "purge"]
    with sessions() as session:
        row = session.get(AnalyticsJobRow, "outcomes")
        assert (row.last_error, row.last_finished_at) == ("RuntimeError", row.last_finished_at)
        assert session.get(AnalyticsJobRow, "rollups").last_error is None


def test_budget_stops_new_jobs(monkeypatch: pytest.MonkeyPatch) -> None:
    recorder, sessions = _setup(monkeypatch)
    recorder.slow["outcomes"] = 25.0
    result = analytics_jobs.run_analytics_jobs(sessions, NOW, budget_seconds=20.0)
    assert recorder.calls == ["repositories", "outcomes"]
    assert result["rollups"] == "deferred"


def test_purge_waits_for_rollup_backfill(monkeypatch: pytest.MonkeyPatch) -> None:
    recorder, sessions = _setup(monkeypatch, backlog=20)
    analytics_jobs.run_analytics_jobs(sessions, NOW)
    assert recorder.calls[-1] == "rollups"
    recorder.calls.clear()
    # The backlog keeps rollups due every cycle until it is gone; then purge starts.
    analytics_jobs.run_analytics_jobs(sessions, NOW + timedelta(seconds=30))
    analytics_jobs.run_analytics_jobs(sessions, NOW + timedelta(seconds=60))
    assert recorder.calls == ["rollups", "rollups", "purge"]


def test_purge_repeats_each_cycle_while_it_has_more(monkeypatch: pytest.MonkeyPatch) -> None:
    recorder, sessions = _setup(monkeypatch, purge_full=True)
    analytics_jobs.run_analytics_jobs(sessions, NOW)
    recorder.calls.clear()
    analytics_jobs.run_analytics_jobs(sessions, NOW + timedelta(seconds=30))
    assert recorder.calls == ["purge"]


def test_gitea_jobs_skip_without_client(monkeypatch: pytest.MonkeyPatch) -> None:
    recorder, sessions = _setup(monkeypatch)
    monkeypatch.setattr(analytics_jobs, "worker_gitea_client", lambda: None)
    result = analytics_jobs.run_analytics_jobs(sessions, NOW)
    assert recorder.calls == ["rollups", "purge"]
    assert (result["repositories"], result["outcomes"]) == ("disabled", "disabled")


def test_broken_sessions_never_raise() -> None:
    def broken() -> Any:
        raise RuntimeError("database down")

    result = analytics_jobs.run_analytics_jobs(broken, NOW)
    assert set(result.values()) <= {"error:RuntimeError", "disabled", "waiting-for-rollups"}


def test_analytics_runs_even_when_reconcile_raises(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    calls: list[Any] = []

    def _fail(*args: Any) -> None:
        raise RuntimeError("reconcile failed")

    monkeypatch.setattr(reconcile_cycle, "reconcile_runtime_state", _fail)
    monkeypatch.setattr(
        reconcile_cycle, "run_analytics_jobs", lambda sessions, now: calls.append(sessions)
    )
    monkeypatch.setenv("HUB_OIDC_ISSUER", "https://issuer.example")
    with pytest.raises(RuntimeError, match="reconcile failed"):
        reconcile_cycle.sync_once(object(), "sessions", tmp_path, object())
    assert calls == ["sessions"]


def test_job_rows_are_written(monkeypatch: pytest.MonkeyPatch) -> None:
    _recorder, sessions = _setup(monkeypatch)
    analytics_jobs.run_analytics_jobs(sessions, NOW)
    with sessions() as session:
        jobs = {row.job for row in session.scalars(select(AnalyticsJobRow))}
    assert jobs == {"repositories", "outcomes", "rollups", "purge"}
