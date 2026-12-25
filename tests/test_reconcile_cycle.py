"""The Python worker and the native scheduler share one reconcile cycle."""

from __future__ import annotations

import io
from pathlib import Path
from typing import Any

import pytest

from services.runtime import native_cycle, reconcile_cycle, worker


def test_worker_and_native_scheduler_run_the_same_cycle() -> None:
    assert worker._sync_once is reconcile_cycle.sync_once
    assert worker._safe_error_detail is reconcile_cycle.safe_error_detail
    assert native_cycle.sync_once is reconcile_cycle.sync_once
    assert native_cycle.safe_error_detail is reconcile_cycle.safe_error_detail


def test_cycle_client_reads_scoped_inventory_in_batches(monkeypatch: pytest.MonkeyPatch) -> None:
    created: list[Any] = []

    class _Client:
        def __init__(self, settings: object) -> None:
            self.settings = settings
            self.batch_inventory_enabled = False
            created.append(self)

    monkeypatch.setattr(reconcile_cycle, "ContextForgeClient", _Client)
    monkeypatch.setattr(reconcile_cycle.ContextForgeSettings, "from_env", lambda: "settings")

    client = reconcile_cycle.contextforge_client()

    assert created == [client]
    assert client.batch_inventory_enabled is True


class _Resources:
    def __init__(self) -> None:
        self.closed: list[str] = []
        self.client = self

    def close(self) -> None:
        self.closed.append("client")

    def dispose(self) -> None:
        self.closed.append("engine")


def _run_native(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, lines: str, outcomes: list[Exception | None]
) -> tuple[str, list[str], _Resources]:
    resources = _Resources()
    monkeypatch.setenv("HUB_CATALOG_ROOT", str(tmp_path))
    monkeypatch.setattr(native_cycle, "hub_database_url", lambda: "postgresql://unused")
    monkeypatch.setattr(native_cycle, "create_engine_from_url", lambda url: resources)
    monkeypatch.setattr(native_cycle, "session_factory", lambda engine: "sessions")
    monkeypatch.setattr(native_cycle, "contextforge_client", lambda: resources)
    monkeypatch.setattr(native_cycle, "GiteaSyntheticMonitor", lambda root: "gitea-monitor")
    monkeypatch.setattr(native_cycle, "AppOpsSyntheticMonitor", lambda: "appops-monitor")
    calls: list[str] = []

    def _sync(client: object, sessions: object, root: Path, monitor: object, appops: object):
        calls.append(f"{sessions}:{root == tmp_path}:{monitor}:{appops}")
        outcome = outcomes.pop(0)
        if outcome is not None:
            raise outcome

    monkeypatch.setattr(native_cycle, "sync_once", _sync)
    monkeypatch.setattr(native_cycle, "configure_logging", lambda: resources.closed.append("log"))
    channel = io.StringIO()
    monkeypatch.setattr(native_cycle.sys, "stdin", io.StringIO(lines))
    monkeypatch.setattr(native_cycle.sys, "stdout", channel)
    native_cycle.main()
    return channel.getvalue(), calls, resources


def test_native_cycle_reports_each_requested_sync_and_bounds_errors(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    output, calls, resources = _run_native(
        monkeypatch,
        tmp_path,
        "sync\nsync\n",
        [None, RuntimeError("private upstream body with token=secret")],
    )

    assert output == "ok\nruntime-reconciliation:RuntimeError\n"
    assert calls == ["sessions:True:gitea-monitor:appops-monitor"] * 2
    assert resources.closed == ["log", "client", "engine"]


def test_native_cycle_stops_on_an_unexpected_command(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    output, calls, resources = _run_native(monkeypatch, tmp_path, "sync\nexit\nsync\n", [None])

    assert output == "ok\n"
    assert len(calls) == 1
    assert resources.closed == ["log", "client", "engine"]
