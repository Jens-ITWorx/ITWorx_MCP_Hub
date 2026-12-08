from __future__ import annotations

from pathlib import Path
from unittest.mock import MagicMock

import pytest

from services.runtime import reconcile_lock, state_sync
from services.runtime.project_reconcile import ProjectReconcileError, preview_project
from services.runtime.reconcile_lock import (
    RECONCILE_LOCK_KEY,
    ReconcileLockError,
    reconciliation_lock,
)


def sessions_for(results: list[object]) -> tuple[MagicMock, MagicMock]:
    sessions = MagicMock()
    session = sessions.return_value.__enter__.return_value
    session.get_bind.return_value.dialect.name = "postgresql"
    connection = session.connection.return_value
    connection.execute.side_effect = [
        item if isinstance(item, Exception) else MagicMock(scalar=MagicMock(return_value=item))
        for item in results
    ]
    return sessions, connection


def test_postgres_releases_exact_shared_lock_when_body_fails() -> None:
    sessions, connection = sessions_for([None, True, True])
    with pytest.raises(ValueError, match="body failure"), reconciliation_lock(sessions):
        raise ValueError("body failure")
    calls = connection.execute.call_args_list
    assert "statement_timeout" in str(calls[0].args[0])
    assert str(calls[1].args[0]) == "SELECT pg_try_advisory_lock(:key)"
    assert str(calls[2].args[0]) == "SELECT pg_advisory_unlock(:key)"
    assert calls[1].args[1] == calls[2].args[1] == {"key": RECONCILE_LOCK_KEY}
    connection.invalidate.assert_not_called()


def test_postgres_contention_never_enters_mutation_body() -> None:
    sessions, connection = sessions_for([None, False])
    with pytest.raises(ReconcileLockError), reconciliation_lock(sessions):
        pytest.fail("Contended lock entered the writer")
    assert len(connection.execute.call_args_list) == 2


@pytest.mark.parametrize("results", [[None, RuntimeError("private-canary")], [None, True, False]])
def test_uncertain_lock_connection_is_invalidated(results: list[object]) -> None:
    sessions, connection = sessions_for(results)
    with pytest.raises(ReconcileLockError) as failure, reconciliation_lock(sessions):
        pass
    connection.invalidate.assert_called_once()
    assert "private-canary" not in str(failure.value)


def test_worker_and_project_entrypoints_share_bounded_process_lock(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    lock = MagicMock()
    lock.acquire.return_value = False
    monkeypatch.setattr(reconcile_lock, "_PROCESS_LOCK", lock)
    client, sessions = MagicMock(), MagicMock()
    with pytest.raises(ReconcileLockError):
        state_sync.reconcile_runtime_state(client, sessions, Path("catalog"), "https://issuer.test")
    with pytest.raises(ProjectReconcileError) as failure:
        preview_project(client, sessions, Path("catalog"), "server-ops")
    assert failure.value.code == "reconciliation_busy"
    sessions.assert_not_called()
    assert not client.mock_calls
    assert len(lock.acquire.call_args_list) == 2
    assert all(call.kwargs == {"timeout": 2} for call in lock.acquire.call_args_list)
    lock.release.assert_not_called()
