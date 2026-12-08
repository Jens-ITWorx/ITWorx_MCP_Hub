"""Bounded serialization of Hub-owned global and project route reconciliation."""

from __future__ import annotations

from collections.abc import Iterator
from contextlib import contextmanager
from threading import RLock
from typing import Any

from sqlalchemy import text

RECONCILE_LOCK_KEY = 0x4954574F52584346
PROCESS_LOCK_TIMEOUT_SECONDS = 2
_PROCESS_LOCK = RLock()


class ReconcileLockError(RuntimeError):
    """The shared reconciliation writer boundary could not be acquired."""


@contextmanager
def reconciliation_lock(sessions: Any) -> Iterator[None]:
    if not _PROCESS_LOCK.acquire(timeout=PROCESS_LOCK_TIMEOUT_SECONDS):
        raise ReconcileLockError("Reconciliation is already active; obtain a fresh preview.")
    try:
        with sessions() as session:
            dialect = session.get_bind().dialect.name
            if dialect == "sqlite":
                yield
                return
            if dialect != "postgresql":
                raise ReconcileLockError("Reconciliation locking is unavailable.")
            connection = session.connection()
            try:
                # Fixed, local transaction settings bound both round-trip and pool-held lock work.
                connection.execute(text("SET LOCAL statement_timeout = '2000ms'"))
                acquired = connection.execute(
                    text("SELECT pg_try_advisory_lock(:key)"), {"key": RECONCILE_LOCK_KEY}
                ).scalar()
            except Exception as exc:
                connection.invalidate()
                raise ReconcileLockError("Reconciliation locking is unavailable.") from exc
            if acquired is not True:
                raise ReconcileLockError(
                    "Reconciliation is already active; obtain a fresh preview."
                )
            try:
                yield
            finally:
                try:
                    released = connection.execute(
                        text("SELECT pg_advisory_unlock(:key)"), {"key": RECONCILE_LOCK_KEY}
                    ).scalar()
                    if released is not True:
                        raise ReconcileLockError("Reconciliation lock release was not verified.")
                except Exception as exc:
                    # Never return a possibly locked PostgreSQL connection to the pool.
                    connection.invalidate()
                    raise ReconcileLockError("Reconciliation lock cleanup failed.") from exc
    finally:
        _PROCESS_LOCK.release()
