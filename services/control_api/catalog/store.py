"""Reconcile-run stores: in-memory for tests and Hub PostgreSQL/SQLite persistence."""

from __future__ import annotations

from copy import deepcopy
from datetime import UTC, datetime
from threading import RLock
from uuid import UUID

from sqlalchemy.orm import Session

from packages.hub_core.domain import ReconcileRun, Scope
from services.control_api.persistence.repositories import ReconcileRunRepository


def now() -> datetime:
    return datetime.now(UTC)


class MemoryReconcileRunStore:
    def __init__(self) -> None:
        self._runs: dict[UUID, ReconcileRun] = {}
        self._lock = RLock()

    def create(self, run: ReconcileRun) -> ReconcileRun:
        with self._lock:
            self._runs[run.id] = deepcopy(run)
            return deepcopy(run)

    def save(self, run: ReconcileRun) -> ReconcileRun:
        with self._lock:
            previous = self._runs.get(run.id)
            if previous is None:
                raise LookupError(f"reconcile run not found: {run.id}")
            if run.revision != previous.revision + 1:
                raise ValueError("reconcile run revision must advance exactly once")
            self._runs[run.id] = deepcopy(run)
            return deepcopy(run)

    def managed_slugs(self) -> set[str]:
        with self._lock:
            slugs: set[str] = set()
            for run in self._runs.values():
                for change in [*run.planned_changes, *run.applied_changes]:
                    slug = change.get("slug")
                    if change.get("managed") is True and isinstance(slug, str):
                        slugs.add(slug)
            return slugs

    def get(self, run_id: UUID) -> ReconcileRun | None:
        with self._lock:
            return deepcopy(self._runs.get(run_id))

    def list(self, workspace_id: UUID, project_id: UUID) -> tuple[ReconcileRun, ...]:
        with self._lock:
            return tuple(
                deepcopy(run)
                for run in self._runs.values()
                if run.workspace_id == workspace_id and run.project_id == project_id
            )


class SqlAlchemyReconcileRunStore:
    """Adapter over the existing scoped reconcile_runs table."""

    def __init__(self, session: Session, scope: Scope) -> None:
        self.repository = ReconcileRunRepository(session, scope)

    def create(self, run: ReconcileRun) -> ReconcileRun:
        return self.repository.create(run)

    def save(self, run: ReconcileRun) -> ReconcileRun:
        current = self.repository.get(run.id)
        if current is None:
            raise LookupError(f"reconcile run not found: {run.id}")
        return self.repository.update(run, expected_version=current.revision)

    def managed_slugs(self) -> set[str]:
        slugs: set[str] = set()
        for run in self.repository.list(limit=500):
            for change in [*run.planned_changes, *run.applied_changes]:
                slug = change.get("slug")
                if change.get("managed") is True and isinstance(slug, str):
                    slugs.add(slug)
        return slugs

    def get(self, run_id: UUID) -> ReconcileRun | None:
        return self.repository.get(run_id)

    def list(self, workspace_id: UUID, project_id: UUID) -> tuple[ReconcileRun, ...]:
        return tuple(self.repository.list(limit=500))
