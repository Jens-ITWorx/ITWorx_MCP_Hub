"""Safe, resumable catalog plan/apply/verify orchestration."""

from __future__ import annotations

from threading import RLock
from typing import Any
from uuid import UUID

from packages.hub_core.domain import ReconcileRun
from services.control_api.contextforge.client import GatewayAdapter

from .loader import CatalogLoader
from .models import CatalogState, ReconcilePlan, ReconcileRunView, ValidationReport
from .planner import build_plan
from .store import MemoryReconcileRunStore, now


class ReconciliationLock:
    """Process-local fallback lock; Redis may be unavailable or evicted without data loss."""

    _locks: dict[str, RLock] = {}
    _registry_lock = RLock()

    def __init__(self, key: str) -> None:
        with self._registry_lock:
            self._lock = self._locks.setdefault(key, RLock())

    def __enter__(self) -> ReconciliationLock:
        self._lock.acquire()
        return self

    def __exit__(self, *_: object) -> None:
        self._lock.release()


class CatalogReconciler:
    def __init__(
        self, loader: CatalogLoader, adapter: GatewayAdapter, *, store: Any | None = None
    ) -> None:
        self.loader = loader
        self.adapter = adapter
        self.store = store or MemoryReconcileRunStore()
        self._managed_slugs: set[str] = set()

    def validate(self) -> ValidationReport:
        return self.loader.load()

    def _state_and_plan(self) -> tuple[CatalogState, ReconcilePlan]:
        state = self.loader.state()
        current = self.adapter.list_gateways(limit=100)
        known = self._known_managed_slugs()
        return state, build_plan(state, current, known)

    def _known_managed_slugs(self) -> set[str]:
        known = set(self._managed_slugs)
        provider = getattr(self.store, "managed_slugs", None)
        if callable(provider):
            known.update(provider())
        return known

    def preview(self) -> ReconcilePlan:
        with ReconciliationLock("catalog-preview"):
            return self._state_and_plan()[1]

    def _view(self, run: ReconcileRun) -> ReconcileRunView:
        return ReconcileRunView(
            id=run.id,
            workspace_id=run.workspace_id,
            project_id=run.project_id,
            desired_hash=run.desired_hash,
            current_hash=run.current_hash,
            plan_hash=run.plan_hash,
            status=run.status,
            planned_changes=tuple(run.planned_changes),
            applied_changes=tuple(run.applied_changes),
            verification=run.verification,
            revision=run.revision,
        )

    def _save(self, run: ReconcileRun, **changes: Any) -> ReconcileRun:
        updated = run.model_copy(
            update={"updated_at": now(), "revision": run.revision + 1, **changes}
        )
        return self.store.save(updated)

    def apply(self, workspace_id: UUID, project_id: UUID) -> ReconcileRunView:
        with ReconciliationLock(f"catalog-apply:{workspace_id}:{project_id}"):
            report = self.validate()
            if not report.valid or report.desired_hash is None:
                run = ReconcileRun(
                    workspace_id=workspace_id,
                    project_id=project_id,
                    desired_hash=report.desired_hash or "0" * 64,
                    status="invalid",
                    planned_changes=[],
                    applied_changes=[],
                    verification={
                        "issues": [issue.model_dump(mode="json") for issue in report.issues]
                    },
                    created_at=now(),
                    updated_at=now(),
                )
                return self._view(self.store.create(run))
            state, plan = self._state_and_plan()
            run = ReconcileRun(
                workspace_id=workspace_id,
                project_id=project_id,
                desired_hash=state.desired_hash,
                plan_hash=plan.plan_hash,
                status="created",
                planned_changes=[self._safe_action(action) for action in plan.actions],
                applied_changes=[],
                verification={"drift": [item.model_dump(mode="json") for item in plan.drift]},
                started_at=now(),
                created_at=now(),
                updated_at=now(),
            )
            run = self.store.create(run)
            run = self._save(run, status="planning")
            run = self._save(run, status="planned", current_hash=self._current_hash(plan))
            if not any(action.action != "noop" for action in plan.actions):
                run = self._save(run, status="verifying")
                verification = self._verify(state, plan)
                run = self._save(
                    run,
                    status="succeeded" if verification["valid"] else "failed",
                    verification=verification,
                    completed_at=now(),
                )
                return self._view(run)
            run = self._save(run, status="applying")
            applied: list[dict[str, Any]] = []
            try:
                for action in plan.actions:
                    if action.action == "noop":
                        continue
                    self.adapter.ensure_gateway(action.desired)
                    self._managed_slugs.add(action.slug)
                    applied.append(
                        {
                            "action": action.action,
                            "slug": action.slug,
                            "managed": True,
                            "status": "applied",
                        }
                    )
                    run = self._save(run, applied_changes=applied)
            except Exception as exc:  # adapter errors are intentionally sanitized
                failure = {
                    "action": action.action,
                    "slug": action.slug,
                    "managed": True,
                    "status": "failed",
                    "error": type(exc).__name__,
                }
                run = self._save(
                    run,
                    applied_changes=[*applied, failure],
                    verification={"valid": False, "resumable": True, "error": type(exc).__name__},
                    status="failed",
                    completed_at=now(),
                )
                return self._view(run)
            run = self._save(run, status="verifying")
            verification = self._verify(state, plan)
            run = self._save(
                run,
                status="succeeded" if verification["valid"] else "failed",
                verification=verification,
                completed_at=now(),
            )
            return self._view(run)

    def _verify(self, state: CatalogState, plan: ReconcilePlan) -> dict[str, Any]:
        current = self.adapter.list_gateways(limit=100)
        actual = {item.slug: item for item in current}
        missing = sorted(
            item.slug
            for item in state.gateways
            if item.slug not in actual or actual[item.slug].enabled is not True
        )
        mismatched = sorted(
            item.slug
            for item in state.gateways
            if item.slug in actual
            and actual[item.slug].enabled
            and actual[item.slug].url.rstrip("/") != str(item.url).rstrip("/")
        )
        return {
            "valid": not missing and not mismatched,
            "missing": missing,
            "mismatched": mismatched,
            "drift": [item.model_dump(mode="json") for item in plan.drift],
            "resumable": bool(missing or mismatched),
        }

    @staticmethod
    def _current_hash(plan: ReconcilePlan) -> str:
        import hashlib
        import json

        return hashlib.sha256(
            json.dumps(
                [
                    action.current.model_dump(mode="json")
                    for action in plan.actions
                    if action.current
                ],
                sort_keys=True,
                separators=(",", ":"),
            ).encode()
        ).hexdigest()

    @staticmethod
    def _safe_action(action: Any) -> dict[str, Any]:
        return {
            "action": action.action,
            "slug": action.slug,
            "managed": action.managed,
            "reason": action.reason,
            "desired": action.desired.model_dump(mode="json"),
            "current": action.current.model_dump(mode="json") if action.current else None,
        }

    def status(self, run_id: UUID) -> ReconcileRunView | None:
        run = self.store.get(run_id)
        return self._view(run) if run else None

    def drift(self) -> tuple[dict[str, Any], ...]:
        return tuple(item.model_dump(mode="json") for item in self.preview().drift)
