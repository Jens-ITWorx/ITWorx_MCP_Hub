"""Authenticated management API boundary for catalog operations."""

from __future__ import annotations

from collections.abc import Callable
from typing import Any
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Request, status
from pydantic import BaseModel, ConfigDict

from .models import ReconcilePlan, ReconcileRunView, ValidationReport
from .reconciler import CatalogReconciler


def _deny_by_default(_: Request) -> None:
    raise HTTPException(
        status_code=status.HTTP_403_FORBIDDEN, detail="management authorization required"
    )


class ScopeRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    workspace_id: UUID
    project_id: UUID


def build_catalog_router(
    reconciler: CatalogReconciler, *, authorize: Callable[[Request], Any] = _deny_by_default
) -> APIRouter:
    def authorize_request(request: Request) -> None:
        authorize(request)

    router = APIRouter(
        prefix="/catalog", tags=["catalog"], dependencies=[Depends(authorize_request)]
    )

    @router.post("/validate", response_model=ValidationReport)
    def validate() -> ValidationReport:
        return reconciler.validate()

    @router.post("/preview", response_model=ReconcilePlan)
    def preview() -> ReconcilePlan:
        try:
            return reconciler.preview()
        except ValueError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc

    @router.post("/apply", response_model=ReconcileRunView)
    def apply(request: ScopeRequest) -> ReconcileRunView:
        return reconciler.apply(request.workspace_id, request.project_id)

    @router.get("/status/{run_id}", response_model=ReconcileRunView)
    def status_for_run(run_id: UUID) -> ReconcileRunView:
        result = reconciler.status(run_id)
        if result is None:
            raise HTTPException(status_code=404, detail="reconcile run not found")
        return result

    @router.get("/drift")
    def drift() -> dict[str, Any]:
        return {"items": reconciler.drift()}

    return router
