"""Typed, secret-safe catalog and reconciliation contracts."""

from __future__ import annotations

from typing import Any, Literal
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field

from services.control_api.contextforge.models import GatewayDesiredState, GatewaySnapshot


class CatalogSource(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    file: str = Field(min_length=1, max_length=512)
    pointer: str = Field(default="/", max_length=512)


class CatalogIssue(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    code: str = Field(min_length=1, max_length=64)
    message: str = Field(min_length=1, max_length=512)
    source: CatalogSource


class CatalogDocument(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    kind: str = Field(min_length=1, max_length=64)
    name: str = Field(min_length=1, max_length=120)
    slug: str = Field(min_length=1, max_length=80)
    payload: dict[str, Any]
    source: CatalogSource


class CatalogState(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    documents: tuple[CatalogDocument, ...]
    gateways: tuple[GatewayDesiredState, ...]
    desired_hash: str = Field(pattern=r"^[0-9a-f]{64}$")
    source_files: tuple[str, ...]


class ValidationReport(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    valid: bool
    desired_hash: str | None = None
    documents: tuple[CatalogDocument, ...] = ()
    issues: tuple[CatalogIssue, ...] = ()
    source_files: tuple[str, ...] = ()


class PlanAction(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    action: Literal["create", "update", "disable", "noop"]
    slug: str = Field(min_length=1, max_length=63)
    desired: GatewayDesiredState
    current: GatewaySnapshot | None = None
    managed: bool = False
    reason: str = Field(min_length=1, max_length=256)


class DriftItem(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    slug: str = Field(min_length=1, max_length=256)
    kind: Literal["unknown_gateway", "managed_gateway", "missing_gateway"]
    detail: str = Field(min_length=1, max_length=256)


class ReconcilePlan(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    desired_hash: str = Field(pattern=r"^[0-9a-f]{64}$")
    plan_hash: str = Field(pattern=r"^[0-9a-f]{64}$")
    actions: tuple[PlanAction, ...]
    drift: tuple[DriftItem, ...]
    source_files: tuple[str, ...]


class ReconcileRunView(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    id: UUID
    workspace_id: UUID
    project_id: UUID
    desired_hash: str
    current_hash: str | None
    plan_hash: str | None
    status: str
    planned_changes: tuple[dict[str, Any], ...]
    applied_changes: tuple[dict[str, Any], ...]
    verification: dict[str, Any]
    revision: int
