"""Deterministic gateway diff and drift planning."""

from __future__ import annotations

import hashlib
import json
from collections.abc import Iterable

from services.control_api.contextforge.models import GatewayDesiredState, GatewaySnapshot

from .models import CatalogState, DriftItem, PlanAction, ReconcilePlan


def _canonical(value: object) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


def _same(current: GatewaySnapshot, desired: GatewayDesiredState) -> bool:
    value = desired.model_dump(mode="json")
    return (
        current.slug == value["slug"]
        and current.url.rstrip("/") == str(value["url"]).rstrip("/")
        and current.description == value["description"]
        and current.transport == value["transport"]
        and current.enabled == value["enabled"]
    )


def build_plan(
    state: CatalogState, current: Iterable[GatewaySnapshot], managed_slugs: set[str]
) -> ReconcilePlan:
    current_by_slug = {item.slug: item for item in current}
    desired_by_slug = {item.slug: item for item in state.gateways}
    actions: list[PlanAction] = []
    for desired in state.gateways:
        snapshot = current_by_slug.get(desired.slug)
        if snapshot is None:
            actions.append(
                PlanAction(
                    action="create",
                    slug=desired.slug,
                    desired=desired,
                    reason="desired gateway is absent",
                )
            )
        elif _same(snapshot, desired):
            actions.append(
                PlanAction(
                    action="noop",
                    slug=desired.slug,
                    desired=desired,
                    current=snapshot,
                    managed=True,
                    reason="desired gateway already matches",
                )
            )
        else:
            actions.append(
                PlanAction(
                    action="update",
                    slug=desired.slug,
                    desired=desired,
                    current=snapshot,
                    managed=True,
                    reason="gateway differs from desired state",
                )
            )
    for slug in sorted(set(current_by_slug) - set(desired_by_slug)):
        snapshot = current_by_slug[slug]
        if slug in managed_slugs:
            disabled = desired_by_slug.get(slug)
            if disabled is None:
                disabled = GatewayDesiredState.model_validate(
                    {
                        "slug": slug,
                        "url": snapshot.url,
                        "description": snapshot.description,
                        "transport": snapshot.transport,
                        "enabled": False,
                    }
                )
            actions.append(
                PlanAction(
                    action="disable",
                    slug=slug,
                    desired=disabled,
                    current=snapshot,
                    managed=True,
                    reason="managed gateway is no longer declared",
                )
            )
    drift = tuple(
        DriftItem(
            slug=slug,
            kind="unknown_gateway",
            detail="gateway exists outside the catalog and will not be deleted",
        )
        for slug in sorted(set(current_by_slug) - set(desired_by_slug) - managed_slugs)
    )
    action_material = [
        {
            "action": action.action,
            "slug": action.slug,
            "desired": action.desired.model_dump(mode="json"),
            "current": action.current.model_dump(mode="json") if action.current else None,
            "managed": action.managed,
        }
        for action in actions
    ]
    plan_hash = hashlib.sha256(
        _canonical(
            {
                "desired_hash": state.desired_hash,
                "actions": action_material,
                "drift": [item.model_dump(mode="json") for item in drift],
            }
        ).encode("utf-8")
    ).hexdigest()
    return ReconcilePlan(
        desired_hash=state.desired_hash,
        plan_hash=plan_hash,
        actions=tuple(actions),
        drift=drift,
        source_files=state.source_files,
    )
