"""Explicit state transition tables for control-plane records."""

from collections.abc import Mapping

from .errors import InvalidTransition

TRANSITIONS: Mapping[str, Mapping[str, frozenset[str]]] = {
    "connector_health": {
        "unconfigured": frozenset({"checking", "disabled"}),
        "checking": frozenset({"healthy", "degraded", "unavailable", "misconfigured", "disabled"}),
        "healthy": frozenset({"checking", "degraded", "unavailable", "disabled"}),
        "degraded": frozenset({"checking", "healthy", "unavailable", "misconfigured", "disabled"}),
        "unavailable": frozenset({"checking", "degraded", "misconfigured", "disabled"}),
        "misconfigured": frozenset({"checking", "disabled"}),
        "disabled": frozenset(),
    },
    "reconcile": {
        "created": frozenset({"planning"}),
        "planning": frozenset({"planned", "invalid"}),
        "planned": frozenset({"applying", "invalid"}),
        "applying": frozenset({"verifying", "failed"}),
        "verifying": frozenset({"succeeded", "failed"}),
        "succeeded": frozenset(),
        "invalid": frozenset(),
        "failed": frozenset(),
    },
    "client": {
        "pending": frozenset({"active", "disabled"}),
        "active": frozenset({"disabled", "revoked"}),
        "disabled": frozenset({"active", "revoked"}),
        "revoked": frozenset(),
    },
    "operation": {
        "requested": frozenset({"planned", "rejected"}),
        "planned": frozenset({"approval_required", "rejected"}),
        "approval_required": frozenset({"approved", "rejected"}),
        "approved": frozenset({"executing", "rejected"}),
        "executing": frozenset({"verifying", "failed"}),
        "verifying": frozenset({"succeeded", "failed"}),
        "failed": frozenset({"rollback_pending"}),
        "rollback_pending": frozenset({"rolled_back", "rollback_failed"}),
        "rolled_back": frozenset(),
        "rollback_failed": frozenset(),
        "succeeded": frozenset(),
        "rejected": frozenset(),
    },
    "approval": {
        "pending": frozenset({"approved", "rejected", "expired"}),
        "approved": frozenset(),
        "rejected": frozenset(),
        "expired": frozenset(),
    },
    "knowledge": {
        "registered": frozenset({"queued"}),
        "queued": frozenset({"indexing", "failed"}),
        "indexing": frozenset({"current", "failed"}),
        "current": frozenset({"stale"}),
        "stale": frozenset({"queued"}),
        "failed": frozenset({"queued"}),
    },
}


def transition(machine: str, current: str, target: str) -> str:
    """Validate and return a target state for a named state machine."""

    table = TRANSITIONS.get(machine)
    if table is None:
        raise InvalidTransition(f"unknown state machine: {machine}")
    allowed = table.get(current)
    if allowed is None:
        raise InvalidTransition(f"unknown {machine} state: {current}")
    if target not in allowed:
        raise InvalidTransition(f"invalid {machine} transition: {current} -> {target}")
    return target
