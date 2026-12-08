"""Secret-free capability evidence; each boundary must be observed independently."""

from __future__ import annotations

import re
from collections.abc import Iterable, Mapping
from datetime import UTC, datetime
from typing import Any

LAYER_IDS = ("source", "connector", "gateway", "public", "client")
MAX_EVIDENCE_AGE_SECONDS = 300
_REVISION = re.compile(r"^[0-9a-f]{40}$")


def validated_revision(value: Any) -> str | None:
    return value if isinstance(value, str) and _REVISION.fullmatch(value) else None


def capability_layer(
    layer_id: str,
    *,
    expected_tools: frozenset[str],
    allowed_tools: frozenset[str],
    observed_tools: Iterable[str] | None = None,
    observed_at: str | None = None,
    complete: bool = False,
    source_revision: str | None = None,
    now: datetime | None = None,
) -> dict[str, Any]:
    if layer_id not in LAYER_IDS or not expected_tools <= allowed_tools:
        raise ValueError("Invalid capability evidence scope")
    current = now or datetime.now(UTC)
    timestamp = None
    if isinstance(observed_at, str):
        try:
            parsed = datetime.fromisoformat(observed_at)
            if parsed.tzinfo is not None:
                timestamp = parsed.astimezone(UTC)
        except ValueError:
            pass
    observed = None if observed_tools is None else set(observed_tools)
    known = set() if observed is None else observed & allowed_tools
    missing = sorted(expected_tools - known) if observed is not None else []
    unexpected = sorted(known - expected_tools)
    unknown_count = 0 if observed is None else len(observed - allowed_tools)
    fresh = (
        timestamp is not None
        and 0 <= (current - timestamp).total_seconds() <= MAX_EVIDENCE_AGE_SECONDS
    )
    if observed is None:
        status, detail = "unknown", "EVIDENCE_UNAVAILABLE"
    elif not complete:
        status, detail = "unknown", "DISCOVERY_INCOMPLETE"
    elif not fresh:
        status, detail = "unknown", "EVIDENCE_STALE"
    elif missing or unexpected or unknown_count:
        status, detail = "degraded", "CAPABILITY_DRIFT"
    else:
        status, detail = "healthy", "CAPABILITIES_MATCH"
    return {
        "id": layer_id,
        "status": status,
        "expectedCount": len(expected_tools),
        "observedCount": None if observed is None else len(known),
        "missingTools": missing,
        "unexpectedTools": unexpected,
        "unknownToolCount": unknown_count,
        "observedAt": timestamp.isoformat() if timestamp else None,
        "sourceRevision": validated_revision(source_revision),
        "detail": detail,
        "nextAction": ("NONE" if status == "healthy" else f"VERIFY_{layer_id.upper()}_DISCOVERY"),
    }


def readiness_snapshot(
    *,
    project: str,
    environment: str,
    layers: Mapping[str, dict[str, Any]],
    expected_tools: frozenset[str],
    allowed_tools: frozenset[str],
    now: datetime | None = None,
) -> dict[str, Any]:
    """Collect internally constructed layers, leaving unobserved boundaries unknown."""
    current = now or datetime.now(UTC)
    values = [
        layers.get(layer_id)
        or capability_layer(
            layer_id, expected_tools=expected_tools, allowed_tools=allowed_tools, now=current
        )
        for layer_id in LAYER_IDS
    ]
    statuses = {value["status"] for value in values}
    status = (
        "degraded" if "degraded" in statuses else "unknown" if "unknown" in statuses else "healthy"
    )
    return {
        "generatedAt": current.isoformat(),
        "project": project,
        "environment": environment,
        "status": status,
        "layers": values,
    }
