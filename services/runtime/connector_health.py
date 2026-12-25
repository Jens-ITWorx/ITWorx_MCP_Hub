"""Persist synthetic connector probe results to the connector health columns."""

from __future__ import annotations

from datetime import datetime
from typing import Any

from sqlalchemy import update

from services.control_api.persistence.models import ConnectorRow

# The probe owns these states. An operator-set `misconfigured` or `disabled`
# stays until an operator changes it; the probe still records its observations.
_PROBE_OWNED_STATES = ("unconfigured", "checking", "healthy", "degraded", "unavailable")


def record_connector_health(
    sessions: Any,
    *,
    connector_type: str,
    healthy: bool,
    latency_ms: int | None,
    error_code: str | None,
    observed_at: datetime,
) -> int:
    """Write one probe outcome to every enabled connector of this type.

    Observations (time, latency, error code) are written on every probe. The
    health state changes only from a probe-owned state, and only a real change
    bumps `revision`, so optimistic writers see it without a bump every cycle.
    """
    state = "healthy" if healthy else "unavailable"
    enabled = (ConnectorRow.type == connector_type, ConnectorRow.enabled.is_(True))
    with sessions() as session, session.begin():
        result = session.execute(
            update(ConnectorRow)
            .where(*enabled)
            .values(
                last_check_at=observed_at,
                latency_ms=latency_ms,
                stable_error_code=error_code,
                sanitized_error=None,
            )
        )
        session.execute(
            update(ConnectorRow)
            .where(
                *enabled,
                ConnectorRow.health_state.in_(_PROBE_OWNED_STATES),
                ConnectorRow.health_state != state,
            )
            .values(health_state=state, revision=ConnectorRow.revision + 1)
        )
        return int(getattr(result, "rowcount", 0) or 0)
