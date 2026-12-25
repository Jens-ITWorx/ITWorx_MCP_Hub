"""One reconcile cycle, shared by the Python worker and the native scheduler."""

from __future__ import annotations

import logging
import os
import time
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from scripts.reconcile_gitea_public_surface import reconcile_gitea_public_surface
from services.control_api.contextforge import ContextForgeClient, ContextForgeSettings

from .analytics_jobs import run_analytics_jobs
from .connector_health import record_connector_health
from .state_sync import reconcile_runtime_state
from .synthetic_monitor import AppOpsSyntheticMonitor, GiteaSyntheticMonitor

_LOGGER = logging.getLogger(__name__)


def _record_gitea_health(
    sessions: Any, *, healthy: bool, latency_ms: int | None, error_code: str | None
) -> None:
    # Recording is best-effort: it must never hide or replace the probe outcome.
    try:
        record_connector_health(
            sessions,
            connector_type="gitea",
            healthy=healthy,
            latency_ms=latency_ms,
            error_code=error_code,
            observed_at=datetime.now(UTC),
        )
    except Exception as exc:
        _LOGGER.warning("connector health not recorded: %s", type(exc).__name__)


def contextforge_client() -> ContextForgeClient:
    """Return the ContextForge client a reconcile loop keeps for its lifetime."""
    client = ContextForgeClient(ContextForgeSettings.from_env())
    # Read each scoped worker's inventory once per cycle instead of per gateway.
    client.batch_inventory_enabled = True
    return client


def safe_error_detail(exc: Exception) -> str:
    """Return a bounded operator hint without exposing exception payloads."""
    message = str(exc).lower()
    if "tool inventory parity failed" in message:
        reason = "tool-inventory-parity"
    elif "input schema parity failed" in message:
        reason = "input-schema-parity"
    elif "failed connector preflight" in message:
        reason = "connector-preflight"
    elif "public surface reconciliation did not pass" in message:
        reason = "public-surface-readback"
    elif "appops capability parity" in message:
        reason = "appops-capability-parity"
    else:
        reason = type(exc).__name__
    return f"runtime-reconciliation:{reason}"


def sync_once(
    client: ContextForgeClient,
    sessions: Any,
    catalog_root: Path,
    monitor: GiteaSyntheticMonitor,
    appops_monitor: AppOpsSyntheticMonitor | None = None,
) -> None:
    try:
        reconcile_runtime_state(client, sessions, catalog_root, os.environ["HUB_OIDC_ISSUER"])
        surface = reconcile_gitea_public_surface(client, catalog_root)
        if surface.get("status") != "pass":
            raise RuntimeError("Gitea public surface reconciliation did not pass")
        probe_started = time.monotonic()
        try:
            monitor.probe()
        except Exception:
            _record_gitea_health(
                sessions, healthy=False, latency_ms=None, error_code="SYNTHETIC_PROBE_FAILED"
            )
            raise
        _record_gitea_health(
            sessions,
            healthy=True,
            latency_ms=int((time.monotonic() - probe_started) * 1000),
            error_code=None,
        )
        if appops_monitor is not None and appops_monitor.probe()["status"] != "healthy":
            raise RuntimeError("AppOps capability parity is not verified")
    finally:
        # Analytics runs on its own cadence whatever the reconcile result was; it never raises.
        run_analytics_jobs(sessions, datetime.now(UTC))
