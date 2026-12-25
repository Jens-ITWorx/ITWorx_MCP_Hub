"""Measured readiness of the two processes the policy gate consists of.

The dataplane router decides every MCP call; the worker keeps the routes and allowlists it
decides on up to date. Both answer ``/health/ready`` on the internal control network.
"""

from __future__ import annotations

import threading
import time
from collections.abc import Mapping
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime
from typing import Any

import httpx

_FRESH_SECONDS = 15.0
_STALE_SECONDS = 90.0
_TIMEOUT_SECONDS = 2.0
# How long a request waits for the first measurement. A name lookup is not covered by the
# HTTP timeout, so the wait is bounded here instead.
_WAIT_SECONDS = 2.5
_LABELS = {"router": "MCP router", "worker": "Reconciliation worker"}


class ComponentMonitor:
    """Probe at most once per interval, whoever asks; an empty URL is never probed."""

    def __init__(
        self, urls: Mapping[str, str], *, transport: httpx.BaseTransport | None = None
    ) -> None:
        self._urls = {name: url.rstrip("/") for name, url in urls.items()}
        self._transport = transport
        self._lock = threading.Lock()
        self._running: threading.Event | None = None
        self._observed: dict[str, tuple[float, dict[str, Any]]] = {}

    def forget(self) -> None:
        """Drop the measurements, so the next snapshot probes again."""
        with self._lock:
            self._observed.clear()

    def _probe(self, name: str) -> dict[str, Any]:
        label = _LABELS.get(name, name)
        detail = ""
        try:
            with httpx.Client(transport=self._transport, timeout=_TIMEOUT_SECONDS) as client:
                response = client.get(f"{self._urls[name]}/health/ready")
            payload = response.json() if len(response.content) <= 65536 else None
            reported = payload if isinstance(payload, dict) else {}
            ready = response.status_code == 200 and reported.get("status") == "ready"
            if not ready:
                detail = str(reported.get("detail") or "")[:200]
        except (httpx.HTTPError, ValueError):
            ready = False
            detail = "no usable answer"
        return {
            "state": "healthy" if ready else "unavailable",
            "detail": (
                f"{label} readiness verified."
                if ready
                else f"{label} is not ready" + (f": {detail}." if detail else ".")
            ),
            "observedAt": datetime.now(UTC).isoformat(),
        }

    def _refresh(self) -> threading.Event:
        """Start a probe round unless one runs; the event is set when it is done."""
        with self._lock:
            if self._running is not None:
                return self._running
            done = self._running = threading.Event()

        def run() -> None:
            try:
                names = [name for name, url in self._urls.items() if url]
                with ThreadPoolExecutor(max_workers=max(1, len(names))) as pool:
                    results = list(pool.map(self._probe, names))
                with self._lock:
                    observed = time.monotonic()
                    self._observed = {
                        name: (observed, result)
                        for name, result in zip(names, results, strict=True)
                    }
            finally:
                with self._lock:
                    self._running = None
                done.set()

        threading.Thread(target=run, name="component-readiness", daemon=True).start()
        return done

    def snapshot(self) -> dict[str, dict[str, Any]]:
        probed = [name for name, url in self._urls.items() if url]
        with self._lock:
            oldest = min(
                (self._observed.get(name, (float("-inf"),))[0] for name in probed), default=None
            )
        if oldest is not None and time.monotonic() - oldest > _FRESH_SECONDS:
            self._refresh().wait(_WAIT_SECONDS)
        with self._lock:
            observed = dict(self._observed)
        return {name: self._state(name, observed.get(name)) for name in self._urls}

    @staticmethod
    def _state(name: str, observed: tuple[float, dict[str, Any]] | None) -> dict[str, Any]:
        if observed is None or time.monotonic() - observed[0] > _STALE_SECONDS:
            return {
                "state": "unknown",
                "detail": f"{_LABELS.get(name, name)} readiness has not been measured.",
                "observedAt": None if observed is None else observed[1]["observedAt"],
            }
        return dict(observed[1])

    @staticmethod
    def policy_gate(components: Mapping[str, Mapping[str, Any]]) -> tuple[str, str]:
        """State and detail of the gate: no router is no gate, no worker is a stale one."""
        router, worker = components["router"], components["worker"]
        if router["state"] != "healthy":
            return str(router["state"]), str(router["detail"])
        if worker["state"] == "unavailable":
            return "degraded", str(worker["detail"])
        if worker["state"] != "healthy":
            return "unknown", str(worker["detail"])
        return "healthy", "Router and worker readiness verified."
