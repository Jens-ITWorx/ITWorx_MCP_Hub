"""Read-only alias registry with bounded cache and explicit invalidation."""

from __future__ import annotations

import threading
import time
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from typing import Protocol
from uuid import UUID

from .models import AliasRecord, EnvironmentName, RouterSettings


class AliasStateSource(Protocol):
    def aliases(self) -> Iterable[AliasRecord]: ...


class StaticAliasSource:
    """Immutable source used by tests and bootstrap wiring; the router has no mutation API."""

    def __init__(self, records: Iterable[AliasRecord]) -> None:
        values = tuple(records)
        identities = {(record.project_slug, record.environment) for record in values}
        if len(identities) != len(values):
            raise ValueError("duplicate stable endpoint alias")
        self._records = values

    def aliases(self) -> tuple[AliasRecord, ...]:
        return self._records


@dataclass(frozen=True)
class _Snapshot:
    records: Mapping[str, AliasRecord]
    expires_at: float


class AliasRegistry:
    """Resolve aliases from one snapshot of the source, refreshed at most once per TTL.

    Every lookup, including one for an alias that does not exist, is answered from
    the same snapshot, so an unknown slug no longer costs a full source read. A new
    or removed alias, and a changed binding, becomes visible within the TTL, the
    same bound that already applied to a cached alias. Bindings are still checked
    per caller on every request by the proxy; nothing here decides authorization.
    """

    def __init__(self, source: AliasStateSource, *, settings: RouterSettings | None = None) -> None:
        self.source = source
        self.settings = settings or RouterSettings()
        self._snapshot: _Snapshot | None = None
        self._lock = threading.RLock()
        self._refresh_lock = threading.Lock()

    def _read_source(self) -> dict[str, AliasRecord]:
        records: dict[str, AliasRecord] = {}
        for record in self.source.aliases():
            records.setdefault(record.alias, record)
        return records

    def _current(self) -> Mapping[str, AliasRecord]:
        with self._lock:
            snapshot = self._snapshot
        if snapshot is not None and snapshot.expires_at > time.monotonic():
            return snapshot.records
        # One reader refreshes; concurrent lookups wait for that read instead of
        # each issuing their own.
        with self._refresh_lock:
            with self._lock:
                snapshot = self._snapshot
            if snapshot is not None and snapshot.expires_at > time.monotonic():
                return snapshot.records
            records = self._read_source()
            with self._lock:
                self._snapshot = _Snapshot(
                    records, time.monotonic() + self.settings.alias_cache_ttl_seconds
                )
            return records

    def resolve(self, project_slug: str, environment: EnvironmentName) -> AliasRecord | None:
        return self._current().get(f"/mcp/{project_slug}/{environment}")

    def invalidate(self, *, project_slug: str | None = None, client_id: UUID | None = None) -> None:
        # Any invalidation drops the whole snapshot; the next lookup reads the source.
        with self._lock:
            self._snapshot = None

    def health(self) -> dict[str, int | str]:
        with self._lock:
            snapshot = self._snapshot
        fresh = snapshot is not None and snapshot.expires_at > time.monotonic()
        try:
            registered = len(snapshot.records) if fresh and snapshot else len(self._read_source())
        except Exception:
            registered = 0
        return {
            "status": "ready" if registered else "not-ready",
            "registered_aliases": registered,
            "cached_aliases": len(snapshot.records) if fresh and snapshot else 0,
        }
