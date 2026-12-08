"""Permanent, secret-free synthetic monitoring for the governed Gitea surface."""

from __future__ import annotations

import json
import re
import urllib.error
import urllib.request
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from services.control_api.catalog import load_document

from .connector_appops import PUBLIC_TO_UPSTREAM
from .platform_readiness import capability_layer

_GITEA_READY_URL = "http://connector-gitea:8080/health/ready"
_FINGERPRINT = re.compile(r"^[0-9a-f]{64}$")
_MAX_RESPONSE_BYTES = 32 * 1024
_APPOPS_READY_URL = "http://connector-appops:8080/health/ready"


@dataclass(frozen=True)
class SyntheticSnapshot:
    tool_count: int
    capability_fingerprint: str
    upstream: str


def expected_gitea_wire_tools(catalog_root: Path) -> frozenset[str]:
    names: set[str] = set()
    for path in sorted((catalog_root / "tools").glob("*.yaml")):
        value = load_document(path)
        spec = value.get("spec", {}) if isinstance(value, dict) else {}
        if spec.get("connectorType") != "gitea":
            continue
        name = spec.get("connectorToolName", spec.get("canonicalName"))
        if not isinstance(name, str) or not name:
            raise ValueError("Gitea catalog carries an invalid connector tool name")
        names.add(name)
    if not names:
        raise ValueError("Gitea synthetic monitor has no expected tools")
    return frozenset(names)


class GiteaSyntheticMonitor:
    """Probe upstream reachability and detect capability drift every worker cycle."""

    def __init__(self, catalog_root: Path) -> None:
        self.expected_tools = expected_gitea_wire_tools(catalog_root)
        self._baseline_fingerprint: str | None = None

    def probe(self) -> SyntheticSnapshot:
        request = urllib.request.Request(  # noqa: S310 - fixed internal allowlisted endpoint
            _GITEA_READY_URL,
            headers={"Accept": "application/json"},
            method="GET",
        )
        try:
            with urllib.request.urlopen(request, timeout=5) as response:  # noqa: S310
                raw = response.read(_MAX_RESPONSE_BYTES + 1)
                status = int(response.status)
        except (OSError, urllib.error.URLError) as exc:
            raise RuntimeError("Gitea synthetic readiness probe failed") from exc
        if status != 200 or len(raw) > _MAX_RESPONSE_BYTES:
            raise RuntimeError("Gitea synthetic readiness response is invalid")
        try:
            payload: Any = json.loads(raw)
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise RuntimeError("Gitea synthetic readiness response is invalid") from exc
        if not isinstance(payload, dict):
            raise RuntimeError("Gitea synthetic readiness response is invalid")
        fingerprint = payload.get("capabilityFingerprint")
        tool_count = payload.get("toolCount")
        if (
            payload.get("status") != "ready"
            or payload.get("upstream") != "reachable"
            or not isinstance(tool_count, int)
            or tool_count != len(self.expected_tools)
            or not isinstance(fingerprint, str)
            or not _FINGERPRINT.fullmatch(fingerprint)
        ):
            raise RuntimeError("Gitea synthetic capability contract drifted")
        if self._baseline_fingerprint is not None and fingerprint != self._baseline_fingerprint:
            raise RuntimeError("Gitea synthetic capability fingerprint changed unexpectedly")
        self._baseline_fingerprint = fingerprint
        return SyntheticSnapshot(
            tool_count=tool_count,
            capability_fingerprint=fingerprint,
            upstream="reachable",
        )


class AppOpsSyntheticMonitor:
    """Compare exact source names to connector evidence, including degraded HTTP 503."""

    def __init__(self) -> None:
        self.expected_tools = frozenset(PUBLIC_TO_UPSTREAM)

    def probe(self) -> dict[str, Any]:
        evidence: Any = None
        request = urllib.request.Request(  # noqa: S310 - fixed internal endpoint
            _APPOPS_READY_URL, headers={"Accept": "application/json"}, method="GET"
        )
        try:
            try:
                response = urllib.request.urlopen(request, timeout=5)  # noqa: S310
            except urllib.error.HTTPError as exc:
                if exc.code != 503:
                    raise
                response = exc
            with response:
                raw = response.read(_MAX_RESPONSE_BYTES + 1)
                if len(raw) <= _MAX_RESPONSE_BYTES and response.status in {200, 503}:
                    payload = json.loads(raw)
                    if isinstance(payload, dict):
                        evidence = payload.get("capabilities")
        except (OSError, urllib.error.URLError, ValueError, TypeError):
            pass
        if not isinstance(evidence, dict):
            evidence = {}
        names = evidence.get("tools")
        valid = (
            isinstance(names, list)
            and len(names) <= 2048
            and all(isinstance(name, str) and len(name) <= 256 for name in names)
            and len(names) == len(set(names))
        )
        return capability_layer(
            "connector",
            expected_tools=self.expected_tools,
            allowed_tools=self.expected_tools,
            observed_tools=names if valid else None,
            observed_at=evidence.get("observedAt"),
            complete=valid and evidence.get("complete") is True,
            source_revision=evidence.get("sourceRevision"),
        )
