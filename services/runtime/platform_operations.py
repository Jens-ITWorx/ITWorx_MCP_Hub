"""Read-only AppOps boundary observations for the management console."""

from __future__ import annotations

import os
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import yaml  # type: ignore[import-untyped]

from services.control_api.contextforge import ContextForgeClient

from .connector_appops import PUBLIC_TO_UPSTREAM
from .platform_readiness import capability_layer, readiness_snapshot
from .synthetic_monitor import AppOpsSyntheticMonitor


def appops_readiness(
    catalog_root: Path, client: ContextForgeClient, monitor: AppOpsSyntheticMonitor
) -> dict[str, Any]:
    """Observe fixed internal routes. Public/client evidence is never inferred."""
    expected = frozenset(PUBLIC_TO_UPSTREAM)
    now = datetime.now(UTC)
    registered = set()
    for path in (catalog_root / "tools").glob("*.yaml"):
        document = yaml.safe_load(path.read_text(encoding="utf-8"))
        if isinstance(document, dict):
            spec = document.get("spec", {})
            if isinstance(spec, dict) and spec.get("connectorType") == "appops":
                name = spec.get("canonicalName")
                if isinstance(name, str):
                    registered.add(name)
    layers = {
        "source": capability_layer(
            "source",
            expected_tools=expected,
            allowed_tools=expected,
            observed_tools=registered,
            observed_at=now.isoformat(),
            complete=True,
            source_revision=os.environ.get("HUB_SOURCE_REVISION"),
            now=now,
        ),
        "connector": monitor.probe(),
    }
    try:
        handle = client.registered_gateway("itworx-appops")
        if handle is not None:
            tools = client.list_gateway_tools(handle)
            names = [tool.published_name for tool in tools]
            layers["gateway"] = capability_layer(
                "gateway",
                expected_tools=expected,
                allowed_tools=expected,
                observed_tools=names,
                observed_at=datetime.now(UTC).isoformat(),
                complete=handle.snapshot.enabled
                and len(names) == len(set(names))
                and handle.snapshot.status.lower() in {"active", "healthy", "online", "ready"},
            )
    except Exception:
        # Transport errors may carry credentials or untrusted upstream text.
        layers["gateway"] = capability_layer(
            "gateway", expected_tools=expected, allowed_tools=expected
        )
    return readiness_snapshot(
        project="server-ops",
        environment="prod",
        layers=layers,
        expected_tools=expected,
        allowed_tools=expected,
    )
