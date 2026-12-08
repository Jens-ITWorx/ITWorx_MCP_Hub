from __future__ import annotations

import time
from typing import Any
from unittest.mock import patch

from services.control_api.auth.models import ManagementRole
from services.runtime import control_api

pytest_plugins = ("tests.test_wp230_rbac",)


def test_dashboard_connector_readiness_comes_from_the_background_probe(
    role_sessions: Any,
) -> None:
    calls: list[str] = []

    def probe(slug: str) -> dict[str, Any]:
        calls.append(slug)
        return {"reachable": slug.endswith("gitea"), "status": "ready", "detail": "probed"}

    viewer = role_sessions[ManagementRole.VIEWER]
    with patch.object(control_api, "_direct_connector_readiness", probe):
        first = viewer.get("/api/dashboard")
        assert first.status_code == 200
        deadline = time.monotonic() + 5
        while not calls and time.monotonic() < deadline:
            time.sleep(0.05)
        time.sleep(0.2)
        second = viewer.get("/api/dashboard").json()
    assert calls, "the dashboard never started a readiness probe"
    sources = {item["readiness"]["source"] for item in second["connectors"]}
    assert "probed" in sources
    states = {item["readiness"]["state"] for item in second["connectors"]}
    assert states <= {"healthy", "unavailable", "unknown"}
