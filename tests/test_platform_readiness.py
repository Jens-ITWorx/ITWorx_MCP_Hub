from __future__ import annotations

import asyncio
import io
import json
import urllib.error
from datetime import UTC, datetime, timedelta
from typing import Any

import httpx
import pytest
from starlette.testclient import TestClient

from services.runtime import connector_appops
from services.runtime.connector_appops import (
    PUBLIC_TO_UPSTREAM,
    UPSTREAM_TO_PUBLIC,
    discover_capabilities,
)
from services.runtime.platform_readiness import capability_layer, readiness_snapshot
from services.runtime.synthetic_monitor import AppOpsSyntheticMonitor

TOOLS = frozenset(PUBLIC_TO_UPSTREAM)
CANARY = "Authorization: Bearer private-secret-canary"
NOW = datetime(2026, 10, 11, tzinfo=UTC)


def test_exact_names_detect_equal_count_drift_and_hide_unknown_names() -> None:
    missing = next(iter(TOOLS))
    layer = capability_layer(
        "connector",
        expected_tools=TOOLS,
        allowed_tools=TOOLS,
        observed_tools=(TOOLS - {missing}) | {CANARY},
        observed_at=NOW.isoformat(),
        complete=True,
        source_revision=CANARY,
        now=NOW,
    )
    assert layer["status"] == "degraded"
    assert layer["missingTools"] == [missing]
    assert layer["unknownToolCount"] == 1
    assert layer["sourceRevision"] is None
    assert CANARY not in json.dumps(layer)


@pytest.mark.parametrize("seconds,complete", [(301, True), (-1, True), (0, False)])
def test_stale_future_or_partial_evidence_never_healthy(seconds: int, complete: bool) -> None:
    layer = capability_layer(
        "connector",
        expected_tools=TOOLS,
        allowed_tools=TOOLS,
        observed_tools=TOOLS,
        observed_at=(NOW - timedelta(seconds=seconds)).isoformat(),
        complete=complete,
        now=NOW,
    )
    assert layer["status"] == "unknown"


def test_snapshot_does_not_substitute_gateway_for_public_or_client() -> None:
    layer = capability_layer(
        "gateway",
        expected_tools=TOOLS,
        allowed_tools=TOOLS,
        observed_tools=TOOLS,
        observed_at=NOW.isoformat(),
        complete=True,
        now=NOW,
    )
    snapshot = readiness_snapshot(
        project="server-ops",
        environment="prod",
        layers={"gateway": layer},
        expected_tools=TOOLS,
        allowed_tools=TOOLS,
        now=NOW,
    )
    assert snapshot["status"] == "unknown"
    assert {item["id"]: item["status"] for item in snapshot["layers"]} == {
        "source": "unknown",
        "connector": "unknown",
        "gateway": "healthy",
        "public": "unknown",
        "client": "unknown",
    }


def discovery(mode: str) -> tuple[dict[str, Any], list[str]]:
    methods: list[str] = []

    def handle(request: httpx.Request) -> httpx.Response:
        assert request.url == "https://appops.invalid/mcp/"
        assert request.headers["authorization"] == "Bearer test-service-token"
        payload = json.loads(request.content)
        methods.append(payload["method"])
        if mode == "unauthorized":
            return httpx.Response(401, json={"error": CANARY})
        if mode == "timeout":
            raise httpx.ReadTimeout(CANARY)
        if payload["method"] == "notifications/initialized":
            return httpx.Response(202)
        if payload["method"] == "initialize":
            result: dict[str, Any] = {
                "protocolVersion": "2025-03-26",
                "serverInfo": {"secret": CANARY},
            }
        else:
            names = list(UPSTREAM_TO_PUBLIC)
            if mode == "missing":
                names = [name for name in names if not name.startswith("appops.")]
            if mode == "equal_count":
                names[-1] = CANARY
            result = {"tools": [{"name": name, "description": CANARY} for name in names]}
            if mode == "extra":
                result["tools"].append({"name": CANARY})
            if mode == "duplicate":
                result["tools"].append({"name": names[0]})
            if mode == "oversize":
                result["padding"] = "X" * (512 * 1024)
            if mode == "cursor_loop":
                result = {"tools": [], "nextCursor": CANARY}
            if mode == "pagination":
                cursor = payload["params"].get("cursor")
                result["tools"] = result["tools"][:10] if not cursor else result["tools"][10:]
                if not cursor:
                    result["nextCursor"] = "page-two"
        return httpx.Response(200, json={"jsonrpc": "2.0", "id": payload["id"], "result": result})

    async def run() -> dict[str, Any]:
        async with httpx.AsyncClient(transport=httpx.MockTransport(handle)) as client:
            return await discover_capabilities(
                client, "https://appops.invalid", "test-service-token"
            )

    return asyncio.run(run()), methods


@pytest.mark.parametrize("mode", ["healthy", "pagination", "extra"])
def test_authenticated_discovery_uses_registered_names_only(mode: str) -> None:
    layer, methods = discovery(mode)
    assert layer["status"] == "healthy"
    assert layer["tools"] == sorted(TOOLS)
    assert layer["observedCount"] == 29
    assert layer["excludedUpstreamToolCount"] == (1 if mode == "extra" else 0)
    assert set(methods) == {"initialize", "notifications/initialized", "tools/list"}
    assert CANARY not in json.dumps(layer)


@pytest.mark.parametrize("mode,missing", [("missing", 4), ("equal_count", 1)])
def test_discovery_names_not_count_determine_drift(mode: str, missing: int) -> None:
    layer, _ = discovery(mode)
    assert layer["status"] == "degraded"
    assert len(layer["missingTools"]) == missing
    assert layer["observedCount"] == 29 - missing
    assert CANARY not in json.dumps(layer)


@pytest.mark.parametrize(
    "mode", ["unauthorized", "timeout", "duplicate", "oversize", "cursor_loop"]
)
def test_untrusted_or_incomplete_discovery_cannot_prove_readiness(mode: str) -> None:
    layer, methods = discovery(mode)
    assert layer["status"] == "unknown"
    assert layer["complete"] is False
    assert len(methods) <= 4
    assert CANARY not in json.dumps(layer)


@pytest.mark.parametrize("http_status", [200, 503])
def test_monitor_compares_source_inventory_to_older_connector(
    monkeypatch: pytest.MonkeyPatch, http_status: int
) -> None:
    names = sorted(name for name in TOOLS if not name.startswith("server.appops."))
    payload = json.dumps(
        {
            "capabilities": {
                "tools": names,
                "complete": True,
                "observedAt": datetime.now(UTC).isoformat(),
                "sourceRevision": "a" * 40,
                "rawSecret": CANARY,
            }
        }
    ).encode()

    class Response(io.BytesIO):
        status = 200

    def open_response(*args: Any, **kwargs: Any) -> Any:
        if http_status == 503:
            raise urllib.error.HTTPError(
                "http://connector-appops:8080/health/ready",
                503,
                "unavailable",
                {},
                io.BytesIO(payload),
            )
        return Response(payload)

    monkeypatch.setattr("urllib.request.urlopen", open_response)
    layer = AppOpsSyntheticMonitor().probe()
    assert layer["status"] == "degraded"
    assert layer["observedCount"] == 25
    assert len(layer["missingTools"]) == 4
    assert layer["sourceRevision"] == "a" * 40
    assert CANARY not in json.dumps(layer)


@pytest.mark.parametrize(
    "payload",
    [
        {"upstream": {"token": CANARY}},
        {"capabilities": {"tools": [CANARY], "complete": False}},
        {
            "capabilities": {
                "tools": sorted(TOOLS),
                "complete": True,
                "observedAt": "2020-01-01T00:00:00+00:00",
            }
        },
    ],
)
def test_monitor_rejects_legacy_partial_and_stale_readiness(
    monkeypatch: pytest.MonkeyPatch, payload: dict[str, Any]
) -> None:
    class Response(io.BytesIO):
        status = 200

    monkeypatch.setattr(
        "urllib.request.urlopen", lambda *a, **kw: Response(json.dumps(payload).encode())
    )
    layer = AppOpsSyntheticMonitor().probe()
    assert layer["status"] == "unknown"
    assert CANARY not in json.dumps(layer)


def test_discovery_has_an_overall_deadline(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(connector_appops, "DISCOVERY_DEADLINE_SECONDS", 0.01)

    async def handle(request: httpx.Request) -> httpx.Response:
        await asyncio.sleep(1)
        raise AssertionError("Total deadline must cancel the request")

    async def run() -> dict[str, Any]:
        async with httpx.AsyncClient(transport=httpx.MockTransport(handle)) as client:
            return await discover_capabilities(client, "https://appops.invalid", "test-token")

    layer = asyncio.run(run())
    assert layer["status"] == "unknown"
    assert layer["complete"] is False


def test_readiness_rejects_auth_failure_without_echoing_upstream(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    real_client = httpx.AsyncClient
    monkeypatch.setattr(
        connector_appops,
        "_settings",
        lambda: (
            "https://appops.invalid",
            "test-token",
            {"server-ops"},
            b"test-signing-key",
        ),
    )
    monkeypatch.setattr(
        connector_appops.httpx,
        "AsyncClient",
        lambda **kwargs: real_client(
            transport=httpx.MockTransport(lambda _: httpx.Response(401, json={"secret": CANARY})),
            **kwargs,
        ),
    )
    with TestClient(connector_appops.build_application()) as client:
        assert client.get("/health").status_code == 200
        response = client.get("/health/ready")
    assert response.status_code == 503
    assert response.json()["status"] == "unavailable"
    assert response.json()["capabilities"]["status"] == "unknown"
    assert CANARY not in response.text
