from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock

import pytest

from services.runtime.connector_appops import PUBLIC_TO_UPSTREAM
from services.runtime.platform_operations import appops_readiness

ROOT = Path(__file__).resolve().parents[1]


def test_internal_parity_never_claims_public_or_client_success():
    client = Mock()
    client.registered_gateway.return_value = SimpleNamespace(
        snapshot=SimpleNamespace(enabled=True, status="active")
    )
    client.list_gateway_tools.return_value = [
        SimpleNamespace(published_name=name) for name in PUBLIC_TO_UPSTREAM
    ]
    monitor = Mock()
    monitor.probe.return_value = {"id": "connector", "status": "healthy"}
    result = appops_readiness(ROOT / "catalog", client, monitor)
    layers = {item["id"]: item for item in result["layers"]}
    assert layers["source"]["status"] == "healthy"
    assert layers["gateway"]["status"] == "healthy"
    assert layers["public"]["status"] == layers["client"]["status"] == "unknown"
    assert result["status"] == "unknown"
    client.ensure_gateway.assert_not_called()
    client.refresh_gateway.assert_not_called()


def test_missing_gateway_names_are_exact_and_transport_errors_are_redacted():
    client = Mock()
    client.registered_gateway.side_effect = RuntimeError("Bearer secret-canary")
    monitor = Mock()
    monitor.probe.return_value = {"id": "connector", "status": "unknown"}
    result = appops_readiness(ROOT / "catalog", client, monitor)
    assert "secret-canary" not in str(result)
    assert next(item for item in result["layers"] if item["id"] == "gateway")["status"] == "unknown"
    client.registered_gateway.side_effect = None
    client.registered_gateway.return_value = SimpleNamespace(
        snapshot=SimpleNamespace(enabled=True, status="active")
    )
    names = sorted(PUBLIC_TO_UPSTREAM)
    client.list_gateway_tools.return_value = [
        SimpleNamespace(published_name=name) for name in names[4:]
    ]
    result = appops_readiness(ROOT / "catalog", client, monitor)
    gateway = next(item for item in result["layers"] if item["id"] == "gateway")
    assert gateway["missingTools"] == names[:4]
    assert gateway["status"] == "degraded"
    client.list_gateway_tools.return_value = [
        SimpleNamespace(published_name=name) for name in [*names, names[0]]
    ]
    duplicate = appops_readiness(ROOT / "catalog", client, monitor)
    assert (
        next(item for item in duplicate["layers"] if item["id"] == "gateway")["status"] == "unknown"
    )


def test_worker_readiness_requires_appops_parity_without_repeating_mutations(monkeypatch):
    from services.runtime import reconcile_cycle, worker

    reconcile = Mock()
    monkeypatch.setattr(reconcile_cycle, "reconcile_runtime_state", reconcile)
    monkeypatch.setattr(
        reconcile_cycle, "reconcile_gitea_public_surface", lambda *_: {"status": "pass"}
    )
    monkeypatch.setenv("HUB_OIDC_ISSUER", "https://identity.test")
    gitea, appops = Mock(), Mock()
    appops.probe.return_value = {"status": "degraded"}
    with pytest.raises(RuntimeError, match="AppOps capability parity"):
        worker._sync_once(Mock(), Mock(), ROOT / "catalog", gitea, appops)
    assert reconcile.call_count == 1
    assert gitea.probe.call_count == appops.probe.call_count == 1
    assert worker._safe_error_detail(RuntimeError("AppOps capability parity unverified")) == (
        "runtime-reconciliation:appops-capability-parity"
    )
