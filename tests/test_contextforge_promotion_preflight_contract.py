from __future__ import annotations

import hashlib
import json
from copy import deepcopy
from typing import Any

from scripts import promotion_preflight as preflight


def _contract() -> dict[str, Any]:
    return json.loads(preflight.CONTEXTFORGE_CONTRACT.read_text(encoding="utf-8"))


def _digest() -> str:
    return hashlib.sha256(preflight.CONTEXTFORGE_CONTRACT.read_bytes()).hexdigest()


def _contextforge_service() -> dict[str, Any]:
    contract = _contract()
    environment = dict(contract["productionEnvironment"])
    environment["ITWORX_CONTEXTFORGE_EXPECTED_CONTRACT_SHA256"] = _digest()
    return {
        "image": preflight.CONTEXTFORGE_PRODUCTION_IMAGE,
        "pull_policy": "never",
        "volumes": [
            "../images/contextforge/single-worker.conf:/app/gunicorn.config.py:ro",
            "../images/contextforge/entrypoint.sh:/opt/itworx/contextforge-entrypoint.sh:ro",
            (
                "../images/contextforge/runtime-contract.json:"
                "/opt/itworx/contextforge-runtime-contract.json:ro"
            ),
            (
                "../../scripts/contextforge_runtime_contract.py:"
                "/opt/itworx/contextforge-runtime-contract.py:ro"
            ),
        ],
        "environment": environment,
        "healthcheck": {
            "test": [
                "CMD-SHELL",
                "/app/.venv/bin/python /opt/itworx/contextforge-runtime-contract.py --health "
                "&& python -c http://127.0.0.1:4444/health",
            ]
        },
    }


def _topology() -> dict[str, Any]:
    services: dict[str, Any] = {}
    for index, service in enumerate(preflight.IMAGE_ENVIRONMENT, 1):
        services[service] = {
            "image": f"registry.example.test/hub/{service}@sha256:{index:064x}"
        }
    services["contextforge"] = _contextforge_service()
    return {"services": services}


def test_contextforge_promotion_contract_accepts_exact_runtime_tuple() -> None:
    results: list[dict[str, str]] = []
    assert preflight._contextforge_contract_checks(  # noqa: SLF001
        {},
        _topology(),
        results,
    )
    assert results == [
        {
            "id": "contextforge.runtime-contract",
            "status": "pass",
            "detail": (
                "ContextForge production image, contract, exact-source runtime "
                "mounts and health gate are exact"
            ),
        }
    ]




def test_contextforge_promotion_contract_rejects_image_or_pull_policy_drift() -> None:
    topology = _topology()
    service = topology["services"]["contextforge"]
    service["image"] = "ghcr.io/ibm/mcp-context-forge:v1.0.10"
    service["pull_policy"] = "always"
    results: list[dict[str, str]] = []
    assert not preflight._contextforge_contract_checks(  # noqa: SLF001
        {},
        topology,
        results,
    )

def test_contextforge_promotion_contract_rejects_digest_drift() -> None:
    topology = _topology()
    topology["services"]["contextforge"]["environment"][
        "ITWORX_CONTEXTFORGE_EXPECTED_CONTRACT_SHA256"
    ] = "0" * 64
    results: list[dict[str, str]] = []
    assert not preflight._contextforge_contract_checks(  # noqa: SLF001
        {},
        topology,
        results,
    )


def test_contextforge_promotion_contract_rejects_transport_drift() -> None:
    topology = _topology()
    service = topology["services"]["contextforge"]
    service["environment"]["USE_STATEFUL_SESSIONS"] = "true"
    results: list[dict[str, str]] = []
    assert not preflight._contextforge_contract_checks(  # noqa: SLF001
        {},
        topology,
        results,
    )


def test_contextforge_promotion_contract_rejects_extra_mount_or_weak_health() -> None:
    topology = _topology()
    service = topology["services"]["contextforge"]
    service["volumes"].append("mutable:/opt/itworx/unreviewed-runtime.py")
    service["healthcheck"] = {"test": ["CMD", "true"]}
    results: list[dict[str, str]] = []
    assert not preflight._contextforge_contract_checks(  # noqa: SLF001
        {},
        topology,
        results,
    )


def test_generic_image_preflight_also_runs_contextforge_contract_gate() -> None:
    topology = _topology()
    environment = {
        "REGISTRY_HOST": "registry.example.test",
        "REGISTRY_NAMESPACE": "hub",
    }
    results: list[dict[str, str]] = []
    assert preflight._image_checks(  # noqa: SLF001
        environment,
        topology,
        results,
        verify_registry=False,
    )
    matching = [item for item in results if item["id"] == "contextforge.runtime-contract"]
    assert len(matching) == 1
    assert matching[0]["status"] == "pass"


def test_generic_image_preflight_fails_when_contextforge_contract_drifts() -> None:
    topology = deepcopy(_topology())
    service = topology["services"]["contextforge"]
    service["environment"]["MCPGATEWAY_SKIP_MIGRATIONS"] = "false"
    environment = {
        "REGISTRY_HOST": "registry.example.test",
        "REGISTRY_NAMESPACE": "hub",
    }
    results: list[dict[str, str]] = []
    assert not preflight._image_checks(  # noqa: SLF001
        environment,
        topology,
        results,
        verify_registry=False,
    )
