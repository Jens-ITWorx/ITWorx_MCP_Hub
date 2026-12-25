from __future__ import annotations

import hashlib
from pathlib import Path

import yaml

from scripts.promotion_preflight import (
    _RESET,
    CONTEXTFORGE_PRODUCTION_IMAGE,
    IMAGE_ENVIRONMENT,
    REQUIRED_ENV,
    _ComposeMergeLoader,
)

ROOT = Path(__file__).resolve().parents[1]
ENV_EXAMPLE = ROOT / "infrastructure" / "compose" / ".env.example"
INPUT_MAP = ROOT / "infrastructure" / "compose" / "production-input-map.json"
PROD_COMPOSE = ROOT / "infrastructure" / "compose" / "docker-compose.prod.yml"
CONTRACT = ROOT / "infrastructure" / "images" / "contextforge" / "runtime-contract.json"
AUTODEPLOY = ROOT / "infrastructure" / "compose" / "docker-compose.autodeploy.yml"


def test_governed_contextforge_candidate_uses_the_exact_release_revision() -> None:
    document = yaml.load(
        AUTODEPLOY.read_text(encoding="utf-8"),
        Loader=_ComposeMergeLoader,  # noqa: S506
    )
    assert document["services"]["contextforge"]["volumes"] is _RESET
    service = document["services"]["contextforge"]
    assert service["image"] == ("itworx-mcp-hub/contextforge-schema:${HUB_SOURCE_REVISION:-local}")
    assert service["pull_policy"] == "never"
    assert not service.get("build")


def test_contextforge_uses_the_verified_local_compatibility_image() -> None:
    assert "contextforge" not in IMAGE_ENVIRONMENT
    assert "CONTEXTFORGE_IMAGE" not in REQUIRED_ENV
    assert CONTEXTFORGE_PRODUCTION_IMAGE == "itworx-mcp-hub/contextforge-schema:12d4a0c7789c"

    env_example = ENV_EXAMPLE.read_text(encoding="utf-8")
    assert "CONTEXTFORGE_IMAGE=" not in env_example
    assert "CONTEXTFORGE_CONTRACT_SHA256" not in env_example

    input_map = INPUT_MAP.read_text(encoding="utf-8")
    assert '"reference":"*_IMAGE"' in input_map
    assert "CONTEXTFORGE_IMAGE" not in input_map
    assert "CONTEXTFORGE_CONTRACT_SHA256" not in input_map

    production = PROD_COMPOSE.read_text(encoding="utf-8")
    assert f"image: {CONTEXTFORGE_PRODUCTION_IMAGE}" in production
    assert "pull_policy: never" in production


def test_contextforge_contract_digest_is_repository_owned_and_exact() -> None:
    expected = hashlib.sha256(CONTRACT.read_bytes()).hexdigest()
    production = PROD_COMPOSE.read_text(encoding="utf-8")

    assert f'ITWORX_CONTEXTFORGE_EXPECTED_CONTRACT_SHA256: "{expected}"' in production
    assert "${CONTEXTFORGE_CONTRACT_SHA256" not in production
