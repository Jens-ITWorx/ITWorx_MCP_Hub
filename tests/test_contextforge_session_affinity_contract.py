from __future__ import annotations

from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[1]
COMPOSE = ROOT / "infrastructure" / "compose" / "docker-compose.yml"
PROD_COMPOSE = ROOT / "infrastructure" / "compose" / "docker-compose.prod.yml"
ENTRYPOINT = ROOT / "infrastructure" / "images" / "contextforge" / "entrypoint.sh"


def test_multiworker_contextforge_enforces_shared_session_affinity() -> None:
    document = yaml.safe_load(COMPOSE.read_text(encoding="utf-8"))
    environment = document["services"]["contextforge"]["environment"]
    entrypoint = ENTRYPOINT.read_text(encoding="utf-8")

    workers = int(str(environment["GUNICORN_WORKERS"]))
    assert workers > 1, "This contract protects the base multi-worker topology."
    assert 'export CACHE_TYPE="${CACHE_TYPE:-redis}"' in entrypoint
    assert 'export USE_STATEFUL_SESSIONS="${USE_STATEFUL_SESSIONS:-true}"' in entrypoint
    assert (
        'export MCPGATEWAY_SESSION_AFFINITY_ENABLED="${MCPGATEWAY_SESSION_AFFINITY_ENABLED:-true}"'
        in entrypoint
    )
    assert (
        'export MCPGATEWAY_SESSION_AFFINITY_TTL="${MCPGATEWAY_SESSION_AFFINITY_TTL:-3600}"'
        in entrypoint
    )


def test_multiworker_contextforge_rejects_affinity_weakening() -> None:
    entrypoint = ENTRYPOINT.read_text(encoding="utf-8")

    assert "fail_session_topology" in entrypoint
    assert '[ "$CACHE_TYPE" = "redis" ] || fail_session_topology' in entrypoint
    assert '[ "$USE_STATEFUL_SESSIONS" = "true" ] || fail_session_topology' in entrypoint
    assert (
        '[ "$MCPGATEWAY_SESSION_AFFINITY_ENABLED" = "true" ] || fail_session_topology'
        in entrypoint
    )


def test_contextforge_affinity_has_redis_for_authenticated_and_plain_modes() -> None:
    document = yaml.safe_load(COMPOSE.read_text(encoding="utf-8"))
    contextforge = document["services"]["contextforge"]
    entrypoint = ENTRYPOINT.read_text(encoding="utf-8")

    assert "redis" in contextforge["depends_on"]
    assert "hub-data" in contextforge["networks"]
    assert 'redis://:${redis_password}@redis:6379/0' in entrypoint
    assert 'REDIS_URL="${REDIS_URL:-redis://redis:6379/0}"' in entrypoint


def test_production_contextforge_is_stateless_and_source_bound_strict() -> None:
    production = PROD_COMPOSE.read_text(encoding="utf-8")

    service_marker = "  contextforge:\n"
    control_marker = "  control-api:"
    assert service_marker in production
    service = production.split(service_marker, 1)[1].split(control_marker, 1)[0]

    assert "image: itworx-mcp-hub/contextforge-schema:12d4a0c7789c" in service
    assert "pull_policy: never" in service
    assert "build: !reset null" in service
    assert (
        '"../images/contextforge/entrypoint.sh:'
        '/opt/itworx/contextforge-entrypoint.sh:ro"'
        in service
    )
    assert (
        '"../images/contextforge/runtime-contract.json:'
        '/opt/itworx/contextforge-runtime-contract.json:ro"'
        in service
    )
    assert (
        '"../../scripts/contextforge_runtime_contract.py:'
        '/opt/itworx/contextforge-runtime-contract.py:ro"'
        in service
    )
    assert 'MCPGATEWAY_SKIP_MIGRATIONS: "true"' in service
    assert 'GUNICORN_WORKERS: "1"' in service
    assert 'USE_STATEFUL_SESSIONS: "false"' in service
    assert 'MCPGATEWAY_SESSION_AFFINITY_ENABLED: "false"' in service
    assert 'JSON_RESPONSE_ENABLED: "true"' in service
    assert 'EMAIL_AUTH_ENABLED: "false"' in service
    assert 'MCP_SESSION_POOL_ENABLED: "false"' in service
    assert 'ITWORX_CONTEXTFORGE_CONTRACT_MODE: "strict"' in service
    assert "ITWORX_CONTEXTFORGE_EXPECTED_CONTRACT_SHA256" in service
    assert "CONTEXTFORGE_CONTRACT_SHA256" not in service
    assert (
        'ITWORX_CONTEXTFORGE_EXPECTED_CONTRACT_SHA256: '
        '"11345ea89e229e7bf164eb037b525b685a5dfb143c08a220544c0b6cdde411d9"'
        in service
    )
    assert "contextforge-runtime-contract.py --health" in service
