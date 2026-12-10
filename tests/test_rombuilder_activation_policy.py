import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest
import yaml

from services.runtime.state_sync import _project_documents, connector_gateways

ROOT = Path(__file__).resolve().parents[1]
CATALOG = ROOT / "catalog"
# Hang guard only: a cold interpreter import of state_sync takes ~12 s on
# Windows hosts with on-access scanning, so 15 s flaked under full-suite load.
# The test asserts the import result. The deadline bounds process startup and
# dependency imports, which can run slower on a Windows qualification host.
IMPORT_PROBE_TIMEOUT_SECONDS = 180 if sys.platform == "win32" else 60


def _slugs(documents: tuple[dict, ...]) -> set[str]:
    return {str(document.get("metadata", {}).get("slug") or "") for document in documents}


def test_rombuilder_gateway_is_absent_by_default_policy() -> None:
    gateways = connector_gateways(rombuilder_enabled=False, ingestion_enabled=False)

    assert "itworx-rombuilder" not in {name for name, _url in gateways}


def test_rombuilder_gateway_is_published_only_when_enabled_in_development_mode() -> None:
    gateways = connector_gateways(
        rombuilder_enabled=True,
        ingestion_enabled=False,
        runtime_mode="development",
    )

    indexed = dict(gateways)
    assert indexed["itworx-rombuilder"] == "http://connector-rombuilder:8080/mcp"


def test_rombuilder_project_is_hidden_until_connector_activation() -> None:
    default_documents = _project_documents(
        CATALOG,
        rombuilder_enabled=False,
        ingestion_enabled=False,
    )
    enabled_documents = _project_documents(
        CATALOG,
        rombuilder_enabled=True,
        ingestion_enabled=False,
        runtime_mode="development",
    )

    assert "rombuilder" not in _slugs(default_documents)
    assert "rombuilder" in _slugs(enabled_documents)


def test_activation_does_not_change_unrelated_gateway_inventory() -> None:
    disabled = dict(connector_gateways(rombuilder_enabled=False, ingestion_enabled=False))
    enabled = dict(
        connector_gateways(
            rombuilder_enabled=True,
            ingestion_enabled=False,
            runtime_mode="development",
        )
    )

    assert set(enabled) - set(disabled) == {"itworx-rombuilder"}
    assert {name: url for name, url in enabled.items() if name != "itworx-rombuilder"} == disabled


def test_rombuilder_activation_is_blocked_before_production_publication() -> None:
    with pytest.raises(RuntimeError, match="ROMBUILDER_PRODUCTION_ACTIVATION_BLOCKED"):
        connector_gateways(
            rombuilder_enabled=True,
            ingestion_enabled=False,
            runtime_mode="production",
        )

    with pytest.raises(RuntimeError, match="ROMBUILDER_PRODUCTION_ACTIVATION_BLOCKED"):
        _project_documents(
            CATALOG,
            rombuilder_enabled=True,
            ingestion_enabled=False,
            runtime_mode="production",
        )


def test_production_flag_fails_module_import_before_any_rombuilder_publication() -> None:
    blocked = subprocess.run(  # noqa: S603 - fixed interpreter and import statement
        [sys.executable, "-c", "import services.runtime.state_sync"],
        cwd=ROOT,
        env={
            **os.environ,
            "APP_ENV": "production",
            "ROMBUILDER_CONNECTOR_ENABLED": "true",
        },
        capture_output=True,
        text=True,
        check=False,
        timeout=IMPORT_PROBE_TIMEOUT_SECONDS,
    )
    assert blocked.returncode != 0
    assert "ROMBUILDER_PRODUCTION_ACTIVATION_BLOCKED" in blocked.stderr

    development = subprocess.run(  # noqa: S603 - fixed interpreter and import statement
        [
            sys.executable,
            "-c",
            "from pathlib import Path; "
            "from services.runtime.state_sync import CONNECTOR_GATEWAYS, "
            "ROMBUILDER_CONNECTOR_ENABLED, _project_documents; "
            "assert ROMBUILDER_CONNECTOR_ENABLED; "
            "assert 'itworx-rombuilder' in dict(CONNECTOR_GATEWAYS); "
            "assert any(item['metadata']['slug'] == 'rombuilder' "
            "for item in _project_documents(Path('catalog')))",
        ],
        cwd=ROOT,
        env={
            **os.environ,
            "APP_ENV": "development",
            "ROMBUILDER_CONNECTOR_ENABLED": "true",
        },
        capture_output=True,
        text=True,
        check=False,
        timeout=IMPORT_PROBE_TIMEOUT_SECONDS,
    )
    assert development.returncode == 0, development.stderr


def test_rombuilder_dev_service_is_opt_in_and_outside_fixed_release_inventory() -> None:
    production = yaml.safe_load(
        (ROOT / "infrastructure/compose/docker-compose.yml").read_text(encoding="utf-8")
    )
    development = yaml.safe_load(
        (ROOT / "infrastructure/compose/docker-compose.dev.yml").read_text(encoding="utf-8")
    )
    service = development["services"]["connector-rombuilder"]

    assert "connector-rombuilder" not in production["services"]
    assert service["profiles"] == ["rombuilder"]
    assert service["image"] == "local/itworx-mcp-hub-connector-rombuilder:dev"
    assert not service.get("ports")
    assert all("/var/run/docker.sock" not in str(value) for value in service.get("volumes", []))
    assert (
        production["services"]["control-api"]["environment"]["ROMBUILDER_CONNECTOR_ENABLED"]
        == "${ROMBUILDER_CONNECTOR_ENABLED:-false}"
    )
    assert production["services"]["control-api"]["environment"]["APP_ENV"] == "production"
    assert production["services"]["worker"]["environment"]["APP_ENV"] == "production"
    assert development["services"]["control-api"]["environment"]["APP_ENV"] == "development"
    assert development["services"]["worker"]["environment"]["APP_ENV"] == "development"

    from scripts.build_mcp_hub_release_images import ALL_SERVICES

    assert len(ALL_SERVICES) == 17
    assert "connector-rombuilder" not in ALL_SERVICES


def test_optional_production_project_is_isolated_and_cannot_build_or_publish_ports() -> None:
    document = yaml.safe_load(
        (ROOT / "infrastructure/compose/docker-compose.rombuilder.prod.yml").read_text(
            encoding="utf-8"
        )
    )
    assert document["name"] == "itworx-rombuilder-mcp"
    assert set(document["services"]) == {"connector-rombuilder"}
    service = document["services"]["connector-rombuilder"]
    assert not set(service) & {
        "build",
        "ports",
        "devices",
        "privileged",
        "network_mode",
        "pid",
        "cap_add",
    }
    assert service["volumes"] == [
        "${ROMBUILDER_ACTIVATION_INPUTS_DIR:?Set the managed activation input directory}"
        ":/run/itworx/rombuilder-activation:ro"
    ]
    assert service["pull_policy"] == "never"
    assert service["read_only"] is True and service["user"] == "10001:10001"
    assert service["cap_drop"] == ["ALL"]
    assert service["environment"]["APP_ENV"] == "production"
    assert "ROMBUILDER_CONNECTOR_ENABLED" not in service["environment"]
    assert set(document["secrets"]) == {
        "rombuilder_mcp_service_token",
        "connector_identity_signing_key",
        "rombuilder_activation_admission_key",
    }
    assert all(network["external"] is True for network in document["networks"].values())


def test_real_optional_compose_requires_admitted_inputs_and_has_no_core_services(
    tmp_path: Path,
) -> None:
    docker = shutil.which("docker")
    if docker is None:
        pytest.skip("Docker Compose CLI is unavailable; static isolation checks still run")
    empty_env = tmp_path / "compose.env"
    empty_env.touch()
    command = [
        docker,
        "compose",
        "--env-file",
        str(empty_env),
        "-f",
        str(ROOT / "infrastructure/compose/docker-compose.rombuilder.prod.yml"),
        "config",
        "--format",
        "json",
    ]
    environment = dict(os.environ)
    for key in (
        "ROMBUILDER_CONNECTOR_IMAGE",
        "ROMBUILDER_ENDPOINT",
        "ROMBUILDER_CONNECTOR_SECRETS_DIR",
        "ROMBUILDER_ACTIVATION_INPUTS_DIR",
        "ROMBUILDER_ACTIVATION_SECRETS_DIR",
        "MCP_CLIENT_BINDINGS_JSON",
    ):
        environment.pop(key, None)
    denied = subprocess.run(  # noqa: S603 - fixed read-only Compose render
        command, env=environment, capture_output=True, text=True, timeout=120
    )
    assert denied.returncode != 0
    assert "required variable" in denied.stderr
    assert "ROMBUILDER_" in denied.stderr or "MCP_CLIENT_BINDINGS_JSON" in denied.stderr
    environment.update(
        ROMBUILDER_CONNECTOR_IMAGE="gitea.example.com/jens/itworx-mcp-hub/connector-rombuilder@sha256:"
        + "a" * 64,
        ROMBUILDER_ENDPOINT="https://rombuilder.fixture.invalid",
        ROMBUILDER_CONNECTOR_SECRETS_DIR=str(tmp_path),
        ROMBUILDER_ACTIVATION_INPUTS_DIR=str(tmp_path),
        ROMBUILDER_ACTIVATION_SECRETS_DIR=str(tmp_path),
        MCP_CLIENT_BINDINGS_JSON="[]",
    )
    rendered = subprocess.run(  # noqa: S603 - fixed read-only Compose render
        command, env=environment, capture_output=True, text=True, timeout=120
    )
    assert rendered.returncode == 0
    model = json.loads(rendered.stdout)
    assert model["name"] == "itworx-rombuilder-mcp"
    assert set(model["services"]) == {"connector-rombuilder"}
    service = model["services"]["connector-rombuilder"]
    assert service["image"] == environment["ROMBUILDER_CONNECTOR_IMAGE"]
    assert int(service["mem_limit"]) == 384 * 1024**2
    assert not service.get("ports") and not service.get("build")
    assert len(service.get("volumes", [])) == 1
    assert service["volumes"][0]["source"] == str(tmp_path)
    assert service["volumes"][0]["target"] == "/run/itworx/rombuilder-activation"
    assert service["volumes"][0]["read_only"] is True
