"""Managed activation delivery adds no deployment or database authority."""

from pathlib import Path

import yaml  # type: ignore[import-untyped]

ROOT = Path(__file__).resolve().parents[1]
COMPOSE = ROOT / "infrastructure/compose"


def test_managed_inputs_are_read_only_and_confined_to_existing_three_consumers() -> None:
    overlay = yaml.safe_load(
        (COMPOSE / "docker-compose.rombuilder-consumers.prod.yml").read_text(encoding="utf-8")
    )
    assert set(overlay) == {"services", "secrets"}
    assert set(overlay["services"]) == {"control-api", "worker", "dataplane-router"}
    for name, service in overlay["services"].items():
        assert set(service) == ({"volumes", "secrets"} if name == "control-api" else {"volumes"})
        assert service["volumes"] == [
            "${ROMBUILDER_ACTIVATION_INPUTS_DIR:?Set the managed activation input directory}"
            ":/run/itworx/rombuilder-activation:ro"
        ]
    assert overlay["services"]["control-api"]["secrets"] == ["rombuilder_activation_admission_key"]
    assert set(overlay["secrets"]) == {"rombuilder_activation_admission_key"}
    assert overlay["secrets"]["rombuilder_activation_admission_key"]["file"] == (
        "${ROMBUILDER_ACTIVATION_SECRETS_DIR:?Set the managed admission secret directory}"
        "/control-api/rombuilder_activation_admission_key"
    )
    assert "ROMBUILDER_CONNECTOR_ENABLED" not in str(overlay)


def test_connector_receives_separate_admission_key_without_hub_database_access() -> None:
    connector = yaml.safe_load(
        (COMPOSE / "docker-compose.rombuilder.prod.yml").read_text(encoding="utf-8")
    )
    service = connector["services"]["connector-rombuilder"]
    assert set(service["secrets"]) == {
        "rombuilder_mcp_service_token",
        "connector_identity_signing_key",
        "rombuilder_activation_admission_key",
    }
    assert set(service["networks"]) == {"hub-connectors", "hub-observe", "hub-egress"}
    assert "hub-data" not in str(connector) and "database_password" not in str(connector)
    assert service["volumes"] == [
        "${ROMBUILDER_ACTIVATION_INPUTS_DIR:?Set the managed activation input directory}"
        ":/run/itworx/rombuilder-activation:ro"
    ]
    assert not service.get("ports")
    assert connector["secrets"]["rombuilder_activation_admission_key"]["file"] == (
        "${ROMBUILDER_ACTIVATION_SECRETS_DIR:?Set the managed admission secret directory}"
        "/rombuilder_activation_admission_key"
    )
