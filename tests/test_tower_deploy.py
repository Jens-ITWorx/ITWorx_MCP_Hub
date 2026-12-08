from __future__ import annotations

from typing import Any
from unittest.mock import patch

import pytest

from scripts import tower_deploy as td


def _live(env: list[str], mounts: list[dict[str, Any]], networks: list[str]) -> dict[str, Any]:
    return {
        "Image": "sha256:old",
        "Config": {"Env": env, "User": "99:100", "Labels": {}},
        "Mounts": mounts,
        "NetworkSettings": {"Networks": {name: {} for name in networks}},
        "HostConfig": {"Memory": 512 << 20},
    }


def _desired(**overrides: Any) -> dict[str, Any]:
    base: dict[str, Any] = {
        "environment": {"A": "1", "SECRET_FILE": "/run/secrets/x"},
        "volumes": [
            {
                "type": "bind",
                "source": f"{td.RELEASES}/abc/catalog",
                "target": "/opt/hub/catalog",
                "read_only": True,
            }
        ],
        "secrets": [{"source": "x", "target": "/run/secrets/x"}],
        "networks": {"hub-data": None},
        "user": "99:100",
        "mem_limit": str(512 << 20),
    }
    base.update(overrides)
    return base


NETWORKS = {"hub-data": {"name": "itworx-mcp-hub-data"}}


def _matching_live() -> dict[str, Any]:
    return _live(
        ["PATH=/usr/bin", "A=1", "SECRET_FILE=/run/secrets/x", "PYTHON_VERSION=3.13.1"],
        [
            {
                "Source": f"{td.CONTROLLER_DATA}/releases/old/catalog",
                "Destination": "/opt/hub/catalog",
                "RW": False,
            },
            {"Source": "/secrets/x", "Destination": "/run/secrets/x", "RW": False},
        ],
        ["itworx-mcp-hub-data"],
    )


def test_identical_config_from_another_release_reports_no_changes() -> None:
    with patch.object(td, "image_env", return_value={"PATH=/usr/bin"}):
        notes = td.diff_service("svc", _desired(), _matching_live(), NETWORKS)
    assert notes == []


def test_changed_env_values_are_reported_hashed_never_in_clear() -> None:
    desired = _desired(environment={"A": "new-secret-ish", "SECRET_FILE": "/run/secrets/x"})
    with patch.object(td, "image_env", return_value={"PATH=/usr/bin"}):
        notes = td.diff_service("svc", desired, _matching_live(), NETWORKS)
    assert len(notes) == 1
    assert notes[0].startswith("env ~A (")
    assert "new-secret-ish" not in notes[0]


def test_dropped_mount_network_and_memory_changes_are_reported() -> None:
    desired = _desired(volumes=[], networks={"hub-edge": None}, mem_limit=str(256 << 20))
    networks = {**NETWORKS, "hub-edge": {"name": "itworx-mcp-hub-edge"}}
    with patch.object(td, "image_env", return_value={"PATH=/usr/bin"}):
        notes = td.diff_service("svc", desired, _matching_live(), networks)
    assert any(n.startswith("mount -/opt/hub/catalog") for n in notes)
    assert any(n.startswith("networks ") for n in notes)
    assert "mem_limit 512M -> 256M" in notes


def test_missing_container_is_reported_as_created() -> None:
    assert td.diff_service("svc", _desired(), None, NETWORKS) == ["not running (would be created)"]


def test_deploy_and_rollback_refuse_without_explicit_yes(
    capsys: pytest.CaptureFixture[str],
) -> None:
    with patch.object(td, "resolve", return_value="a" * 40), patch.object(td, "rollout") as roll:
        assert td.main(["deploy"]) == 1
        roll.assert_not_called()
    with patch.object(td, "restore") as restore:
        assert td.main(["rollback"]) == 1
        restore.assert_not_called()
    assert "--yes" in capsys.readouterr().err


def test_every_managed_service_has_an_autodeploy_image_name() -> None:
    autodeploy = (td.ROOT / "infrastructure/compose/docker-compose.autodeploy.yml").read_text(
        encoding="utf-8"
    )
    for service, image in td.SERVICES.items():
        assert f"  {service}:\n    image: itworx-mcp-hub/{image}:${{GITEA_COMMIT_SHA" in autodeploy
