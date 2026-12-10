from __future__ import annotations

import json
import os
import shutil
import stat
import subprocess
import sys
from pathlib import Path
from typing import Any
from unittest.mock import patch

import pytest

from scripts import tower_deploy as td


def test_status_inventory_projects_exact_image_identity_and_health() -> None:
    image = "sha256:" + "a" * 64
    rows = [
        f"{td.PROJECT}|{service}|{image}||running|healthy" for service in (*td.ORDER, *td.UNMANAGED)
    ]
    with patch.object(td, "remote", return_value="\n".join(rows)) as remote:
        inventory = td.status_inventory()
    assert len(inventory["services"]) == len(rows)
    assert inventory["services"]["postgres"] == {
        "imageId": image,
        "revisionLabel": None,
        "state": "running",
        "health": "healthy",
    }
    command = remote.call_args.args[0]
    assert "docker container inspect --format" in command
    assert ".Config.Env" not in command and "{{json .}}" not in command
    for invalid in (rows[:-1], rows + rows[:1], [rows[0].replace(td.PROJECT, "other"), *rows[1:]]):
        with (
            patch.object(td, "remote", return_value="\n".join(invalid)),
            pytest.raises(td.DeployError),
        ):
            td.status_inventory()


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


# ----------------------------------------------------------- merge policies

POLICY_ROW = {
    "owner": "jens",
    "name": "modelforge",
    "repository_id": 7,
    "default_branch": "main",
    "validation_mode": "protected_source",
}
POLICY = json.dumps([POLICY_ROW], sort_keys=True, separators=(",", ":"))


def _gitea_live(value: str | None) -> dict[str, Any]:
    live = _matching_live()
    if value is not None:
        live["Config"]["Env"].append(f"{td.MERGE_POLICY_KEY}={value}")
    return live


def _gitea_desired(value: str | None) -> dict[str, Any]:
    env = dict(_desired()["environment"])
    if value is not None:
        env[td.MERGE_POLICY_KEY] = value
    return _desired(environment=env)


@pytest.mark.parametrize("rendered", ["[]", "", None])
def test_empty_rendered_policy_over_populated_live_list_blocks(rendered: str | None) -> None:
    note, blocking = td.merge_policy_check(_gitea_desired(rendered), _gitea_live(POLICY))
    assert len(blocking) == 1
    assert "empty" in blocking[0] and "1 rows" in blocking[0]
    assert "live 1 rows" in note and "rendered empty" in note
    assert "modelforge" not in note + blocking[0]


def test_matching_policy_is_reported_by_count_and_hash_only() -> None:
    note, blocking = td.merge_policy_check(_gitea_desired(POLICY), _gitea_live(POLICY))
    assert blocking == []
    rows = f"1 rows ({td.h(POLICY)})"
    assert note == f"merge policies: live {rows} -> rendered {rows}"


def test_empty_policy_on_both_sides_does_not_block() -> None:
    assert td.merge_policy_check(_gitea_desired("[]"), _gitea_live(None))[1] == []


def test_empty_policy_over_unreadable_live_policy_blocks_without_leaking() -> None:
    note, blocking = td.merge_policy_check(
        _gitea_desired("[]"), _gitea_live('{"secret":"never-leak"}')
    )
    assert len(blocking) == 1
    assert "unreadable" in blocking[0]
    assert "never-leak" not in note + blocking[0]


def test_unreadable_rendered_policy_blocks_without_echoing_it() -> None:
    _, blocking = td.merge_policy_check(
        _gitea_desired('{"secret":"never-leak"}'), _gitea_live(POLICY)
    )
    assert len(blocking) == 1
    assert "never-leak" not in blocking[0]


def _plan_report(blocking: list[str]) -> dict[str, Any]:
    return {"sha": "a" * 40, "release": "r", "services": {}, "blocking": blocking}


def test_plan_exits_nonzero_and_deploy_stops_before_build_on_blocking_finding(
    capsys: pytest.CaptureFixture[str],
) -> None:
    report = _plan_report(["connector-gitea: rendered policy is empty"])
    with (
        patch.object(td, "resolve", return_value="a" * 40),
        patch.object(td, "plan", return_value=report),
        patch.object(td, "build") as build,
        patch.object(td, "scan") as scan,
        patch.object(td, "backup") as backup,
    ):
        assert td.main(["plan"]) == 1
        assert td.main(["deploy", "--yes"]) == 1
        build.assert_not_called()
        scan.assert_not_called()
        backup.assert_not_called()
    captured = capsys.readouterr()
    assert "BLOCKING" in captured.out
    assert "nothing was built" in captured.err


def test_refresh_requires_yes_and_runs_before_rollout() -> None:
    calls: list[str] = []
    with patch.object(td, "refresh_merge_policies", side_effect=lambda: calls.append("refresh")):
        assert td.main(["refresh-merge-policies"]) == 1
        assert calls == []
        assert td.main(["refresh-merge-policies", "--yes"]) == 0
        assert calls == ["refresh"]
        with (
            patch.object(td, "resolve", return_value="a" * 40),
            patch.object(td, "rollout", side_effect=lambda *a, **k: calls.append("rollout")),
        ):
            assert td.main(["deploy", "--yes", "--refresh-merge-policies"]) == 0
    assert calls == ["refresh", "refresh", "rollout"]


FAKE_CONTROLLER = """
import json
ROWS = json.loads({policy!r})
def merge_validation_policies():
    return json.dumps(ROWS, sort_keys=True, separators=(",", ":"))
def validate_merge_policy_json(encoded):
    rows = json.loads(encoded)
    assert isinstance(rows, list) and rows
    return rows
"""

# Stands in for `docker exec -i -w DIR CONTAINER python3 -c PROGRAM`.
FAKE_DOCKER = """#!/bin/sh
while [ "$1" != "-c" ]; do shift; done
exec "{python}" -c "$2"
"""


@pytest.mark.skipif(
    sys.platform == "win32" or shutil.which("bash") is None, reason="needs POSIX bash"
)
@pytest.mark.parametrize("existing", [True, False])
def test_refresh_rewrites_only_the_policy_key_with_backup_and_mode_600(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    existing: bool,
) -> None:
    source = tmp_path / "controller"
    source.mkdir()
    (source / "hub_controller_build.py").write_text(FAKE_CONTROLLER.format(policy=POLICY))
    bindir = tmp_path / "bin"
    bindir.mkdir()
    docker = bindir / "docker"
    docker.write_text(FAKE_DOCKER.format(python=sys.executable))
    docker.chmod(0o755)
    env_file = tmp_path / "deploy.env"
    lines = ["A=1", "TOKEN=keep-me"]
    if existing:
        lines.insert(1, f"{td.MERGE_POLICY_KEY}='[]'")
    env_file.write_text("\n".join(lines) + "\n")
    env_file.chmod(0o600)
    for name, value in {
        "BASE_ENV": str(env_file),
        "BACKUP_ROOT": str(tmp_path / "backups"),
        "SCRATCH": str(tmp_path / "scratch"),
        "CONTROLLER_SOURCE": str(source),
    }.items():
        monkeypatch.setattr(td, name, value)
    monkeypatch.setenv("PATH", f"{bindir}{os.pathsep}{os.environ['PATH']}")

    bash = shutil.which("bash") or "bash"

    def run_locally(script: str, *, check: bool = True, stream: bool = False) -> str:
        proc = subprocess.run(  # noqa: S603 - fixed bash, test-built script
            [bash, "-s"], input="set -euo pipefail\n" + script, capture_output=True, text=True
        )
        if proc.returncode:
            raise td.DeployError(proc.stderr.strip())
        return proc.stdout

    monkeypatch.setattr(td, "remote", run_locally)
    td.refresh_merge_policies()
    out = capsys.readouterr().out
    assert "old=0 new=1" in out
    assert "modelforge" not in out and "keep-me" not in out

    written = env_file.read_text().splitlines()
    assert f"{td.MERGE_POLICY_KEY}='{POLICY}'" in written
    assert [ln for ln in written if not ln.startswith(td.MERGE_POLICY_KEY)] == [
        "A=1",
        "TOKEN=keep-me",
    ]
    if existing:
        assert written.index(f"{td.MERGE_POLICY_KEY}='{POLICY}'") == 1
    assert stat.S_IMODE(env_file.stat().st_mode) == 0o600
    backups = list((tmp_path / "backups").glob("deploy-env-*/deploy.env"))
    assert len(backups) == 1
    assert backups[0].read_text() == "\n".join(lines) + "\n"
    assert stat.S_IMODE(backups[0].stat().st_mode) == 0o600
    assert list((tmp_path / "scratch").iterdir()) == []

    # A second run sees the same rows and leaves the file alone.
    td.refresh_merge_policies()
    assert "unchanged" in capsys.readouterr().out
    assert len(list((tmp_path / "backups").glob("deploy-env-*"))) == 1

    # A stale duplicate must be removed even if the first value already matches.
    with env_file.open("a") as file:
        file.write(f"{td.MERGE_POLICY_KEY}='[]'\n")
    td.refresh_merge_policies()
    assert "rewrote" in capsys.readouterr().out
    assert env_file.read_text().splitlines().count(f"{td.MERGE_POLICY_KEY}='{POLICY}'") == 1
    assert f"{td.MERGE_POLICY_KEY}='[]'" not in env_file.read_text()
    assert len(list((tmp_path / "backups").glob("deploy-env-*"))) == 2

    original = env_file.read_bytes()
    docker.write_text("#!/bin/sh\necho 'private diagnostic' >&2\nexit 1\n")
    with pytest.raises(td.DeployError, match="controller could not compute") as failure:
        td.refresh_merge_policies()
    assert "private diagnostic" not in str(failure.value) + capsys.readouterr().out
    assert env_file.read_bytes() == original
    assert len(list((tmp_path / "backups").glob("deploy-env-*"))) == 2
