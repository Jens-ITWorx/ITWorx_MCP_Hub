"""Offline contract tests for the isolated PostgreSQL candidate restore acceptance."""

from __future__ import annotations

import subprocess
from datetime import UTC, datetime
from pathlib import Path

import pytest

from scripts import build_mcp_hub_release_images as producer
from scripts import postgres_candidate_restore_acceptance as acceptance

PINNED = producer.EXTERNAL_IMAGES["postgres"][0]


class FakeDocker:
    def __init__(self, *, owner="999:999", restore_rc=0, drift=False, unsafe=False):
        self.calls: list[list[str]] = []
        self.owner = owner
        self.restore_rc = restore_rc
        self.drift = drift
        self.unsafe = unsafe
        self.restarted = False
        self.amcheck = False

    def __call__(self, command, **kwargs):
        assert command[0] == "docker"
        assert kwargs["stdin"] is subprocess.DEVNULL
        self.calls.append(list(command))
        action = command[1]
        stdout, rc = "", 0
        if action == "exec" and "stat" in command:
            stdout = self.owner + "\n"
        elif action == "exec" and "pg_restore" in command:
            rc = self.restore_rc
        elif action == "exec" and "psql" in command:
            stdout = self._sql(command[-1])
        elif action == "restart":
            self.restarted = True
        return subprocess.CompletedProcess(command, rc, stdout=stdout, stderr="")

    def _sql(self, sql: str) -> str:
        if "CREATE EXTENSION IF NOT EXISTS amcheck" in sql:
            self.amcheck = True
            return ""
        if self.unsafe and "server_version" in sql:
            return "18.6\x1b[31m\n"
        if "server_version" in sql:
            return "18.6\n"
        if "count(*) FROM pg_tables" in sql:
            return "22\n" if self.drift and self.restarted else "21\n"
        if "alembic_version" in sql:
            return "0004_audit_retention\n"
        if "pg_extension" in sql:
            # Like a real cluster, amcheck appears once the index check created it.
            return ("amcheck=1.5\n" if self.amcheck else "") + "pg_trgm=1.6\nplpgsql=1.0\n"
        if "datlocprovider" in sql:
            return "c:en_US.utf8:en_US.utf8\n"
        if "audit_events" in sql:
            return "229320\n"
        if "bt_index_check" in sql:
            return "42\n"
        return ""


@pytest.fixture()
def dumps(tmp_path: Path) -> dict[str, Path]:
    paths = {}
    for name in acceptance.DATABASES:
        path = tmp_path / f"{name}.dump"
        path.write_bytes(name.encode())
        paths[name] = path
    return paths


def _run(fake: FakeDocker, dumps, image: str = PINNED) -> dict:
    return acceptance.run_acceptance(
        image=image,
        dumps=dumps,
        runner=fake,
        sleep=lambda _seconds: None,
        now=lambda: datetime(2026, 10, 22, tzinfo=UTC),
    )


def test_pass_records_isolated_restore_index_ownership_and_restart(dumps) -> None:
    fake = FakeDocker()
    evidence = _run(fake, dumps)
    assert evidence["status"] == "pass", evidence.get("failure")
    run = next(call for call in fake.calls if call[1] == "run")
    assert run[run.index("--network") + 1] == "none"
    mount = run[run.index("--mount") + 1]
    assert mount.endswith(",readonly") and "type=bind" in mount
    assert not any(part.startswith(("-v", "--volume")) for part in run)
    assert evidence["restoreExitCodes"] == {name: 0 for name in acceptance.DATABASES}
    assert evidence["btreeIndexesChecked"] == {name: 42 for name in acceptance.DATABASES}
    assert evidence["ownership"] == {"dataDirectory": "999:999", "postmaster": "999:999"}
    assert evidence["restart"] == {"fingerprintUnchanged": True}
    # The recorded fingerprint is taken after the index check, so it names amcheck.
    assert "amcheck=1.5" in evidence["databases"]["itworx_mcp_hub"]["extensions"]
    assert evidence["databases"]["itworx_mcp_hub"]["auditRows"] == 229320
    assert evidence["databases"]["itworx_mcp_hub"]["alembicHeads"] == ["0004_audit_retention"]
    assert set(evidence["dumps"]) == set(acceptance.DATABASES)
    assert fake.calls[-1][:3] == ["docker", "rm", "-f"]
    assert evidence["containerRemoved"] is True


def test_unpinned_image_is_rejected_before_docker(dumps) -> None:
    fake = FakeDocker()
    with pytest.raises(acceptance.AcceptanceRejected, match="pinned"):
        _run(fake, dumps, image="postgres:18.6-alpine")
    assert fake.calls == []


@pytest.mark.parametrize(
    ("fake", "reason"),
    [
        (FakeDocker(owner="70:70"), "999:999"),
        (FakeDocker(restore_rc=1), "pg_restore failed"),
        (FakeDocker(drift=True), "restart changed"),
        (FakeDocker(unsafe=True), "unexpected psql output"),
    ],
)
def test_failed_checks_fail_closed_and_still_remove_container(dumps, fake, reason) -> None:
    evidence = _run(fake, dumps)
    assert evidence["status"] == "fail"
    assert reason in evidence["failure"]
    assert fake.calls[-1][:3] == ["docker", "rm", "-f"]
    assert evidence["containerRemoved"] is True


def test_dump_set_must_be_exact(dumps) -> None:
    del dumps["contextforge"]
    with pytest.raises(acceptance.AcceptanceRejected, match="exactly one dump"):
        _run(FakeDocker(), dumps)
