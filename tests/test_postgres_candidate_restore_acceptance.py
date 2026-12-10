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
    def __init__(
        self,
        *,
        owner="999:999",
        restore_rc=0,
        drift=False,
        unsafe=False,
        keep_postmaster=False,
        cleanup_rc=0,
    ):
        self.calls: list[list[str]] = []
        self.owner = owner
        self.restore_rc = restore_rc
        self.drift = drift
        self.unsafe = unsafe
        self.keep_postmaster = keep_postmaster
        self.cleanup_rc = cleanup_rc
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
        elif action == "exec" and "head" in command:
            stdout = "101\n" if self.restarted and not self.keep_postmaster else "100\n"
        elif action == "exec" and "pg_ctl" in command:
            self.restarted = True
        elif action == "restart":
            pytest.fail("Docker restart would discard the restored data on tmpfs")
        elif action == "ps":
            stdout = "1" * 64 + "\n"
        elif action == "rm":
            rc = self.cleanup_rc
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
    mount = run[run.index("--tmpfs") + 1]
    assert mount.startswith("/var/lib/postgresql/data:") and "mode=2700,uid=999,gid=999" in mount
    assert any("datlocprovider::text" in call[-1] for call in fake.calls)
    assert run[run.index("--entrypoint") + 1] == "/bin/sh"
    assert "wait " in run[-1]
    assert any(call[-3:] == ["-q", "-h", "127.0.0.1"] for call in fake.calls)
    mount = run[run.index("--mount") + 1]
    assert mount.endswith(",readonly") and "type=bind" in mount
    assert not any(part.startswith(("-v", "--volume")) for part in run)
    assert evidence["restoreExitCodes"] == {name: 0 for name in acceptance.DATABASES}
    assert evidence["btreeIndexesChecked"] == {name: 42 for name in acceptance.DATABASES}
    assert evidence["ownership"] == {"dataDirectory": "999:999", "postmaster": "999:999"}
    assert evidence["restart"] == {"fingerprintUnchanged": True}
    # Restarting the Docker container discards its PGDATA tmpfs.
    assert not any(call[1] == "restart" for call in fake.calls)
    restart = next(call for call in fake.calls if call[1] == "exec" and "pg_ctl" in call)
    assert restart[2:4] == ["-u", "postgres"]
    assert restart[restart.index("pg_ctl") + 1 :] == [
        "-D",
        acceptance.PGDATA,
        "-w",
        "-m",
        "fast",
        "-l",
        "/dev/null",
        "restart",
    ]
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
        (FakeDocker(keep_postmaster=True), "postmaster did not restart"),
        (FakeDocker(unsafe=True), "unexpected psql output"),
    ],
)
def test_failed_checks_fail_closed_and_still_remove_container(dumps, fake, reason) -> None:
    evidence = _run(fake, dumps)
    assert evidence["status"] == "fail"
    assert reason in evidence["failure"]
    assert fake.calls[-1][:3] == ["docker", "rm", "-f"]
    assert evidence["containerRemoved"] is True


def test_cleanup_failure_prevents_a_passing_receipt(dumps) -> None:
    evidence = _run(FakeDocker(cleanup_rc=1), dumps)
    assert evidence["status"] == "fail"
    assert evidence["containerRemoved"] is False
    assert "could not be removed" in evidence["cleanupFailure"]


def test_timeout_after_create_cleans_only_the_owned_container(dumps) -> None:
    owned_id = "0" * 63 + "1"

    class TimedOutDocker(FakeDocker):
        def __call__(self, command, **kwargs):
            if command[1] == "run":
                self.calls.append(list(command))
                raise subprocess.TimeoutExpired(command, kwargs["timeout"])
            if command[1] == "ps":
                self.calls.append(list(command))
                return subprocess.CompletedProcess(command, 0, stdout=owned_id + "\n", stderr="")
            return super().__call__(command, **kwargs)

    fake = TimedOutDocker()
    evidence = _run(fake, dumps)
    run, lookup, removal = fake.calls
    name = run[run.index("--name") + 1]
    label = run[run.index("--label") + 1]
    assert f"name=^/{name}$" in lookup and f"label={label}" in lookup
    assert removal == ["docker", "rm", "-f", "-v", owned_id]
    assert evidence["status"] == "fail"
    assert evidence["containerRemoved"] is True
    assert "timed out" in evidence["failure"]


def test_ambiguous_cleanup_identity_never_removes_a_container(dumps) -> None:
    class AmbiguousDocker(FakeDocker):
        def __call__(self, command, **kwargs):
            if command[1] == "ps":
                self.calls.append(list(command))
                ids = ("0" * 64, "1" * 64)
                return subprocess.CompletedProcess(command, 0, stdout="\n".join(ids), stderr="")
            return super().__call__(command, **kwargs)

    fake = AmbiguousDocker()
    evidence = _run(fake, dumps)
    assert evidence["status"] == "fail"
    assert evidence["containerRemoved"] is False
    assert not any(call[1] == "rm" for call in fake.calls)


def test_dump_set_must_be_exact(dumps) -> None:
    del dumps["contextforge"]
    with pytest.raises(acceptance.AcceptanceRejected, match="exactly one dump"):
        _run(FakeDocker(), dumps)
