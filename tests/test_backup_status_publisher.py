"""The status projection only claims what a real, isolated restore proved."""

from __future__ import annotations

import errno
import hashlib
import json
import os
from datetime import UTC, datetime, timedelta
from pathlib import Path, PurePosixPath
from typing import Any

import pytest
import yaml

from scripts.write_backup_status import ACCEPTANCE_SCHEMA, CONTROLLER_MANIFEST_SCHEMA, publish
from services.runtime.control_api import read_backup_status

ROOT = Path(__file__).resolve().parents[1]
NOW = datetime(2026, 11, 5, 12, 0, tzinfo=UTC)
# The exact field set the AppOps promotion gate accepts: it rejects extra keys.
APPOPS_STATUS_KEYS = {
    "schemaVersion",
    "completedAt",
    "restoreVerified",
    "artifactCount",
    "artifacts",
}


def _sha(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _dumps(root: Path, *, at: datetime = NOW - timedelta(hours=1)) -> list[Path]:
    paths = [root / "itworx_mcp_hub.dump", root / "contextforge.dump"]
    for path in paths:
        path.write_bytes(f"dump of {path.stem} at {at.isoformat()}".encode())
        os.utime(path, (at.timestamp(), at.timestamp()))
    return paths


def _acceptance(dumps: list[Path], **overrides: Any) -> dict[str, Any]:
    proof: dict[str, Any] = {
        "schema": ACCEPTANCE_SCHEMA,
        "status": "pass",
        "startedAt": (NOW - timedelta(minutes=30)).isoformat(),
        "isolation": {"network": "none", "productionVolumesMounted": False},
        "dumps": {path.stem: {"sha256": _sha(path)} for path in dumps},
        "restoreExitCodes": {path.stem: 0 for path in dumps},
        "restart": {"fingerprintUnchanged": True},
        "containerRemoved": True,
    }
    return {**proof, **overrides}


def _manifest(dumps: list[Path], **overrides: Any) -> dict[str, Any]:
    manifest: dict[str, Any] = {
        "schema": CONTROLLER_MANIFEST_SCHEMA,
        "createdAtEpoch": int((NOW - timedelta(minutes=45)).timestamp()),
        "databases": {path.stem: {"sha256": _sha(path)} for path in dumps},
        "configRestoreVerified": True,
        "restore": {
            "status": "verified",
            "databases": [path.stem for path in dumps],
            "network": "none",
            "productionVolumes": False,
            "productionSecrets": False,
        },
    }
    return {**manifest, **overrides}


def _proof_file(root: Path, proof: dict[str, Any]) -> Path:
    path = root / "proof.json"
    path.write_text(json.dumps(proof), encoding="utf-8")
    return path


def test_flag_alone_never_claims_a_restore(tmp_path: Path) -> None:
    output = tmp_path / "status.json"
    with pytest.raises(ValueError, match="requires a restore proof"):
        publish(output, _dumps(tmp_path), restore_verified=True, now=NOW)
    assert not output.exists()


@pytest.mark.parametrize("builder", [_acceptance, _manifest])
def test_real_proof_publishes_what_the_gate_and_dashboard_accept(
    tmp_path: Path, builder: Any
) -> None:
    dumps = _dumps(tmp_path)
    output = tmp_path / "status.json"
    document = publish(
        output,
        dumps,
        restore_verified=True,
        restore_proof=_proof_file(tmp_path, builder(dumps)),
        now=NOW,
    )

    assert set(document) == APPOPS_STATUS_KEYS
    assert {item["name"] for item in document["artifacts"]} == {  # type: ignore[attr-defined]
        "itworx_mcp_hub.dump",
        "contextforge.dump",
    }
    assert read_backup_status(output, now=NOW)["state"] == "healthy"


def test_completed_at_is_the_data_age_not_the_publish_time(tmp_path: Path) -> None:
    captured = NOW - timedelta(hours=5)
    dumps = _dumps(tmp_path, at=captured)
    document = publish(
        tmp_path / "status.json",
        dumps,
        restore_verified=True,
        restore_proof=_proof_file(tmp_path, _acceptance(dumps)),
        now=NOW,
    )
    assert datetime.fromisoformat(str(document["completedAt"])) == captured


def test_touching_a_dump_does_not_beat_the_restore_start(tmp_path: Path) -> None:
    dumps = _dumps(tmp_path, at=NOW)
    started = NOW - timedelta(minutes=30)
    document = publish(
        tmp_path / "status.json",
        dumps,
        restore_verified=True,
        restore_proof=_proof_file(tmp_path, _acceptance(dumps)),
        now=NOW,
    )
    assert datetime.fromisoformat(str(document["completedAt"])) == started


def test_republishing_the_same_backup_cannot_renew_it(tmp_path: Path) -> None:
    dumps = _dumps(tmp_path)
    output = tmp_path / "status.json"
    proof = _proof_file(tmp_path, _acceptance(dumps))
    first = publish(output, dumps, restore_verified=True, restore_proof=proof, now=NOW)

    # Same files, same proof: idempotent, and the clock has not moved.
    later = NOW + timedelta(hours=2)
    assert (
        publish(output, dumps, restore_verified=True, restore_proof=proof, now=later)["completedAt"]
        == first["completedAt"]
    )

    # Same files, rerun restore and touched mtimes: a renewal, so refused.
    fresh = _acceptance(dumps, startedAt=later.isoformat())
    for path in dumps:
        os.utime(path, (later.timestamp(), later.timestamp()))
    with pytest.raises(ValueError, match="renew the timestamp"):
        publish(
            output,
            dumps,
            restore_verified=True,
            restore_proof=_proof_file(tmp_path, fresh),
            now=later,
        )
    assert json.loads(output.read_text(encoding="utf-8"))["completedAt"] == first["completedAt"]


def test_status_never_moves_backwards(tmp_path: Path) -> None:
    newer = tmp_path / "newer"
    older = tmp_path / "older"
    newer.mkdir()
    older.mkdir()
    output = tmp_path / "status.json"
    new_dumps = _dumps(newer, at=NOW - timedelta(hours=1))
    publish(
        output,
        new_dumps,
        restore_verified=True,
        restore_proof=_proof_file(newer, _acceptance(new_dumps)),
        now=NOW,
    )
    old_dumps = _dumps(older, at=NOW - timedelta(hours=9))
    with pytest.raises(ValueError, match="newer backup status"):
        publish(
            output,
            old_dumps,
            restore_verified=True,
            restore_proof=_proof_file(older, _acceptance(old_dumps)),
            now=NOW,
        )


@pytest.mark.parametrize(
    ("change", "message"),
    [
        ({"status": "fail"}, "passing isolated restore"),
        ({"containerRemoved": False}, "passing isolated restore"),
        ({"restart": {"fingerprintUnchanged": False}}, "passing isolated restore"),
        ({"isolation": {"network": "bridge"}}, "passing isolated restore"),
        ({"restoreExitCodes": {"itworx_mcp_hub": 0, "contextforge": 1}}, "passing"),
        ({"restoreExitCodes": {"itworx_mcp_hub": 0}}, "passing isolated restore"),
        ({"schema": "something/else"}, "unknown schema"),
    ],
)
def test_failed_or_partial_acceptance_is_refused(
    tmp_path: Path, change: dict[str, Any], message: str
) -> None:
    dumps = _dumps(tmp_path)
    output = tmp_path / "status.json"
    with pytest.raises(ValueError, match=message):
        publish(
            output,
            dumps,
            restore_verified=True,
            restore_proof=_proof_file(tmp_path, _acceptance(dumps, **change)),
            now=NOW,
        )
    assert not output.exists()


@pytest.mark.parametrize(
    "change",
    [
        {"restore": {"status": "failed"}},
        {"configRestoreVerified": False},
        {
            "restore": {
                "status": "verified",
                "databases": ["itworx_mcp_hub"],
                "network": "none",
                "productionVolumes": False,
                "productionSecrets": False,
            }
        },
        {
            "restore": {
                "status": "verified",
                "databases": ["itworx_mcp_hub", "contextforge"],
                "network": "none",
                "productionVolumes": True,
                "productionSecrets": False,
            }
        },
    ],
)
def test_unverified_controller_manifest_is_refused(tmp_path: Path, change: dict[str, Any]) -> None:
    dumps = _dumps(tmp_path)
    with pytest.raises(ValueError, match="verified isolated restore"):
        publish(
            tmp_path / "status.json",
            dumps,
            restore_verified=True,
            restore_proof=_proof_file(tmp_path, _manifest(dumps, **change)),
            now=NOW,
        )


def test_proof_must_match_both_dumps_byte_for_byte(tmp_path: Path) -> None:
    dumps = _dumps(tmp_path)
    proof = _proof_file(tmp_path, _acceptance(dumps))
    dumps[1].write_bytes(b"a different dump than the one restored")
    with pytest.raises(ValueError, match="contextforge dump"):
        publish(
            tmp_path / "status.json", dumps, restore_verified=True, restore_proof=proof, now=NOW
        )


def test_one_database_is_not_enough(tmp_path: Path) -> None:
    dumps = _dumps(tmp_path)
    with pytest.raises(ValueError, match="contextforge dump"):
        publish(
            tmp_path / "status.json",
            dumps[:1],
            restore_verified=True,
            restore_proof=_proof_file(tmp_path, _acceptance(dumps)),
            now=NOW,
        )


def test_artifact_the_proof_does_not_cover_is_refused(tmp_path: Path) -> None:
    dumps = _dumps(tmp_path)
    extra = tmp_path / "unproven.tar.gz"
    extra.write_bytes(b"never restored")
    with pytest.raises(ValueError, match="covered by the restore proof"):
        publish(
            tmp_path / "status.json",
            [*dumps, extra],
            restore_verified=True,
            restore_proof=_proof_file(tmp_path, _acceptance(dumps)),
            now=NOW,
        )


def test_controller_config_archive_may_be_recorded_with_its_hash(tmp_path: Path) -> None:
    dumps = _dumps(tmp_path)
    archive = tmp_path / "config-state.tar.gz"
    archive.write_bytes(b"config state")
    os.utime(archive, ((NOW - timedelta(hours=1)).timestamp(),) * 2)
    proof = _manifest(dumps, configArchive={"sha256": _sha(archive)})
    document = publish(
        tmp_path / "status.json",
        [*dumps, archive],
        restore_verified=True,
        restore_proof=_proof_file(tmp_path, proof),
        now=NOW,
    )
    assert document["artifactCount"] == 3


def test_old_or_future_backups_are_refused(tmp_path: Path) -> None:
    dumps = _dumps(tmp_path, at=NOW - timedelta(hours=27))
    with pytest.raises(ValueError, match="too old"):
        publish(
            tmp_path / "status.json",
            dumps,
            restore_verified=True,
            restore_proof=_proof_file(tmp_path, _acceptance(dumps)),
            now=NOW,
        )
    future = _dumps(tmp_path, at=NOW + timedelta(hours=1))
    with pytest.raises(ValueError, match="future-dated"):
        publish(
            tmp_path / "status.json",
            future,
            restore_verified=True,
            restore_proof=_proof_file(
                tmp_path, _acceptance(future, startedAt=(NOW + timedelta(hours=1)).isoformat())
            ),
            now=NOW,
        )


def test_duplicate_artifact_names_are_refused_like_the_gate_does(tmp_path: Path) -> None:
    first = tmp_path / "a"
    second = tmp_path / "b"
    first.mkdir()
    second.mkdir()
    (first / "same.dump").write_bytes(b"one")
    (second / "same.dump").write_bytes(b"two")
    with pytest.raises(ValueError, match="unique"):
        publish(
            tmp_path / "status.json",
            [first / "same.dump", second / "same.dump"],
            restore_verified=False,
            now=NOW,
        )


def test_failed_publish_leaves_the_previous_status_and_no_temp_file(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    dumps = _dumps(tmp_path)
    output = tmp_path / "status.json"
    proof = _proof_file(tmp_path, _acceptance(dumps))
    publish(output, dumps, restore_verified=True, restore_proof=proof, now=NOW)
    before = output.read_bytes()

    def fail(*_args: object) -> None:
        raise OSError("disk full")

    monkeypatch.setattr(os, "fsync", fail)
    with pytest.raises(OSError, match="disk full"):
        publish(output, dumps, restore_verified=True, restore_proof=proof, now=NOW)
    assert output.read_bytes() == before
    assert not list(tmp_path.glob(".status.json.*"))


def test_explicit_owner_is_applied_before_the_file_appears(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    calls: list[tuple[int, int]] = []
    output = tmp_path / "status.json"

    def record(path: Path, uid: int, gid: int) -> None:
        assert Path(path) != output and not output.exists()
        calls.append((uid, gid))

    monkeypatch.setattr(os, "chown", record, raising=False)
    dumps = _dumps(tmp_path)
    publish(
        output,
        dumps,
        restore_verified=True,
        restore_proof=_proof_file(tmp_path, _acceptance(dumps)),
        owner=(99, 100),
        now=NOW,
    )
    assert calls == [(99, 100)]


def test_existing_owner_is_preserved_when_none_is_given(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    calls: list[tuple[int, int]] = []

    def record(_path: Path, uid: int, gid: int) -> None:
        calls.append((uid, gid))

    monkeypatch.setattr(os, "chown", record, raising=False)
    output = tmp_path / "status.json"
    output.write_text("not json", encoding="utf-8")
    info = output.stat()
    dumps = _dumps(tmp_path)
    publish(
        output,
        dumps,
        restore_verified=True,
        restore_proof=_proof_file(tmp_path, _acceptance(dumps)),
        now=NOW,
    )
    assert calls == [(info.st_uid, info.st_gid)]


def _status(path: Path, age: timedelta, **overrides: Any) -> None:
    document = {
        "schemaVersion": "1",
        "completedAt": (NOW - age).isoformat(),
        "restoreVerified": True,
        "artifactCount": 1,
        "artifacts": [{"name": "x.dump", "bytes": 1, "sha256": "0" * 64}],
    }
    path.write_text(json.dumps({**document, **overrides}), encoding="utf-8")


def test_missed_run_is_visible_before_the_promotion_limit(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    status = tmp_path / "status.json"
    monkeypatch.setenv("HUB_BACKUP_OVERDUE_AFTER_HOURS", "14")

    _status(status, timedelta(hours=13))
    assert read_backup_status(status, now=NOW)["state"] == "healthy"

    _status(status, timedelta(hours=15))
    overdue = read_backup_status(status, now=NOW)
    assert overdue["state"] == "degraded"
    assert "scheduled run" in overdue["detail"]
    assert overdue["restoreVerified"] is True

    _status(status, timedelta(hours=27))
    assert "older than the freshness target" in read_backup_status(status, now=NOW)["detail"]


def test_overdue_signal_is_off_until_a_schedule_exists(tmp_path: Path) -> None:
    status = tmp_path / "status.json"
    _status(status, timedelta(hours=25))
    assert read_backup_status(status, now=NOW)["state"] == "healthy"


def test_dashboard_refuses_a_count_the_artifact_list_does_not_back(tmp_path: Path) -> None:
    status = tmp_path / "status.json"
    _status(status, timedelta(hours=1), artifactCount=2)
    result = read_backup_status(status, now=NOW)
    assert result["state"] == "degraded"
    assert "incomplete" in result["detail"]


def test_a_replaced_file_behind_a_file_mount_says_how_to_fix_it(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    status = tmp_path / "status.json"
    _status(status, timedelta(hours=1))

    def stale(self: Path) -> os.stat_result:
        raise OSError(errno.ESTALE, "Stale file handle")

    monkeypatch.setattr(Path, "lstat", stale)
    result = read_backup_status(status, now=NOW)
    assert result["state"] == "unknown"
    assert "directory" in result["detail"]


def test_control_api_mounts_the_status_directory_not_the_file() -> None:
    compose = yaml.safe_load(
        (ROOT / "infrastructure" / "compose" / "docker-compose.yml").read_text(encoding="utf-8")
    )
    service = compose["services"]["control-api"]
    status_file = PurePosixPath(service["environment"]["HUB_BACKUP_STATUS_FILE"])
    mounts = [str(item).rsplit(":", 2) for item in service["volumes"]]
    status_mounts = [m for m in mounts if m[1] == str(status_file.parent)]
    assert len(status_mounts) == 1
    source, _, mode = status_mounts[0]
    assert source.startswith("${BACKUP_STATUS_DIR_HOST:-") and mode == "ro"
    # No bind may target the file itself: a file bind pins the pre-publish inode.
    assert all(m[1] != str(status_file) for m in mounts)
    example = ROOT / "examples" / "backup-status" / status_file.name
    assert example.is_file()
    assert sorted(p.name for p in example.parent.iterdir()) == [status_file.name]


def test_the_repository_placeholder_reads_as_not_configured_not_degraded() -> None:
    placeholder = Path(__file__).resolve().parents[1] / "examples/backup-status/backup-status.json"
    status = read_backup_status(placeholder, now=NOW)
    assert status["state"] == "unknown"
    assert "not configured" in status["detail"]
