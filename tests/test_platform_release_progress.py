"""Safe release-record projection and structured observation regressions."""

from __future__ import annotations

import json
import subprocess
import sys
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

from services.runtime.release_progress import (
    _EXPECTED_IMAGES,
    _EXTERNAL_IMAGES,
    release_progress,
)

ROOT = Path(__file__).resolve().parents[1]
RENDERER = ROOT / "scripts" / "render_release_record.py"
NOW = datetime(2026, 10, 11, 12, 0, tzinfo=UTC)
SOURCE = "a" * 40
OTHER_SOURCE = "b" * 40
SECRET_CANARY = "SENSITIVE_CLAIM_" + "NOT_REAL_92731"


def _record(*, generated_at: datetime = NOW) -> dict[str, object]:
    return {
        "schemaVersion": "1.0",
        "generatedAt": generated_at.isoformat(),
        "repositoryHead": "c" * 40,
        "releaseSourceCommit": SOURCE,
        "imageBuildRevision": SOURCE,
        "deployedRevision": {"tower": SOURCE},
        "releaseEvidenceCommit": None,
        "releaseTag": None,
        "images": {
            name: {
                "tag": "hub/control-api:rc",
                "digest": "sha256:" + "d" * 64,
                "revision": None if name in _EXTERNAL_IMAGES else SOURCE,
            }
            for name in sorted(_EXPECTED_IMAGES)
        },
        "notes": SECRET_CANARY,
    }


def _write_record(tmp_path: Path, value: object) -> Path:
    path = tmp_path / "release-record.json"
    path.write_text(json.dumps(value), encoding="utf-8")
    return path


def _observation(
    phase: str, *, source: str = SOURCE, job_id: str | None = "22923"
) -> dict[str, object]:
    return {
        "state": "passed",
        "observedAt": NOW.isoformat(),
        "sourceRevision": source,
        "jobId": job_id,
        "blocker": "NONE",
        "owner": {"ci": "CI", "promotion": "RELEASE", "runtime": "RUNTIME"}[phase],
        "nextAction": "NONE",
    }


def test_legacy_record_projects_proven_revisions_without_inventing_ci_or_runtime(
    tmp_path: Path,
) -> None:
    path = _write_record(tmp_path, _record())

    snapshot = release_progress(path, now=NOW)

    assert set(snapshot) == {
        "generatedAt",
        "sourceRevision",
        "deployedRevision",
        "status",
        "phases",
        "nextAction",
    }
    assert snapshot["sourceRevision"] == SOURCE
    assert snapshot["deployedRevision"] == SOURCE
    assert snapshot["status"] == "unknown"
    phases = {phase["id"]: phase for phase in snapshot["phases"]}
    assert list(phases) == ["commit", "ci", "images", "promotion", "runtime"]
    assert phases["commit"]["state"] == "passed"
    assert phases["images"]["state"] == "passed"
    assert phases["ci"]["state"] == "unknown"
    assert phases["promotion"]["state"] == "unknown"
    assert phases["runtime"]["state"] == "unknown"
    assert phases["ci"]["owner"] == "NONE"
    assert phases["ci"]["blocker"] == "EVIDENCE_UNAVAILABLE"
    assert phases["runtime"]["detail"] == "DEPLOYED_REVISION_RECORDED_HEALTH_UNVERIFIED"
    assert snapshot["nextAction"] == "RECORD_CI_RESULT"
    assert SECRET_CANARY not in json.dumps(snapshot)


def test_only_fresh_source_bound_observations_can_complete_the_pipeline(tmp_path: Path) -> None:
    record = _record()
    record["phaseObservations"] = {
        phase: _observation(phase) for phase in ("ci", "promotion", "runtime")
    }
    path = _write_record(tmp_path, record)

    snapshot = release_progress(path, now=NOW)

    assert snapshot["status"] == "healthy"
    assert snapshot["nextAction"] == "NONE"
    assert all(phase["state"] == "passed" for phase in snapshot["phases"])
    assert snapshot["phases"][1]["jobId"] == "22923"
    assert snapshot["phases"][1]["owner"] == "CI"
    assert snapshot["phases"][1]["blocker"] == "NONE"
    assert SECRET_CANARY not in json.dumps(snapshot)


def test_candidate_inventory_is_exactly_the_fixed_release_image_contract() -> None:
    from scripts.build_mcp_hub_release_images import ALL_SERVICES, EXTERNAL_IMAGES

    assert _EXPECTED_IMAGES == frozenset(ALL_SERVICES)
    assert _EXTERNAL_IMAGES == frozenset(EXTERNAL_IMAGES)


@pytest.mark.parametrize("inventory_change", ["missing", "extra"])
def test_partial_or_unexpected_image_inventory_cannot_pass(
    tmp_path: Path, inventory_change: str
) -> None:
    record = _record()
    images = record["images"]
    assert isinstance(images, dict)
    if inventory_change == "missing":
        del images["connector-gitea"]
    else:
        images["private-canary"] = {
            "tag": "hub/private-canary:rc",
            "digest": "sha256:" + "e" * 64,
            "revision": SOURCE,
        }

    snapshot = release_progress(_write_record(tmp_path, record), now=NOW)

    phases = {phase["id"]: phase for phase in snapshot["phases"]}
    assert phases["images"]["state"] == "unknown"
    assert phases["images"]["blocker"] == "IMAGE_INVENTORY_INCOMPLETE"
    assert snapshot["status"] == "unknown"


def test_source_bound_ci_does_not_make_a_partial_image_map_pass(tmp_path: Path) -> None:
    record = _record()
    record["phaseObservations"] = {"ci": _observation("ci")}
    images = record["images"]
    assert isinstance(images, dict)
    del images["connector-gitea"]

    snapshot = release_progress(_write_record(tmp_path, record), now=NOW)

    phases = {phase["id"]: phase for phase in snapshot["phases"]}
    assert phases["ci"]["state"] == "passed"
    assert phases["images"]["state"] == "unknown"
    assert phases["images"]["detail"] == "IMAGE_INVENTORY_INCOMPLETE"
    assert snapshot["status"] == "unknown"
    assert snapshot["nextAction"] == "VERIFY_IMAGE_PROVENANCE"


def test_third_party_image_digests_do_not_require_hub_source_labels(tmp_path: Path) -> None:
    record = _record()
    images = record["images"]
    assert isinstance(images, dict)
    for name in _EXTERNAL_IMAGES:
        images[name]["revision"] = None

    snapshot = release_progress(_write_record(tmp_path, record), now=NOW)

    images_phase = next(phase for phase in snapshot["phases"] if phase["id"] == "images")
    assert images_phase["state"] == "passed"


def test_owned_image_without_its_source_revision_is_not_verified(tmp_path: Path) -> None:
    record = _record()
    images = record["images"]
    assert isinstance(images, dict)
    images["control-api"]["revision"] = None

    snapshot = release_progress(_write_record(tmp_path, record), now=NOW)

    images_phase = next(phase for phase in snapshot["phases"] if phase["id"] == "images")
    assert images_phase["state"] == "unknown"
    assert images_phase["blocker"] == "IMAGE_PROVENANCE_UNAVAILABLE"


def test_owned_image_revision_mismatch_fails_the_image_phase(tmp_path: Path) -> None:
    record = _record()
    images = record["images"]
    assert isinstance(images, dict)
    images["control-api"]["revision"] = OTHER_SOURCE

    snapshot = release_progress(_write_record(tmp_path, record), now=NOW)

    images_phase = next(phase for phase in snapshot["phases"] if phase["id"] == "images")
    assert images_phase["state"] == "failed"
    assert images_phase["blocker"] == "IMAGE_SOURCE_MISMATCH"


def test_known_owned_image_mismatch_is_not_hidden_by_an_incomplete_map(tmp_path: Path) -> None:
    record = _record()
    images = record["images"]
    assert isinstance(images, dict)
    images["control-api"]["revision"] = OTHER_SOURCE
    del images["connector-gitea"]

    snapshot = release_progress(_write_record(tmp_path, record), now=NOW)

    images_phase = next(phase for phase in snapshot["phases"] if phase["id"] == "images")
    assert images_phase["state"] == "failed"
    assert images_phase["blocker"] == "IMAGE_SOURCE_MISMATCH"


def test_stale_record_cannot_report_current_phase_success(tmp_path: Path) -> None:
    path = _write_record(tmp_path, _record(generated_at=NOW - timedelta(hours=25)))

    snapshot = release_progress(path, now=NOW)

    assert snapshot["status"] == "unknown"
    assert snapshot["generatedAt"] == NOW.isoformat()
    assert all(phase["state"] == "unknown" for phase in snapshot["phases"])
    assert snapshot["sourceRevision"] == SOURCE
    assert snapshot["deployedRevision"] == SOURCE


def test_source_mismatch_degrades_and_does_not_expose_job_from_other_revision(
    tmp_path: Path,
) -> None:
    record = _record()
    record["imageBuildRevision"] = OTHER_SOURCE
    record["images"] = {
        "control-api": {
            "tag": "hub/control-api:rc",
            "digest": "sha256:" + "d" * 64,
            "revision": OTHER_SOURCE,
        }
    }
    record["deployedRevision"] = {"tower": OTHER_SOURCE}
    record["phaseObservations"] = {"ci": _observation("ci", source=OTHER_SOURCE)}
    path = _write_record(tmp_path, record)

    snapshot = release_progress(path, now=NOW)

    phases = {phase["id"]: phase for phase in snapshot["phases"]}
    assert snapshot["sourceRevision"] == SOURCE
    assert snapshot["deployedRevision"] == OTHER_SOURCE
    assert snapshot["status"] == "degraded"
    assert phases["images"]["state"] == "failed"
    assert phases["ci"]["state"] == "failed"
    assert phases["ci"]["jobId"] is None
    assert phases["ci"]["owner"] == "OPERATOR"
    assert phases["ci"]["blocker"] == "SOURCE_MISMATCH"
    assert phases["runtime"]["state"] == "failed"
    assert SECRET_CANARY not in json.dumps(snapshot)


def test_unvalidated_job_reference_is_not_returned_to_the_api(tmp_path: Path) -> None:
    record = _record()
    invalid_observation = _observation("ci")
    invalid_observation["jobId"] = "raw job " + SECRET_CANARY
    record["phaseObservations"] = {"ci": invalid_observation}

    snapshot = release_progress(_write_record(tmp_path, record), now=NOW)

    ci = snapshot["phases"][1]
    assert ci["state"] == "unknown"
    assert ci["jobId"] is None
    assert ci["owner"] == "NONE"
    assert ci["blocker"] == "EVIDENCE_INVALID"
    assert SECRET_CANARY not in json.dumps(snapshot)


@pytest.mark.parametrize(
    "mutate",
    [
        lambda record: record.update(releaseSourceCommit="not-a-sha"),
        lambda record: record.update(generatedAt="2026-10-11T12:00:00"),
        lambda record: record.update(generatedAt="not-a-time"),
    ],
)
def test_malformed_or_timezone_free_provenance_stays_unknown(
    tmp_path: Path, mutate: object
) -> None:
    record = _record()
    mutate(record)  # type: ignore[operator]

    snapshot = release_progress(_write_record(tmp_path, record), now=NOW)

    assert snapshot["status"] == "unknown"
    assert snapshot["sourceRevision"] is None or snapshot["sourceRevision"] == SOURCE
    assert all(phase["state"] == "unknown" for phase in snapshot["phases"])
    assert SECRET_CANARY not in json.dumps(snapshot)


def test_oversized_nonregular_and_malformed_inputs_fail_closed(tmp_path: Path) -> None:
    oversized = tmp_path / "large.json"
    oversized.write_bytes(b"{" + b" " * (70 * 1024) + b"}")
    malformed = tmp_path / "malformed.json"
    malformed.write_text("not json " + SECRET_CANARY, encoding="utf-8")

    assert release_progress(oversized, now=NOW)["status"] == "unknown"
    assert release_progress(tmp_path, now=NOW)["status"] == "unknown"
    result = release_progress(malformed, now=NOW)
    assert result["status"] == "unknown"
    assert SECRET_CANARY not in json.dumps(result)


def test_symlinked_record_is_rejected_when_platform_allows_symlink_creation(tmp_path: Path) -> None:
    record = _write_record(tmp_path, _record())
    link = tmp_path / "release-link.json"
    try:
        link.symlink_to(record)
    except (OSError, NotImplementedError):
        pytest.skip("Symlink creation is unavailable in this Windows environment")

    assert release_progress(link, now=NOW)["status"] == "unknown"


def test_renderer_accepts_structured_source_bound_observations(tmp_path: Path) -> None:
    observations = tmp_path / "observations.json"
    observations.write_text(
        json.dumps({"ci": _observation("ci", job_id="22923")}), encoding="utf-8"
    )
    output = tmp_path / "record.json"
    result = subprocess.run(  # noqa: S603
        [
            sys.executable,
            str(RENDERER),
            "--output",
            str(output),
            "--release-source-commit",
            SOURCE,
            "--phase-observations",
            str(observations),
        ],
        cwd=ROOT,
        capture_output=True,
        text=True,
        check=False,
    )

    assert result.returncode == 0, result.stdout + result.stderr
    record = json.loads(output.read_text(encoding="utf-8"))
    assert record["phaseObservations"]["ci"]["sourceRevision"] == SOURCE
    assert record["phaseObservations"]["ci"]["jobId"] == "22923"


def test_renderer_rejects_observation_bound_to_another_source(tmp_path: Path) -> None:
    observations = tmp_path / "observations.json"
    observations.write_text(
        json.dumps({"ci": _observation("ci", source=OTHER_SOURCE)}), encoding="utf-8"
    )
    output = tmp_path / "record.json"
    result = subprocess.run(  # noqa: S603
        [
            sys.executable,
            str(RENDERER),
            "--output",
            str(output),
            "--release-source-commit",
            SOURCE,
            "--phase-observations",
            str(observations),
        ],
        cwd=ROOT,
        capture_output=True,
        text=True,
        check=False,
    )

    assert result.returncode != 0
    assert not output.exists()
    assert SECRET_CANARY not in result.stdout + result.stderr


def test_schema_keeps_legacy_records_valid_and_bounds_observation_fields() -> None:
    from jsonschema import Draft202012Validator

    schema = json.loads(
        (ROOT / "contracts" / "schemas" / "release-record.schema.json").read_text(encoding="utf-8")
    )
    validator = Draft202012Validator(schema)
    legacy = _record()
    validator.validate(legacy)

    observed = _record()
    observed["phaseObservations"] = {"ci": _observation("ci")}
    validator.validate(observed)
    observed["phaseObservations"]["ci"]["rawLog"] = SECRET_CANARY
    assert list(validator.iter_errors(observed))
