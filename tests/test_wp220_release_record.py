"""WP-220D regression tests: unambiguous release-provenance record."""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts" / "render_release_record.py"


def _run(*args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(  # noqa: S603
        [sys.executable, str(SCRIPT), *args], cwd=ROOT, capture_output=True, text=True, check=False
    )


def test_repository_head_is_always_populated_and_never_defaults_source(tmp_path: Path) -> None:
    output = tmp_path / "record.json"
    result = _run("--output", str(output))
    assert result.returncode == 0, result.stdout + result.stderr

    record = json.loads(output.read_text(encoding="utf-8"))
    assert len(record["repositoryHead"]) == 40
    # Never inferred: omitting --release-source-commit must not fall back to
    # repositoryHead, even though they are often the same commit in practice.
    assert record["releaseSourceCommit"] is None
    assert record["deployedRevision"] == {}
    assert record["releaseEvidenceCommit"] is None
    assert record["releaseTag"] is None
    assert record["images"] == {}


def test_image_digests_file_populates_images_and_build_revision(tmp_path: Path) -> None:
    digests = tmp_path / "image-digests.json"
    digests.write_text(
        json.dumps(
            {
                "sourceCommit": "a" * 40,
                "images": {
                    "control-api": {"tag": "x:dev", "imageId": "sha256:" + "b" * 64},
                },
            }
        ),
        encoding="utf-8",
    )
    output = tmp_path / "record.json"
    result = _run("--output", str(output), "--image-digests", str(digests))
    assert result.returncode == 0, result.stdout + result.stderr

    record = json.loads(output.read_text(encoding="utf-8"))
    assert record["imageBuildRevision"] == "a" * 40
    assert record["images"]["control-api"]["digest"] == "sha256:" + "b" * 64
    assert record["images"]["control-api"]["revision"] == "a" * 40


def test_source_commit_mismatch_against_image_digests_fails_loud(tmp_path: Path) -> None:
    digests = tmp_path / "image-digests.json"
    digests.write_text(json.dumps({"sourceCommit": "a" * 40, "images": {}}), encoding="utf-8")
    output = tmp_path / "record.json"
    result = _run(
        "--output",
        str(output),
        "--image-digests",
        str(digests),
        "--release-source-commit",
        "c" * 40,
    )
    assert result.returncode == 1
    assert "does not match" in result.stderr
    assert not output.exists()


def test_deployed_revision_requires_target_equals_commit_form(tmp_path: Path) -> None:
    output = tmp_path / "record.json"
    result = _run("--output", str(output), "--deployed", "not-a-valid-pair")
    assert result.returncode != 0
    assert not output.exists()


def test_release_record_matches_its_own_schema(tmp_path: Path) -> None:
    from jsonschema import Draft202012Validator

    schema = json.loads(
        (ROOT / "contracts" / "schemas" / "release-record.schema.json").read_text(encoding="utf-8")
    )
    output = tmp_path / "record.json"
    result = _run(
        "--output",
        str(output),
        "--release-source-commit",
        "a" * 40,
        "--release-tag",
        "v1.0.0",
    )
    assert result.returncode == 0, result.stdout + result.stderr
    record = json.loads(output.read_text(encoding="utf-8"))
    Draft202012Validator(schema).validate(record)


def test_atomic_publication_retains_previous_record_on_replace_failure(tmp_path, monkeypatch):
    from scripts import render_release_record

    path = tmp_path / "release-record.json"
    render_release_record.write_record_atomic(path, {"source": "old"})

    def fail_replace(*_):
        raise OSError("fixture replacement denied")

    monkeypatch.setattr(render_release_record.os, "replace", fail_replace)
    with pytest.raises(OSError):
        render_release_record.write_record_atomic(path, {"source": "new"})
    assert json.loads(path.read_text()) == {"source": "old"}
    assert list(tmp_path.iterdir()) == [path]
