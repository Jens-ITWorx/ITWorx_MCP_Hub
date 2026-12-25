"""PACK_MANIFEST.json is generated at export time, never committed.

A committed manifest lists a checksum for every tracked file, so every pull
request changed it and every merge made the other open pull requests conflict.
Git's own tree hash already pins committed content; release exports write and
verify their own manifest (scripts/export_release.py).
"""

from __future__ import annotations

import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def _git(*args: str) -> str:
    return subprocess.run(  # noqa: S603 - fixed git argv
        ["git", *args],  # noqa: S607
        cwd=ROOT,
        capture_output=True,
        text=True,
        check=True,
    ).stdout


def test_manifest_is_neither_tracked_nor_committable() -> None:
    assert _git("ls-files", "--", "PACK_MANIFEST.json") == ""
    assert _git("check-ignore", "--no-index", "PACK_MANIFEST.json").strip() == "PACK_MANIFEST.json"


def test_quality_gate_does_not_demand_a_committed_manifest() -> None:
    verify = (ROOT / "scripts" / "verify.py").read_text(encoding="utf-8")
    assert "--require-manifest" not in verify
