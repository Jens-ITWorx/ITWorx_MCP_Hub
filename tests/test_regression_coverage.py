from __future__ import annotations

import os
import shutil
import subprocess
from pathlib import Path

import pytest

from scripts.check_regression_coverage import changed_paths, documentation_only


@pytest.mark.parametrize(
    "paths,allowed",
    [
        (["docs/overview.md", "README.md"], True),
        (["docs/cve-exceptions.yaml"], False),
        (["packages/hub_contracts/schema.json", "README.md"], False),
        (["tests/test_consumer.py", "README.md"], False),
        ([".gitea/workflows/managed-validation.yml"], False),
        ([".gitea/runner-scope.sh"], False),
        ([], False),
    ],
)
def test_only_documentation_changes_may_skip_runtime_regressions(
    paths: list[str], allowed: bool
) -> None:
    assert documentation_only(paths) is allowed


@pytest.mark.parametrize("rename", [False, True])
def test_deletion_and_rename_of_contract_cannot_hide_behind_docs(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, rename: bool
) -> None:
    monkeypatch.setenv("GIT_CONFIG_NOSYSTEM", "1")
    monkeypatch.setenv("GIT_CONFIG_GLOBAL", os.devnull)
    executable = shutil.which("git")
    assert executable

    def git(*args: str) -> str:
        return subprocess.run(  # noqa: S603 - fixed temporary repository commands
            [
                executable,
                "-c",
                "user.name=Contract Test",
                "-c",
                "user.email=test@example.invalid",
                "-c",
                "commit.gpgsign=false",
                "-c",
                f"core.hooksPath={tmp_path / 'no-hooks'}",
                *args,
            ],
            cwd=tmp_path,
            check=True,
            capture_output=True,
            text=True,
        ).stdout.strip()

    git("init")
    contract = tmp_path / "schema.json"
    contract.write_text('{"version": 4}\n', encoding="utf-8")
    git("add", "schema.json")
    git("commit", "-m", "Initial contract")
    base = git("rev-parse", "HEAD")
    if rename:
        contract.rename(tmp_path / "schema.md")
    else:
        contract.unlink()
        (tmp_path / "README.md").write_text("Changed docs\n", encoding="utf-8")
    git("add", "-A")
    git("commit", "-m", "Change contract and docs")
    paths = changed_paths(tmp_path, base)
    assert "schema.json" in paths
    assert any(path.endswith(".md") for path in paths)
    assert documentation_only(paths) is False
