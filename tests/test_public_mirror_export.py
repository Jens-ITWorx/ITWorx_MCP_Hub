from __future__ import annotations

import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
EXPORTER = ROOT / "scripts" / "export-public-mirror.py"
GIT = shutil.which("git")
assert GIT is not None


def _run(*args: str, cwd: Path) -> subprocess.CompletedProcess[str]:
    return subprocess.run(  # noqa: S603 - tests pass only fixed local executables and arguments.
        args, cwd=cwd, check=False, capture_output=True, text=True
    )


def _git(repository: Path, *args: str) -> None:
    subprocess.run(  # noqa: S603 - GIT is a locally resolved executable.
        [GIT, *args], cwd=repository, check=True
    )


def _repository(tmp_path: Path, *, readme: str | None = None) -> Path:
    repository = tmp_path / "repository"
    (repository / "scripts").mkdir(parents=True)
    shutil.copy2(EXPORTER, repository / "scripts" / EXPORTER.name)
    allowlist = ["scripts/export-public-mirror.py"]
    if readme is not None:
        (repository / "README.md").write_text(readme, encoding="utf-8")
        allowlist.append("README.md")
    (repository / "public-mirror.allowlist").write_text(
        "\n".join(allowlist) + "\n", encoding="utf-8"
    )
    (repository / "public-mirror.exceptions").write_text("", encoding="utf-8")
    _git(repository, "init", "-q")
    _git(repository, "config", "user.name", "Mirror test")
    _git(repository, "config", "user.email", "mirror@example.invalid")
    _git(repository, "add", ".")
    _git(repository, "commit", "-qm", "fixture")
    return repository


def test_exporter_can_scan_its_own_fail_closed_rules(tmp_path: Path) -> None:
    repository = _repository(tmp_path)
    output = tmp_path / "candidate"

    result = _run(
        sys.executable,
        str(repository / "scripts" / EXPORTER.name),
        "--output",
        str(output),
        cwd=repository,
    )

    assert result.returncode == 0, result.stderr
    assert (output / "scripts" / EXPORTER.name).is_file()
    assert (output / "PUBLIC_MIRROR_MANIFEST.json").is_file()


def test_exporter_still_blocks_real_private_host_paths(tmp_path: Path) -> None:
    private_path = "/" + "bo" + "ot/config/plugins/private.xml"
    repository = _repository(tmp_path, readme=f"Operator path: {private_path}\n")

    result = _run(
        sys.executable,
        str(repository / "scripts" / EXPORTER.name),
        "--output",
        str(tmp_path / "candidate"),
        cwd=repository,
    )

    assert result.returncode == 2
    assert "export blocked by 1 finding" in result.stderr
