"""Compare frozen-archive verification to actual Git object construction."""

from __future__ import annotations

import os
import shutil
import stat
import subprocess
from pathlib import Path

import pytest

from scripts import controller_source_tree as source

ROOT = Path(__file__).resolve().parents[1]


def fixture_tree(tmp_path: Path) -> Path:
    directory = tmp_path / "source"
    directory.mkdir()
    (directory / ".gitattributes").write_bytes((ROOT / ".gitattributes").read_bytes())
    (directory / "code.py").write_bytes(b"print('fixed')\n")
    return directory


def test_frozen_tree_matches_native_git_with_windows_conversion_and_retained_bytes(
    tmp_path: Path,
) -> None:
    directory = fixture_tree(tmp_path)
    (directory / "bootstrap.ps1").write_bytes(b"Write-Output 'hello'\r\n")
    (directory / "nested").mkdir()
    (directory / "nested/name with spaces.txt").write_bytes(b"exact\n")
    (directory / "nested.txt").write_bytes(b"ordering\n")
    retained = directory / source.RETAINED_BYTES
    retained.mkdir(parents=True)
    (retained / "original.ps1").write_bytes(b"retained\r\n")
    metadata = tmp_path / "metadata.git"
    env = {**os.environ, "GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": os.devnull}
    git_binary = shutil.which("git")
    assert git_binary is not None

    def git(*arguments: str) -> str:
        result = subprocess.run(  # noqa: S603 - fixed native Git differential in own fixture
            [git_binary, *arguments],
            capture_output=True,
            text=True,
            env=env,
            timeout=15,
            check=True,
        )
        return result.stdout.strip()

    git("init", "--bare", str(metadata))
    prefix = (f"--git-dir={metadata}", f"--work-tree={directory}", "-c", "core.autocrlf=false")
    git(*prefix, "add", "--all")
    expected = git(*prefix, "write-tree")
    assert source.validate_source_tree(directory, expected, require_root_owner=False) == expected
    (directory / "code.py").write_bytes(b"changed\n")
    with pytest.raises(source.SourceRejected, match="controller_source_tree_mismatch"):
        source.validate_source_tree(directory, expected, require_root_owner=False)


def test_extra_file_changes_frozen_tree(tmp_path: Path) -> None:
    directory = fixture_tree(tmp_path)
    original = source.git_tree_id(directory, require_root_owner=False)
    (directory / "unexpected").write_text("extra")
    with pytest.raises(source.SourceRejected, match="controller_source_tree_mismatch"):
        source.validate_source_tree(directory, original, require_root_owner=False)


@pytest.mark.parametrize("change", ["attributes", "nested-attributes", "hardlink", "bound", "git"])
def test_frozen_tree_rejects_unreviewed_nodes(tmp_path: Path, monkeypatch, change: str) -> None:
    directory = fixture_tree(tmp_path)
    if change == "attributes":
        (directory / ".gitattributes").write_text("* filter=external\n")
    elif change == "nested-attributes":
        (directory / "nested").mkdir()
        (directory / "nested/.gitattributes").write_text("* -text\n")
    elif change == "hardlink":
        os.link(directory / "code.py", directory / "linked.py")
    elif change == "bound":
        monkeypatch.setattr(source, "MAX_FILE_BYTES", 8)
    else:
        (directory / ".git").mkdir()
    with pytest.raises(source.SourceRejected):
        source.git_tree_id(directory, require_root_owner=False)


def test_root_cli_refuses_a_normal_checkout_before_reading_it() -> None:
    assert source.main() == 2


@pytest.mark.parametrize("unsafe", ["owner", "writable", "acl", "changed"])
def test_shared_producer_entrypoint_rejects_unsafe_source_ancestors(
    tmp_path: Path, monkeypatch, unsafe: str
) -> None:
    protected = tmp_path / "management/releases"
    revision = protected / ("a" * 40)
    revision.mkdir(parents=True)
    monkeypatch.setattr(source, "PROTECTED_ROOT", protected)
    real_lstat = Path.lstat
    calls = 0

    def identity(path: Path):
        nonlocal calls
        result = real_lstat(path)
        if path not in {protected, protected.parent}:
            return result
        fields = list(result)
        fields[0] = stat.S_IFDIR | 0o700
        fields[4] = fields[5] = 0
        if path == protected:
            calls += 1
            if unsafe == "owner":
                fields[4] = 1000
            elif unsafe == "writable":
                fields[0] |= 0o020
            elif unsafe == "changed" and calls > 1:
                fields[1] += 1
        return os.stat_result(fields)

    monkeypatch.setattr(Path, "lstat", identity)
    monkeypatch.setattr(
        source.os,
        "listxattr",
        lambda path, **kwargs: ["system.posix_acl_access"]
        if unsafe == "acl" and path == protected
        else [],
        raising=False,
    )
    hashed = []

    def hash_tree(*args, **kwargs):
        hashed.append(True)
        return "b" * 40

    monkeypatch.setattr(source, "git_tree_id", hash_tree)
    with pytest.raises(source.SourceRejected):
        source.validate_source_tree(revision, "b" * 40)
    assert len(hashed) == (1 if unsafe == "changed" else 0)


def test_controller_contextforge_mode_refuses_a_checkout_before_any_docker_call(
    tmp_path: Path,
) -> None:
    git_shell = Path("C:/Program Files/Git/usr/bin/bash.exe")
    shell = str(git_shell) if os.name == "nt" and git_shell.is_file() else shutil.which("bash")
    if shell is None:
        pytest.skip("Bash is required for the real ContextForge guard fixture")
    binary = tmp_path / "bin"
    binary.mkdir()
    (binary / "python3").write_text('#!/bin/sh\nexec "$TEST_PYTHON" "$@"\n', newline="")
    (binary / "docker").write_text(
        '#!/bin/sh\nprintf invoked > "$TEST_DOCKER_LOG"\nexit 92\n', newline=""
    )
    (binary / "git").write_text("#!/bin/sh\nexit 93\n", newline="")
    for helper in binary.iterdir():
        helper.chmod(0o755)
    revision = "a" * 40
    shell_bin = binary.as_posix()
    if os.name == "nt":
        shell_bin = "/" + shell_bin[0].lower() + shell_bin[2:]
    env = {
        **os.environ,
        "PATH": shell_bin + ":/usr/bin:/bin",
        "TEST_PYTHON": Path(os.sys.executable).as_posix(),
        "TEST_DOCKER_LOG": (tmp_path / "docker-invoked").as_posix(),
        "APPOPS_SOURCE_REPOSITORY": "jens/itworx_mcp_hub",
        "GITEA_REPOSITORY": "jens/itworx_mcp_hub",
        "APPOPS_SOURCE_REVISION": revision,
        "GITEA_COMMIT_SHA": revision,
        "APPOPS_SOURCE_TREE": "b" * 40,
        "APPOPS_BUILD_ID": revision[:12],
        "APPOPS_BUILD_DATE": "2026-10-15T20:00:00.000Z",
        "SOURCE_DATE_EPOCH": "1792094400",
        "PYTHONDONTWRITEBYTECODE": "1",
    }
    result = subprocess.run(  # noqa: S603 - fixed tracked shell with inert Docker fixture
        [
            shell,
            (ROOT / "scripts/build_contextforge_compat_image.sh").as_posix(),
            "--controller-candidate",
        ],
        env=env,
        cwd=tmp_path,
        capture_output=True,
        text=True,
        timeout=120,
        check=False,
    )
    assert result.returncode != 0
    assert "frozen controller source differs" in result.stderr
    assert not (tmp_path / "docker-invoked").exists()
