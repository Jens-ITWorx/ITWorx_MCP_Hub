"""The controller pre-merge profile runs verify.py with no network at all."""

from __future__ import annotations

import subprocess
from pathlib import Path

import pytest

from scripts import verify


def test_offline_environment_forbids_package_and_toolchain_downloads() -> None:
    env = verify.child_environment({"PATH": "/usr/bin"}, offline=True)
    assert env["UV_OFFLINE"] == "1"
    assert env["COREPACK_ENABLE_NETWORK"] == "0"
    assert env["npm_config_offline"] == "true"
    assert env["PATH"] == "/usr/bin"


def test_online_environment_is_left_unchanged() -> None:
    base = {"PATH": "/usr/bin"}
    assert verify.child_environment(base, offline=False) == base


def _workspace(tmp_path: Path, *, root_modules: bool, web_modules: bool) -> Path:
    (tmp_path / "apps" / "web").mkdir(parents=True)
    (tmp_path / "package.json").write_text('{"packageManager": "pnpm@10.33.0"}\n')
    if root_modules:
        (tmp_path / "node_modules").mkdir()
        (tmp_path / "node_modules" / ".modules.yaml").write_text("layoutVersion: 5\n")
    if web_modules:
        (tmp_path / "apps" / "web" / "node_modules").mkdir()
    return tmp_path


def _pnpm(version: str):
    def runner(command, **kwargs):
        assert command[1:] == ["--version"]
        assert kwargs["env"]["COREPACK_ENABLE_NETWORK"] == "0"
        return subprocess.CompletedProcess(command, 0, stdout=version + "\n", stderr="")

    return runner


def test_offline_preflight_accepts_provisioned_workspace(tmp_path: Path) -> None:
    root = _workspace(tmp_path, root_modules=True, web_modules=True)
    errors = verify.offline_preflight(
        root, uv="/usr/bin/uv", pnpm="/usr/bin/pnpm", runner=_pnpm("10.33.0")
    )
    assert errors == []


@pytest.mark.parametrize(
    ("kwargs", "expected"),
    [
        ({"uv": None}, "uv"),
        ({"pnpm": None}, "pnpm"),
        ({"runner": _pnpm("9.0.0")}, "pnpm 10.33.0"),
        ({"root_modules": False}, "node_modules"),
        ({"web_modules": False}, "apps/web/node_modules"),
    ],
)
def test_offline_preflight_fails_closed_instead_of_fetching(
    tmp_path: Path, kwargs: dict, expected: str
) -> None:
    root = _workspace(
        tmp_path,
        root_modules=kwargs.pop("root_modules", True),
        web_modules=kwargs.pop("web_modules", True),
    )
    options = {"uv": "/usr/bin/uv", "pnpm": "/usr/bin/pnpm", "runner": _pnpm("10.33.0")}
    options.update(kwargs)
    errors = verify.offline_preflight(root, **options)
    assert any(expected in error for error in errors), errors
