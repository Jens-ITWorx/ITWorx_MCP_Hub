"""Exercise the runtime smoke gate without a host Docker connection."""

from __future__ import annotations

from unittest.mock import patch

import pytest

from scripts import verify_python_image_runtime as probe


def test_native_dependencies_and_scoped_connector_execute() -> None:
    probe.verify_dependencies()
    probe.verify_gitea_contract()


@pytest.mark.parametrize("module", ["pip", "uv", "ensurepip"])
def test_installed_runtime_installer_is_rejected(module: str) -> None:
    with patch.object(
        probe.importlib.util,
        "find_spec",
        side_effect=lambda name: object() if name == module else None,
    ):
        with pytest.raises(ValueError, match="runtime_installer_present"):
            probe.verify_installer_removal()


def test_runtime_failure_redacts_exception(capsys: pytest.CaptureFixture[str]) -> None:
    with (
        patch.object(probe.sys, "argv", ["fixed-probe"]),
        patch.object(probe.platform, "system", return_value="Linux"),
        patch.object(probe.os, "getuid", return_value=10001, create=True),
        patch.object(
            probe, "verify_installer_removal", side_effect=ValueError("secret-runtime-fixture")
        ),
    ):
        assert probe.main() == 1
    output = capsys.readouterr()
    assert output.out == '{"status":"FAIL","check":"python-image-runtime"}\n'
    assert not output.err


def test_runtime_refuses_caller_arguments_before_imports(
    capsys: pytest.CaptureFixture[str],
) -> None:
    with (
        patch.object(probe.sys, "argv", ["fixed-probe", "--arbitrary-action"]),
        patch.object(probe, "verify_dependencies") as dependency_check,
    ):
        assert probe.main() == 1
        dependency_check.assert_not_called()
    assert '"status":"FAIL"' in capsys.readouterr().out
