from __future__ import annotations

import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent
CHILD_TESTS = """
import subprocess
import sys
from unittest.mock import patch

def check_inherited_override():
    subprocess.run(
        [sys.executable, "-c",
         "import os; assert os.environ['GIT_CONFIG_VALUE_0'] == ''"],
        check=True,
    )

def test_patch_unrelated_variable():
    check_inherited_override()
    with patch.dict("os.environ", {"HUB_TEST_ENV": "fixture"}):
        pass

def test_inherited_override_is_still_present():
    check_inherited_override()
"""


@pytest.mark.skipif(sys.platform != "win32", reason="Windows CRT empty environment semantics")
def test_empty_git_override_survives_the_previous_test(tmp_path: Path) -> None:
    conftest = ROOT / "conftest.py"
    if conftest.exists():
        shutil.copyfile(conftest, tmp_path / "conftest.py")
    (tmp_path / "test_child.py").write_text(CHILD_TESTS, encoding="utf-8")
    env = os.environ | {
        "GIT_CONFIG_COUNT": "1",
        "GIT_CONFIG_KEY_0": "hubtest.fixture",
        "GIT_CONFIG_VALUE_0": "",
        "PYTEST_DISABLE_PLUGIN_AUTOLOAD": "1",
    }
    result = subprocess.run(  # noqa: S603
        [sys.executable, "-m", "pytest", "-q", "test_child.py"],
        cwd=tmp_path,
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert result.returncode == 0, result.stdout + result.stderr
