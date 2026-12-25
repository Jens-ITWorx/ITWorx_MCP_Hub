"""Keep tests off the production server and inherited Git configuration intact."""

from __future__ import annotations

import ctypes
import os
import sys
from collections.abc import Iterator

import pytest



@pytest.fixture(autouse=True)
def preserve_empty_windows_git_overrides() -> Iterator[None]:
    overrides = (
        tuple(
            name
            for name, value in os.environ.items()
            if name.startswith("GIT_CONFIG_VALUE_") and value == ""
        )
        if sys.platform == "win32"
        else ()
    )

    yield

    if not overrides:
        return

    # Mocking os.environ can restore the Python mapping while the Windows CRT
    # removes empty values from the process environment inherited by Git.
    set_environment = ctypes.WinDLL("kernel32", use_last_error=True).SetEnvironmentVariableW
    set_environment.argtypes = (ctypes.c_wchar_p, ctypes.c_wchar_p)
    set_environment.restype = ctypes.c_int
    for name in overrides:
        if os.environ.get(name) == "" and not set_environment(name, ""):
            raise ctypes.WinError(ctypes.get_last_error())
