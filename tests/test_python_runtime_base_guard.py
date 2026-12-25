"""Exercise the exact build layer without a package manager or daemon."""

from __future__ import annotations

import os
import shutil
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
GIT_SH = Path("C:/Program Files/Git/usr/bin/sh.exe")


@pytest.mark.parametrize(
    ("release", "python_ok", "apk_mode", "accepted"),
    [
        ("3.24.2", "yes", "exact", True),
        ("3.24.1", "yes", "exact", False),
        ("3.24.2", "no", "exact", False),
        ("3.24.2", "yes", "stale", False),
        ("3.24.2", "yes", "missing", False),
        ("3.24.2", "yes", "query-error", False),
        ("3.24.2", "yes", "install-error", False),
        ("3.24.2", "yes", "descriptive-output", True),
    ],
)
def test_version_guard_checks_exact_installed_constraints_without_parsing_output(
    tmp_path: Path, release: str, python_ok: str, apk_mode: str, accepted: bool
) -> None:
    shell = str(GIT_SH) if os.name == "nt" and GIT_SH.is_file() else shutil.which("sh")
    if shell is None:
        pytest.skip("a POSIX shell is required for the real guard fixture")
    # Substitute only the fixed interpreter port; never execute host package
    # managers, a real installer or a production filesystem mutation.
    program = (ROOT / "infrastructure/images/install-base-security-updates.sh").read_text()
    assert program.count("/usr/local/bin/python") == 1
    program = program.replace("/usr/local/bin/python", "python_fixture")
    fixture = r"""
cat() { printf '%s\n' "$TEST_RELEASE"; }
python_fixture() { test "$TEST_PYTHON_OK" = yes; }
apk() {
    if test "$1" = add; then
        test "$#" = 12 || return 90
        test "$2 $3 $4" = "--no-cache --upgrade busybox=1.37.0-r35" || return 90
        test "$5 $6" = "busybox-binsh=1.37.0-r35 ssl_client=1.37.0-r35" || return 90
        test "$7 $8" = "libssl3=3.5.10-r0 libcrypto3=3.5.10-r0" || return 90
        test "$9 ${10} ${11}" = "musl=1.2.6-r3 musl-utils=1.2.6-r3 zlib=1.4-r0" || return 90
        test "${12}" = "sqlite-libs=3.54.1-r1" || return 90
        test "$TEST_APK_MODE" != install-error
        return
    fi
    test "$1" = info && test "$2" = --exists && test "$#" = 3 || return 91
    constraint="$3"
    package="${constraint%%=*}"
    requested="${constraint#*=}"
    test "$TEST_APK_MODE" != missing || return 2
    test "$TEST_APK_MODE" != query-error || return 73
    case "$package" in
      busybox|busybox-binsh|ssl_client) version=1.37.0-r35 ;;
      libssl3|libcrypto3) version=3.5.10-r0 ;;
      libuuid) version=2.42.3-r1 ;;
      libncursesw) version=6.6_p20260516-r0 ;;
      sqlite-libs) version=3.54.1-r1 ;;
      musl|musl-utils) version=1.2.6-r3 ;;
      zlib) version=1.4-r0 ;;
      *) return 92 ;;
    esac
    if test "$TEST_APK_MODE" = stale; then version=0.0.0-r0; fi
    if test "$TEST_APK_MODE" = descriptive-output; then
        printf '%s: SSL shared libraries\n%s: https://www.openssl.org/\n' "$package" "$package"
    fi
    test "$requested" = "$version"
}
"""
    result = subprocess.run(  # noqa: S603 - fixed tracked guard and inert shell fixture
        [shell, "-s"],
        input=fixture + "\n" + program + "\nprintf 'accepted\\n'\n",
        cwd=tmp_path,
        env={
            **os.environ,
            "TEST_RELEASE": release,
            "TEST_PYTHON_OK": python_ok,
            "TEST_APK_MODE": apk_mode,
        },
        capture_output=True,
        text=True,
        timeout=10,
        check=False,
    )
    assert (result.returncode == 0) is accepted
    assert ("accepted" in result.stdout) is accepted
