"""Permit the CI documentation fast path only when no runtime consumer changed.

Runtime changes retain the existing unfiltered pytest suite. Deletions and both
sides of renames participate, so shared schema consumers cannot disappear from
the required regression gate through the documentation shortcut.
"""

from __future__ import annotations

import argparse
import shutil
import subprocess
from pathlib import Path


def documentation_only(paths: list[str]) -> bool:
    # Machine-readable policy/schema records under docs/ still affect delivery.
    return bool(paths) and all(path.endswith((".md", ".mdx")) for path in paths)


def changed_paths(root: Path, base: str) -> list[str]:
    git = shutil.which("git")
    if git is None:
        raise OSError("Git unavailable")
    # Resolve the ref first; do not let caller-provided ref text become Git options.
    revision = subprocess.run(  # noqa: S603 - argument vector, no shell
        [git, "rev-parse", "--verify", "--end-of-options", f"{base}^{{commit}}"],
        cwd=root,
        check=True,
        capture_output=True,
        text=True,
    ).stdout.strip()
    result = subprocess.run(  # noqa: S603 - resolved commit, fixed read-only diff
        [git, "diff", "--name-only", "-z", "--no-renames", f"{revision}..HEAD", "--"],
        cwd=root,
        check=True,
        capture_output=True,
    )
    return [item.decode("utf-8", errors="strict") for item in result.stdout.split(b"\0") if item]


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--base", required=True)
    args = parser.parse_args()
    try:
        paths = changed_paths(Path.cwd(), args.base)
    except (OSError, subprocess.CalledProcessError, UnicodeError):
        print("Regression coverage: full suite required; comparison unavailable.")
        return 1
    if documentation_only(paths):
        print("Regression coverage: documentation-only change; runtime suite may be skipped.")
        return 0
    print("Regression coverage: runtime or validation change; full suite required.")
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
