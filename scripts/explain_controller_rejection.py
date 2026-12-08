#!/usr/bin/env python3
"""Map a controller rejection ``messageDigest`` back to its literal source message.

The controller producer never logs exception text. It logs a short digest that
this script resolves against every plain string literal passed to a ``_reject``
or ``producer._reject`` call in ``scripts/``. Dynamic (f-string) messages cannot
be resolved this way; the release-stage template is logged as structured fields.
"""

from __future__ import annotations

import argparse
import ast
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from scripts.build_mcp_hub_controller_images import rejection_message_digest  # noqa: E402


def literal_rejections(root: Path) -> dict[str, list[str]]:
    """Return ``digest -> ["file:line message", ...]`` for literal reject messages."""

    found: dict[str, list[str]] = {}
    for path in sorted((root / "scripts").glob("*.py")):
        tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
        for node in ast.walk(tree):
            if not isinstance(node, ast.Call) or not node.args:
                continue
            name = node.func.attr if isinstance(node.func, ast.Attribute) else None
            if isinstance(node.func, ast.Name):
                name = node.func.id
            argument = node.args[0]
            if name != "_reject" or not isinstance(argument, ast.Constant):
                continue
            if not isinstance(argument.value, str):
                continue
            digest = rejection_message_digest(argument.value)
            location = f"{path.relative_to(root).as_posix()}:{node.lineno}"
            found.setdefault(digest, []).append(f"{location} {argument.value}")
    return found


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("digest", help="16-hex messageDigest from a controller rejection")
    args = parser.parse_args(argv)
    matches = literal_rejections(ROOT).get(args.digest.strip().lower(), [])
    for match in matches:
        print(match)
    if not matches:
        print("no literal _reject message matches this digest", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
