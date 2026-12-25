"""Generate pinned, read-only ContextForge overlays from its own image files."""

import ast
import hashlib
import sys
from pathlib import Path

CHAT = "d86315577995334ed572d1d85069f5a56e49e0daa09df3c4c267e05eb385577e"
API = "dc40cd29fdd65cb163632e43e1bd87a1b37daf2c545033411778b06a2b1d7f43"


def checked(path: Path, expected: str) -> str:
    data = path.read_bytes()
    if hashlib.sha256(data).hexdigest() != expected:
        raise ValueError(f"Unexpected ContextForge source: {path.name}")
    return data.decode()


def generate(root: Path) -> None:
    chat = checked(root / "chat.src", CHAT)
    api = checked(root / "api.src", API)
    tree = ast.parse(chat)
    lines = chat.splitlines(keepends=True)
    groups = [n for n in tree.body if isinstance(n, ast.Try) and n.lineno < 90]
    names = {
        node.id
        for group in groups
        for node in ast.walk(group)
        if isinstance(node, ast.Name) and isinstance(node.ctx, ast.Store)
    }
    start, end = groups[0].lineno - 1, groups[-1].end_lineno
    deps = "".join(lines[start:end])
    # Ordinary module import gives concurrent first users Python's import lock.
    # Load off-loop for async entry points. Keep all original ImportError branches.
    for node in sorted(
        (n for n in ast.walk(tree) if isinstance(n, ast.FunctionDef | ast.AsyncFunctionDef)),
        key=lambda n: n.lineno,
        reverse=True,
    ):
        used = names.intersection(
            n.id
            for stmt in node.body
            for n in ast.walk(stmt)
            if isinstance(n, ast.Name) and isinstance(n.ctx, ast.Load)
        )
        if not used:
            continue
        first = node.body[1 if ast.get_docstring(node) is not None else 0]
        indent = " " * first.col_offset
        prefix = ""
        if isinstance(node, ast.AsyncFunctionDef):
            prefix = f"{indent}await _hub_prepare_chat()\n"
        lines.insert(
            first.lineno - 1,
            prefix + indent + "from ._hub_chat_deps import " + ", ".join(sorted(used)) + "\n",
        )
    lines[start:end] = [
        f"""
import asyncio as _hub_asyncio
import importlib as _hub_importlib
import sys as _hub_sys

def __getattr__(name):
    if name in {tuple(sorted(names))!r}:
        return getattr(_hub_importlib.import_module("._hub_chat_deps", __package__), name)
    raise AttributeError(name)

async def _hub_prepare_chat():
    if __package__ + "._hub_chat_deps" not in _hub_sys.modules:
        await _hub_asyncio.to_thread(_hub_importlib.import_module, "._hub_chat_deps", __package__)
"""
    ]
    chat = "".join(lines)
    for fn in ast.walk(tree):
        if isinstance(fn, ast.FunctionDef | ast.AsyncFunctionDef) and fn.returns:
            if any(isinstance(n, ast.Name) and n.id in names for n in ast.walk(fn.returns)):
                annotation = ast.unparse(fn.returns)
                chat = chat.replace(f" -> {annotation}:", f" -> '{annotation}':")
    # Keep the existing dependency on both route groups, including the original
    # Request type and the entire upstream CSRF implementation.
    api = api.replace(
        "from fastapi import APIRouter, Depends", "from fastapi import APIRouter, Depends, Request"
    )
    api = api.replace(
        "            from mcpgateway.admin import enforce_admin_csrf"
        "  # pylint: disable=import-outside-toplevel",
        """
            async def enforce_admin_csrf(request: Request) -> None:
                import asyncio
                import importlib
                admin = await asyncio.to_thread(importlib.import_module, "mcpgateway.admin")
                await admin.enforce_admin_csrf(request)
""",
    )
    if api.count("await admin.enforce_admin_csrf(request)") != 1:
        raise ValueError("Unexpected admin dependency")
    for filename, code in (("chat.py", chat), ("api.py", api), ("_hub_chat_deps.py", deps)):
        compile(code, filename, "exec")
        (root / filename).write_bytes(code.encode())


if __name__ == "__main__":
    generate(Path(sys.argv[1]))
