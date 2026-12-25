"""Apply source-checked optimizations in an isolated ContextForge image build."""

import ctypes
import shutil
import tempfile
from pathlib import Path

from contextforge_inventory_columns import generate as inventory
from contextforge_lazy_providers import generate as providers


def install(package: Path) -> None:
    service = package / "services"
    originals = {
        "chat": service / "mcp_client_chat_service.py",
        "api": package / "api/v1/__init__.py",
        "server": service / "server_service.py",
        "tool": service / "tool_service.py",
    }
    with tempfile.TemporaryDirectory() as directory:
        root = Path(directory)
        for key, path in originals.items():
            shutil.copyfile(path, root / f"{key}.src")
        providers(root)
        inventory(root)
        extra = service / "_hub_chat_deps.py"
        if extra.exists():
            raise FileExistsError(extra)
        for key, path in {**originals, "_hub_chat_deps": extra}.items():
            shutil.copyfile(root / f"{key}.py", path)
            path.chmod(0o444)
            for cached in (path.parent / "__pycache__").glob(f"{path.stem}.*.pyc"):
                cached.unlink()


if __name__ == "__main__":
    _ = ctypes.CDLL("/usr/lib64/libpq.so.5").PQconnectdbParams
    install(Path("/app/mcpgateway"))
