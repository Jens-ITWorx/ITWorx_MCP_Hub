"""Client profiles, onboarding and the stdio bridge."""

from __future__ import annotations

from importlib import import_module
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from .bridge import StdioBridge
    from .matrix import FakeVirtualServer, MatrixResult, run_matrix
    from .models import (
        BootstrapHandle,
        ClientConfig,
        ClientKind,
        ClientRecord,
        ClientRegistry,
        ClientStatus,
        generate_config,
    )

# Loaded on first use: every start of the stdio bridge imports this package, and
# only the onboarding side needs pydantic. MCP clients give up on a slow start.
_MODULES = {
    "StdioBridge": "bridge",
    "FakeVirtualServer": "matrix",
    "MatrixResult": "matrix",
    "run_matrix": "matrix",
    "BootstrapHandle": "models",
    "ClientConfig": "models",
    "ClientKind": "models",
    "ClientRecord": "models",
    "ClientRegistry": "models",
    "ClientStatus": "models",
    "generate_config": "models",
}

__all__ = [
    "BootstrapHandle",
    "ClientConfig",
    "ClientKind",
    "ClientRecord",
    "ClientRegistry",
    "ClientStatus",
    "FakeVirtualServer",
    "MatrixResult",
    "StdioBridge",
    "generate_config",
    "run_matrix",
]


def __getattr__(name: str) -> Any:
    module = _MODULES.get(name)
    if module is None:
        raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
    value = getattr(import_module(f".{module}", __name__), name)
    globals()[name] = value
    return value
