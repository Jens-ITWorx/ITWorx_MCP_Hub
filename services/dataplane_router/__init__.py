"""Stable MCP dataplane router package."""

from .models import AliasRecord, ClientBinding, InvocationMetadata, RouterSettings
from .proxy import DataplaneProxy, InMemoryInvocationRecorder, InvocationRecorder
from .registry import AliasRegistry, StaticAliasSource
from .router import build_router

__all__ = [
    "AliasRecord",
    "AliasRegistry",
    "ClientBinding",
    "DataplaneProxy",
    "InMemoryInvocationRecorder",
    "InvocationRecorder",
    "InvocationMetadata",
    "RouterSettings",
    "StaticAliasSource",
    "build_router",
]
