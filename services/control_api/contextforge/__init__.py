"""Replaceable ContextForge gateway adapter boundary."""

from .client import ContextForgeClient
from .errors import ContextForgeError
from .fake import FakeContextForge
from .models import (
    ContextForgeSettings,
    GatewayCapabilities,
    GatewayDesiredState,
    GatewayPrompt,
    GatewaySnapshot,
    GatewayTestResult,
    GatewayTool,
    SanitizedGatewayInventory,
    VirtualServerDesiredState,
    VirtualServerHandle,
)

__all__ = [
    "ContextForgeClient",
    "ContextForgeError",
    "ContextForgeSettings",
    "FakeContextForge",
    "GatewayCapabilities",
    "GatewayDesiredState",
    "GatewayPrompt",
    "GatewaySnapshot",
    "GatewayTestResult",
    "GatewayTool",
    "SanitizedGatewayInventory",
    "VirtualServerDesiredState",
    "VirtualServerHandle",
]
