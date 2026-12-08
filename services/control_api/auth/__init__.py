"""OIDC identity, browser BFF, and machine-principal boundaries."""

from .bff import BFFService
from .config import OIDCSettings
from .machine import (
    MachineClientBinding,
    MachinePrincipalAuthenticator,
    PrincipalMapper,
    RevocationCache,
)
from .models import AuthenticatedPrincipal, ManagementRole, PrincipalKind, SessionMetadata
from .provider import OIDCProviderClient
from .router import build_auth_router

__all__ = [
    "AuthenticatedPrincipal",
    "BFFService",
    "MachineClientBinding",
    "MachinePrincipalAuthenticator",
    "PrincipalMapper",
    "ManagementRole",
    "OIDCProviderClient",
    "OIDCSettings",
    "PrincipalKind",
    "RevocationCache",
    "build_auth_router",
    "SessionMetadata",
]
