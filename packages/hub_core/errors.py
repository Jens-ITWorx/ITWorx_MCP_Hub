"""Domain errors shared by persistence and application services."""


class DomainError(ValueError):
    """Base class for expected domain validation failures."""


class InvalidTransition(DomainError):
    """Raised when a state machine transition is not permitted."""


class MissingProjectScope(DomainError):
    """Raised when a project-owned repository is created without a project scope."""


class ConcurrentUpdateError(DomainError):
    """Raised when an optimistic version check detects a stale write."""


class AuditMutationError(DomainError):
    """Raised when ordinary application code attempts to mutate an audit event."""
