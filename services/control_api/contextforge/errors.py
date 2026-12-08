"""Stable, sanitized gateway adapter errors."""

from __future__ import annotations


class ContextForgeError(Exception):
    """An adapter error safe for logs and public service error mapping."""

    def __init__(
        self,
        code: str,
        message: str,
        *,
        status_code: int | None = None,
        retryable: bool = False,
    ) -> None:
        super().__init__(message)
        self.code = code
        self.status_code = status_code
        self.retryable = retryable

    @classmethod
    def from_status(cls, status_code: int) -> ContextForgeError:
        mappings = {
            401: ("gateway_unauthorized", "Gateway authorization failed.", False),
            403: ("gateway_forbidden", "Gateway authorization was denied.", False),
            404: ("gateway_not_found", "Gateway resource was not found.", False),
            400: ("gateway_invalid_request", "Gateway request was invalid.", False),
            422: ("gateway_invalid_request", "Gateway request was invalid.", False),
            409: ("gateway_conflict", "Gateway resource conflicts with existing state.", False),
            429: ("gateway_rate_limited", "Gateway rate limit reached.", True),
        }
        code, message, retryable = mappings.get(
            status_code,
            (
                "gateway_unavailable" if status_code >= 500 else "gateway_request_failed",
                "Gateway request failed.",
                status_code >= 500,
            ),
        )
        return cls(code, message, status_code=status_code, retryable=retryable)
