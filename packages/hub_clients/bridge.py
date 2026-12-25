"""Minimal JSON-lines stdio bridge; tokens are read only for the call and never emitted."""

from __future__ import annotations

import json
import os
from collections.abc import Callable, Iterable, Iterator, Mapping
from typing import Any, Protocol


class BridgeTransport(Protocol):
    def send(
        self, request: Mapping[str, Any], *, token: str, endpoint: str
    ) -> Mapping[str, Any] | None: ...


class StdioBridge:
    """Translate bounded JSON-lines messages to remote MCP without shell or token output."""

    ALLOWED_METHODS = frozenset(
        {
            "initialize",
            "notifications/initialized",
            "ping",
            "tools/list",
            "tools/call",
            "resources/list",
            "resources/templates/list",
            "resources/read",
            "prompts/list",
            "prompts/get",
        }
    )

    def __init__(self, *, endpoint: str, token_env: str | None = None) -> None:
        if not endpoint.startswith("https://"):
            raise ValueError("stdio bridge endpoints must use HTTPS")
        self.endpoint = endpoint
        self.token_env = token_env or "ITWORX_MCP_ACCESS_TOKEN"

    def forward(
        self,
        lines: Iterable[str],
        transport: BridgeTransport,
        *,
        environ: Mapping[str, str] | None = None,
        token_provider: Callable[[], str] | None = None,
    ) -> Iterator[str]:
        values = environ if environ is not None else os.environ
        static_token = values.get(self.token_env)
        for raw in lines:
            if not raw.strip():
                continue
            if len(raw.encode("utf-8")) > 4 * 1024 * 1024:
                yield _error("request_too_large", None)
                continue
            try:
                request = json.loads(raw)
            except json.JSONDecodeError:
                yield _error("invalid_json", None)
                continue
            if not isinstance(request, dict):
                yield _error("invalid_request", None)
                continue
            yield from self._answer(request, transport, static_token, token_provider)
        del static_token

    def _answer(
        self,
        request: dict[str, Any],
        transport: BridgeTransport,
        static_token: str | None,
        token_provider: Callable[[], str] | None,
    ) -> Iterator[str]:
        # A notification has no id and never gets an answer, not even an error.
        notification = "id" not in request
        request_id = request.get("id")
        code: str | None = None
        if request.get("method") not in self.ALLOWED_METHODS:
            code = "unsupported_method"
        else:
            try:
                token = token_provider() if token_provider is not None else static_token
                if not token:
                    code = "authentication_required"
                else:
                    result = transport.send(request, token=token, endpoint=self.endpoint)
                    if result is not None:
                        yield json.dumps(dict(result), separators=(",", ":"))
            except Exception:
                code = "upstream_unavailable"
        if code is not None and not notification:
            yield _error(code, request_id)


# JSON-RPC codes; the stable name travels in ``data.code``.
_JSONRPC_CODES = {
    "invalid_json": -32700,
    "invalid_request": -32600,
    "request_too_large": -32600,
    "unsupported_method": -32601,
    "authentication_required": -32001,
    "upstream_unavailable": -32002,
}
_MESSAGES = {
    "invalid_json": "The request is not valid JSON.",
    "invalid_request": "The request is not a JSON-RPC object.",
    "request_too_large": "The request is larger than 4 MiB.",
    "unsupported_method": "The bridge does not forward this method.",
    "authentication_required": "The bridge has no access token.",
    "upstream_unavailable": "The Hub could not be reached or refused the request.",
}


def _error(code: str, request_id: Any) -> str:
    """A JSON-RPC error the client can match to its request."""
    return json.dumps(
        {
            "jsonrpc": "2.0",
            "id": request_id,
            "error": {
                "code": _JSONRPC_CODES[code],
                "message": _MESSAGES[code],
                "data": {"code": code},
            },
        },
        separators=(",", ":"),
    )
