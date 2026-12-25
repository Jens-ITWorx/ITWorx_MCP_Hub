from __future__ import annotations

import hashlib
import hmac
import json
import logging
import os
import re
import sys
import time
import traceback
from collections.abc import Mapping, Sequence
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from urllib.parse import quote_plus
from uuid import NAMESPACE_URL, UUID, uuid5

from packages.connector_kit import ConnectorContext
from packages.hub_observability import sanitize_fields
from packages.hub_runtime import read_secret_file

ENVIRONMENTS = frozenset({"dev", "test", "staging", "prod"})
PROJECT_SLUG = re.compile(r"^[a-z0-9][a-z0-9-]{0,62}$")
IDENTITY_ASSERTION = re.compile(r"^v1:([0-9]{10}):([0-9a-f]{64})$")
TRACE_ID = re.compile(r"^[A-Za-z0-9._:-]{1,128}$")


def deterministic_id(kind: str, value: str) -> UUID:
    return uuid5(NAMESPACE_URL, f"https://hub.example.com/{kind}/{value}")


def load_connector_identity_key() -> bytes:
    path = Path(
        os.environ.get("CONNECTOR_IDENTITY_KEY_FILE", "/run/secrets/connector_identity_signing_key")
    )
    key = read_secret_file(path).encode("utf-8")
    if len(key) < 32:
        raise ValueError("connector identity signing key must contain at least 32 bytes")
    return key


def identity_assertion(
    key: bytes,
    *,
    project: str,
    environment: str,
    client_id: str,
    trace_id: str,
    now: int | None = None,
) -> str:
    timestamp = int(time.time()) if now is None else now
    message = f"v1\n{timestamp}\n{project}\n{environment}\n{client_id}\n{trace_id}".encode()
    signature = hmac.new(key, message, hashlib.sha256).hexdigest()
    return f"v1:{timestamp}:{signature}"


def connector_context(
    headers: Mapping[str, str],
    projects: set[str],
    *,
    signing_key: bytes,
    now: int | None = None,
) -> ConnectorContext:
    project = headers.get("x-itworx-project", "").strip().lower()
    environment = headers.get("x-itworx-environment", "").strip().lower()
    client_id = headers.get("x-itworx-client-id", "").strip().lower()
    trace_id = headers.get("x-itworx-trace-id", "").strip()
    if project not in projects or not PROJECT_SLUG.fullmatch(project):
        raise PermissionError("connector project context is not registered")
    if environment not in ENVIRONMENTS:
        raise PermissionError("connector environment context is not registered")
    try:
        UUID(client_id)
    except ValueError as exc:
        raise PermissionError("connector client context is invalid") from exc
    assertion = headers.get("x-itworx-identity-assertion", "").strip().lower()
    match = IDENTITY_ASSERTION.fullmatch(assertion)
    reference = int(time.time()) if now is None else now
    if match is None or abs(reference - int(match.group(1))) > 60:
        raise PermissionError("connector identity assertion is invalid or expired")
    expected = identity_assertion(
        signing_key,
        project=project,
        environment=environment,
        client_id=client_id,
        trace_id=trace_id,
        now=int(match.group(1)),
    )
    if not hmac.compare_digest(assertion, expected):
        raise PermissionError("connector identity assertion is invalid or expired")
    return ConnectorContext(
        workspace_id=deterministic_id("workspace", "itworx"),
        project_id=deterministic_id("project", project),
        project_slug=project,
        environment=environment,
        client_id=UUID(client_id),
        # The trace id is already covered by the identity assertion above, so it is
        # authenticated Hub input; the pattern check only keeps it a safe header value.
        correlation_id=trace_id if TRACE_ID.fullmatch(trace_id) else None,
    )


def request_headers(context: Any) -> Mapping[str, str]:
    request = context.request_context.request
    headers = getattr(request, "headers", None)
    if headers is None:
        raise PermissionError("connector transport context is unavailable")
    return {str(key).lower(): str(value) for key, value in headers.items()}


# Only the Hub's own loggers write INFO: httpx, for one, logs every request URL there.
_OWN_LOGGERS = ("services", "packages", "scripts", "itworx_mcp_hub")
_STANDARD_FIELDS = frozenset(vars(logging.makeLogRecord({}))) | {"message", "asctime", "taskName"}


class _JsonLines(logging.Formatter):
    """One JSON object per record, with the telemetry redaction applied to its fields.

    An exception is reduced to its type and location: its text can quote a request, a
    response or a credential.
    """

    def format(self, record: logging.LogRecord) -> str:
        line: dict[str, Any] = {
            "timestamp": datetime.fromtimestamp(record.created, UTC).isoformat(),
            "level": record.levelname.lower(),
            "logger": record.name,
            "message": record.getMessage(),
        }
        fields = {key: value for key, value in vars(record).items() if key not in _STANDARD_FIELDS}
        if fields:
            line["fields"] = sanitize_fields(fields)
        if record.exc_info and record.exc_info[0] is not None:
            line["exception"] = {
                "type": record.exc_info[0].__name__,
                "at": [
                    f"{Path(frame.filename).name}:{frame.lineno} {frame.name}"
                    for frame in traceback.extract_tb(record.exc_info[2])[-5:]
                ],
            }
        return json.dumps(line, separators=(",", ":"), default=str)


def configure_logging() -> None:
    """Make the Hub's log lines visible: without a handler Python drops everything below WARNING.

    Written to stderr, because some processes speak a protocol on stdout. Repeating the
    call changes nothing, and a handler that is already installed stays the only one.
    """
    root = logging.getLogger()
    if not root.handlers:
        handler = logging.StreamHandler(sys.stderr)
        handler.setFormatter(_JsonLines())
        root.addHandler(handler)
    for name in _OWN_LOGGERS:
        logging.getLogger(name).setLevel(logging.INFO)


def run_asgi(application: Any, *, extra: Sequence[tuple[Any, int]] = ()) -> None:
    """Serve ``application`` on PORT and each ``extra`` app on its own port, in one process."""
    import asyncio

    import uvicorn

    configure_logging()

    def config(app: Any, port: int) -> uvicorn.Config:
        return uvicorn.Config(
            app,
            host="0.0.0.0",  # noqa: S104 - container network binding is intentional.
            port=port,
            access_log=False,
            proxy_headers=False,
            server_header=False,
        )

    port = int(os.environ.get("PORT", "8080"))
    if not extra:
        # Unchanged single-listener path of every other service.
        uvicorn.run(
            application,
            host="0.0.0.0",  # noqa: S104 - container network binding is intentional.
            port=port,
            access_log=False,
            proxy_headers=False,
            server_header=False,
        )
        return
    servers = [
        uvicorn.Server(config(app, app_port)) for app, app_port in ((application, port), *extra)
    ]

    async def serve_all() -> None:
        tasks = [asyncio.ensure_future(server.serve()) for server in servers]
        await asyncio.wait(tasks, return_when=asyncio.FIRST_COMPLETED)
        # One listener stopping stops the process: the container restarts it whole.
        for server in servers:
            server.should_exit = True
        await asyncio.gather(*tasks, return_exceptions=True)

    asyncio.run(serve_all())


def load_json_environment(name: str, expected: type[list[Any]] | type[dict[str, Any]]) -> Any:
    raw = os.environ.get(name, "")
    try:
        value = json.loads(raw)
    except (TypeError, ValueError) as exc:
        raise ValueError(f"{name} is invalid") from exc
    if not isinstance(value, expected):
        raise ValueError(f"{name} has an invalid shape")
    return value


def read_regular_json(path: Path) -> dict[str, Any]:
    if not path.is_file() or path.is_symlink():
        raise ValueError("registered configuration file is unavailable")
    value = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(value, dict):
        raise ValueError("registered configuration file is invalid")
    return value


def hub_database_url() -> str:
    password = read_secret_file(
        Path(os.environ.get("HUB_DATABASE_PASSWORD_FILE", "/run/secrets/hub_database_password"))
    )
    host = os.environ.get("HUB_DATABASE_HOST", "postgres")
    database = os.environ.get("HUB_DATABASE_NAME", "itworx_mcp_hub")
    user = os.environ.get("HUB_DATABASE_USER", "itworx_mcp_hub")
    return f"postgresql+psycopg://{quote_plus(user)}:{quote_plus(password)}@{host}:5432/{database}"
