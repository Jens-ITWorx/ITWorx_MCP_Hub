"""Authenticated, registration-scoped, GET-only Docker read broker."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import re
import shutil
import socket
import time
from collections.abc import Iterable, Iterator, Mapping, Sequence
from dataclasses import dataclass, replace
from http.server import BaseHTTPRequestHandler
from pathlib import Path
from threading import Lock
from typing import Any, Protocol, cast
from urllib.parse import parse_qs, quote, urlparse

_MAX_ENGINE_RESPONSE_BYTES = 4 * 1024 * 1024


class BrokerError(RuntimeError):
    def __init__(self, code: str, message: str, status: int = 400) -> None:
        self.code = code
        self.status = status
        super().__init__(message)


class EngineNotFoundError(BrokerError):
    """Docker does not know the requested object (any more)."""

    def __init__(self) -> None:
        super().__init__("BROKER_ENGINE_ERROR", "Docker read request failed", 502)


@dataclass(frozen=True)
class Registration:
    """One container a project may read, named by its Compose project and service.

    ``container_id`` is the container that carried those labels when it was last
    looked up, or None when there was none. Every request looks it up again: a
    recreated container has a new id.
    """

    project: str
    environment: str
    registered_id: str
    container_id: str | None
    compose_project: str
    service: str
    allowed_reads: frozenset[str]

    def __post_init__(self) -> None:
        if not re.fullmatch(r"[a-z0-9][a-z0-9-]{0,62}", self.project) or not re.fullmatch(
            r"[a-z0-9][a-z0-9-]{0,31}", self.environment
        ):
            raise ValueError("registration scope is invalid")
        if not re.fullmatch(r"[a-z0-9][a-z0-9-]{0,127}", self.registered_id):
            raise ValueError("registered container id is invalid")
        if self.container_id is not None and not re.fullmatch(
            r"[A-Za-z0-9][A-Za-z0-9_.-]{0,255}", self.container_id
        ):
            raise ValueError("Docker container id is invalid")
        if not self.allowed_reads <= {"inspect", "health", "logs"}:
            raise ValueError("registration contains an unsupported read capability")


class RegistrationStore:
    """Registration is the authorization boundary; names and labels are never enough."""

    def __init__(self, registrations: Sequence[Registration] = ()) -> None:
        self._by_scope: dict[tuple[str, str, str], Registration] = {}
        for registration in registrations:
            key = (registration.project, registration.environment, registration.registered_id)
            if key in self._by_scope:
                raise ValueError("duplicate container registration")
            self._by_scope[key] = registration

    def list(self, project: str, environment: str) -> list[Registration]:
        return sorted(
            (
                item
                for (item_project, item_environment, _), item in self._by_scope.items()
                if item_project == project and item_environment == environment
            ),
            key=lambda item: item.registered_id,
        )

    def resolve(
        self, project: str, environment: str, registered_id: str, operation: str
    ) -> Registration:
        item = self._by_scope.get((project, environment, registered_id))
        if item is None or operation not in item.allowed_reads:
            raise BrokerError(
                "BROKER_CONTAINER_NOT_REGISTERED",
                "container is not registered for this project",
                403,
            )
        return item


class DockerBackend(Protocol):
    def host(self) -> Mapping[str, Any]: ...
    def storage(self) -> Sequence[Mapping[str, Any]]: ...
    def containers(self, state: str | None = None) -> Sequence[Mapping[str, Any]]: ...
    def inspect(self, container_id: str) -> Mapping[str, Any]: ...
    def health(self, container_id: str) -> Mapping[str, Any]: ...
    def logs(self, container_id: str, *, tail: int, since_seconds: int | None) -> Sequence[str]: ...
    def networks(self) -> Sequence[Mapping[str, Any]]: ...


def _compose_labels(container: Mapping[str, Any]) -> Mapping[str, Any]:
    labels = container.get("Labels")
    if not isinstance(labels, Mapping):
        config = container.get("Config")
        labels = config.get("Labels") if isinstance(config, Mapping) else None
    return labels if isinstance(labels, Mapping) else {}


def find_container_id(
    containers: Sequence[Mapping[str, Any]], compose_project: str, service: str
) -> str | None:
    """The id of the one container with these Compose labels, or None when it is absent.

    Two of them are refused: a container that merely copies the labels must not
    be able to take the place of the registered one.
    """
    matches = []
    for container in containers:
        labels = _compose_labels(container) if isinstance(container, Mapping) else {}
        if (
            labels.get("com.docker.compose.project") == compose_project
            and labels.get("com.docker.compose.service") == service
        ):
            matches.append(str(container.get("Id", "")))
    if len(matches) > 1 or (matches and not matches[0]):
        raise BrokerError(
            "BROKER_TARGET_AMBIGUOUS", "more than one container matches the registration", 409
        )
    return matches[0] if matches else None


class FakeDockerBackend:
    """Deterministic backend used by unit and contract tests."""

    def __init__(self) -> None:
        self.calls: list[str] = []
        self._containers: dict[str, dict[str, Any]] = {
            "container-web-001": {
                "Id": "container-web-001",
                "Name": "/ludarium-web",
                "Config": {
                    "Image": "ghcr.io/example/web:1.2.3",
                    "Env": ["TOKEN=secret-value"],
                    "Labels": {
                        "com.docker.compose.project": "ludarium",
                        "com.docker.compose.service": "web",
                        "com.example.owner": "itworx",
                    },
                },
                "State": {
                    "Status": "running",
                    "Running": True,
                    "StartedAt": "2026-08-01T10:00:00Z",
                    "Health": {
                        "Status": "healthy",
                        "FailingStreak": 0,
                        "Log": [
                            {
                                "Start": "2026-08-01T10:01:00Z",
                                "End": "2026-08-01T10:01:01Z",
                                "ExitCode": 0,
                                "Output": "ok token=probe-secret",
                            }
                        ],
                    },
                },
                "Image": "sha256:" + "1" * 64,
                "RestartCount": 2,
                "NetworkSettings": {
                    "Ports": {"8080/tcp": [{"HostPort": "18080", "HostIp": "127.0.0.1"}]},
                    "Networks": {"hub-connectors": {"Aliases": ["web"]}},
                },
            }
        }
        self._logs = {
            "container-web-001": [
                "INFO started",
                "Authorization: Bearer super-secret-token",
                "\x1b[31mready\x1b[0m",
            ]
        }

    def host(self) -> Mapping[str, Any]:
        self.calls.append("host")
        return {
            "hostname": "unraid-test",
            "uptimeSeconds": 3600,
            "cpuPercent": 12.5,
            "memoryUsedBytes": 100,
            "memoryTotalBytes": 1000,
            "dockerVersion": "27.0.0",
        }

    def storage(self) -> Sequence[Mapping[str, Any]]:
        self.calls.append("storage")
        return [{"name": "appdata", "driver": "local", "usageBytes": 1024, "capacityBytes": 4096}]

    def containers(self, state: str | None = None) -> Sequence[Mapping[str, Any]]:
        self.calls.append("containers")
        values = list(self._containers.values())
        return [
            item for item in values if state is None or item.get("State", {}).get("Status") == state
        ]

    def inspect(self, container_id: str) -> Mapping[str, Any]:
        self.calls.append("inspect")
        if container_id not in self._containers:
            raise BrokerError(
                "BROKER_TARGET_NOT_FOUND", "registered container no longer exists", 404
            )
        return self._containers[container_id]

    def health(self, container_id: str) -> Mapping[str, Any]:
        self.calls.append("health")
        item = self.inspect(container_id)
        state = item.get("State", {})
        health = state.get("Health", {}) if isinstance(state, Mapping) else {}
        return {
            "status": health.get("Status", "unknown"),
            "running": bool(state.get("Running", False)),
            "restartCount": int(item.get("RestartCount", 0)),
            "failingStreak": health.get("FailingStreak"),
            "log": health.get("Log") or [],
        }

    def logs(self, container_id: str, *, tail: int, since_seconds: int | None) -> Sequence[str]:
        self.calls.append("logs")
        if container_id not in self._logs:
            raise BrokerError(
                "BROKER_TARGET_NOT_FOUND", "registered container logs unavailable", 404
            )
        return self._logs[container_id][-tail:]

    def networks(self) -> Sequence[Mapping[str, Any]]:
        self.calls.append("networks")
        return [{"Name": "hub-connectors", "Id": "network-1", "Driver": "bridge", "Scope": "local"}]


class DockerEngineBackend:
    """Structured, allowlisted Docker Engine calls over the broker-only Unix socket."""

    def __init__(
        self,
        socket_path: str = "/var/run/docker.sock",
        *,
        timeout: float = 10.0,
        proc_root: Path = Path("/proc"),
    ) -> None:
        self.socket_path = socket_path
        self.timeout = timeout
        self.proc_root = proc_root

    def _request(self, path: str) -> bytes:
        if not path.startswith(
            ("/version", "/info", "/containers/json", "/containers/", "/networks")
        ):
            raise BrokerError("BROKER_ROUTE_DENIED", "Docker route is not allowlisted", 403)
        request = f"GET {path} HTTP/1.1\r\nHost: docker\r\nConnection: close\r\n\r\n".encode()
        sock = socket.socket(getattr(socket, "AF_UNIX", socket.AF_INET), socket.SOCK_STREAM)
        try:
            sock.settimeout(self.timeout)
            sock.connect(self.socket_path)
            sock.sendall(request)
            chunks: list[bytes] = []
            total = 0
            while True:
                chunk = sock.recv(65536)
                if not chunk:
                    break
                total += len(chunk)
                if total > _MAX_ENGINE_RESPONSE_BYTES:
                    raise BrokerError(
                        "BROKER_RESPONSE_TOO_LARGE", "Docker response exceeds broker budget", 502
                    )
                chunks.append(chunk)
        except OSError as exc:
            raise BrokerError(
                "BROKER_SOCKET_UNAVAILABLE", "Docker socket is unavailable", 503
            ) from exc
        finally:
            sock.close()
        return _decode_http_response(b"".join(chunks))

    def _get(self, path: str) -> Any:
        try:
            return json.loads(self._request(path).decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise BrokerError(
                "BROKER_INVALID_ENGINE_RESPONSE", "Docker returned invalid JSON", 502
            ) from exc

    def host(self) -> Mapping[str, Any]:
        version = cast(Mapping[str, Any], self._get("/version"))
        info = cast(Mapping[str, Any], self._get("/info"))
        return {
            "hostname": info.get("Name", ""),
            "uptimeSeconds": _host_uptime_seconds(self.proc_root),
            "cpuPercent": None,
            "memoryUsedBytes": _host_memory_used_bytes(self.proc_root),
            "memoryTotalBytes": int(info.get("MemTotal", 0)),
            "dockerVersion": version.get("Version"),
        }

    def storage(self) -> Sequence[Mapping[str, Any]]:
        value = cast(Mapping[str, Any], self._get("/info"))
        return _storage_rows(value)

    def containers(self, state: str | None = None) -> Sequence[Mapping[str, Any]]:
        query = "?all=1"
        if state:
            query += "&filters=" + _json_query({"status": [state]})
        value = self._get("/containers/json" + query)
        if not isinstance(value, list):
            raise BrokerError(
                "BROKER_INVALID_ENGINE_RESPONSE", "Docker inventory is not a list", 502
            )
        return cast(Sequence[Mapping[str, Any]], value)

    def inspect(self, container_id: str) -> Mapping[str, Any]:
        return cast(Mapping[str, Any], self._get(f"/containers/{container_id}/json"))

    def health(self, container_id: str) -> Mapping[str, Any]:
        item = self.inspect(container_id)
        state_value = item.get("State")
        state = state_value if isinstance(state_value, Mapping) else {}
        health_value = state.get("Health")
        health = health_value if isinstance(health_value, Mapping) else {}
        return {
            "status": str(health.get("Status", "unknown")),
            "running": bool(state.get("Running", False)),
            "restartCount": int(item.get("RestartCount", 0)),
            "failingStreak": health.get("FailingStreak"),
            "log": health.get("Log") or [],
        }

    def logs(self, container_id: str, *, tail: int, since_seconds: int | None) -> Sequence[str]:
        query = f"?stdout=1&stderr=1&tail={tail}" + (
            f"&since={max(int(time.time()) - since_seconds, 0)}" if since_seconds else ""
        )
        value = self._request(f"/containers/{container_id}/logs{query}")
        return _decode_docker_log_stream(value)[-tail:]

    def networks(self) -> Sequence[Mapping[str, Any]]:
        value = self._get("/networks")
        return cast(Sequence[Mapping[str, Any]], value if isinstance(value, list) else [])


# The Docker API reports neither value. /proc/uptime and /proc/meminfo are not
# namespaced, so this container reads the host's; None means it could not.


def _host_uptime_seconds(proc_root: Path) -> int | None:
    try:
        return int(float((proc_root / "uptime").read_text(encoding="ascii").split()[0]))
    except (OSError, ValueError, IndexError, OverflowError):
        return None


def _host_memory_used_bytes(proc_root: Path) -> int | None:
    try:
        rows = (proc_root / "meminfo").read_text(encoding="ascii").splitlines()
        kib = {name: int(value.split()[0]) for name, _, value in (r.partition(":") for r in rows)}
        return (kib["MemTotal"] - kib["MemAvailable"]) * 1024
    except (OSError, ValueError, IndexError, KeyError):
        return None


def _count_or_none(value: object) -> int | None:
    """A measured count, never below 0; an unknown one stays None instead of becoming 0."""
    return max(int(cast(int, value)), 0) if value is not None else None


def _storage_item(item: Mapping[str, Any]) -> dict[str, Any]:
    name = str(item.get("name", ""))[:128]
    used = _count_or_none(item.get("usageBytes"))
    total = _count_or_none(item.get("capacityBytes"))
    known = used is not None and total is not None
    return {
        "storageRef": name,
        "label": name,
        "mountClass": "other",
        "totalBytes": total,
        "usedBytes": used,
        "availableBytes": max(cast(int, total) - cast(int, used), 0) if known else None,
        "status": "available" if known else "unknown",
        "name": name,
        "driver": str(item.get("driver", ""))[:64],
        "usageBytes": used,
        "capacityBytes": total,
    }


def _json_query(value: object) -> str:
    return quote(json.dumps(value, separators=(",", ":")), safe="")


def _decode_http_response(raw: bytes) -> bytes:
    header_block, separator, body = raw.partition(b"\r\n\r\n")
    if not separator:
        raise BrokerError("BROKER_INVALID_ENGINE_RESPONSE", "Docker returned invalid HTTP", 502)
    lines = header_block.split(b"\r\n")
    status = lines[0].split(b" ", 2) if lines else []
    if len(status) < 2 or not status[0].startswith(b"HTTP/") or not status[1].isdigit():
        raise BrokerError("BROKER_INVALID_ENGINE_RESPONSE", "Docker returned invalid HTTP", 502)
    status_code = int(status[1])
    headers: dict[bytes, bytes] = {}
    for line in lines[1:]:
        name, marker, value = line.partition(b":")
        if not marker or not name.strip():
            raise BrokerError("BROKER_INVALID_ENGINE_RESPONSE", "Docker returned invalid HTTP", 502)
        headers[name.strip().lower()] = value.strip().lower()
    transfer_encoding = headers.get(b"transfer-encoding")
    if transfer_encoding:
        if transfer_encoding != b"chunked":
            raise BrokerError(
                "BROKER_INVALID_ENGINE_RESPONSE", "Docker returned unsupported encoding", 502
            )
        body = _decode_chunked_body(body)
    elif b"content-length" in headers:
        try:
            expected = int(headers[b"content-length"])
        except ValueError as exc:
            raise BrokerError(
                "BROKER_INVALID_ENGINE_RESPONSE", "Docker returned invalid length", 502
            ) from exc
        if expected < 0 or expected > _MAX_ENGINE_RESPONSE_BYTES or len(body) != expected:
            raise BrokerError(
                "BROKER_INVALID_ENGINE_RESPONSE", "Docker returned invalid length", 502
            )
    if status_code == 404:
        raise EngineNotFoundError
    if not 200 <= status_code < 300:
        raise BrokerError("BROKER_ENGINE_ERROR", "Docker read request failed", 502)
    return body


def _decode_chunked_body(value: bytes) -> bytes:
    position = 0
    decoded = bytearray()
    while True:
        line_end = value.find(b"\r\n", position)
        if line_end < 0:
            raise BrokerError(
                "BROKER_INVALID_ENGINE_RESPONSE", "Docker returned invalid chunks", 502
            )
        size_text = value[position:line_end].split(b";", 1)[0].strip()
        if not re.fullmatch(rb"[0-9A-Fa-f]{1,16}", size_text):
            raise BrokerError(
                "BROKER_INVALID_ENGINE_RESPONSE", "Docker returned invalid chunks", 502
            )
        size = int(size_text, 16)
        position = line_end + 2
        if size == 0:
            trailer = value[position:]
            if trailer != b"\r\n" and not trailer.endswith(b"\r\n\r\n"):
                raise BrokerError(
                    "BROKER_INVALID_ENGINE_RESPONSE", "Docker returned invalid chunks", 502
                )
            return bytes(decoded)
        if size > _MAX_ENGINE_RESPONSE_BYTES - len(decoded):
            raise BrokerError(
                "BROKER_RESPONSE_TOO_LARGE", "Docker response exceeds broker budget", 502
            )
        chunk_end = position + size
        if chunk_end + 2 > len(value) or value[chunk_end : chunk_end + 2] != b"\r\n":
            raise BrokerError(
                "BROKER_INVALID_ENGINE_RESPONSE", "Docker returned invalid chunks", 502
            )
        decoded.extend(value[position:chunk_end])
        position = chunk_end + 2


def _decode_docker_log_stream(value: bytes) -> list[str]:
    decoded = bytearray()
    position = 0
    multiplexed = len(value) >= 8 and value[0] in (1, 2)
    if not multiplexed:
        decoded.extend(value)
    else:
        while position < len(value):
            if (
                position + 8 > len(value)
                or value[position] not in (1, 2)
                or value[position + 1 : position + 4] != b"\x00\x00\x00"
            ):
                raise BrokerError(
                    "BROKER_INVALID_ENGINE_RESPONSE", "Docker returned invalid log frames", 502
                )
            size = int.from_bytes(value[position + 4 : position + 8], "big")
            position += 8
            if size > _MAX_ENGINE_RESPONSE_BYTES - len(decoded) or position + size > len(value):
                raise BrokerError(
                    "BROKER_INVALID_ENGINE_RESPONSE", "Docker returned invalid log frames", 502
                )
            decoded.extend(value[position : position + size])
            position += size
    return decoded.decode("utf-8", errors="replace").splitlines()


def _storage_rows(value: Mapping[str, Any]) -> list[dict[str, Any]]:
    # This container's own root lives on the file system that holds the Docker root.
    usage: int | None
    capacity: int | None
    try:
        disk = shutil.disk_usage("/")
        usage, capacity = disk.used, disk.total
    except OSError:
        usage = capacity = None
    return [
        {
            "name": "docker-root",
            "driver": str(value.get("Driver", "unknown")),
            "usageBytes": usage,
            "capacityBytes": capacity,
        },
    ]


_ANSI = re.compile(r"\x1b\[[0-?]*[ -/]*[@-~]")
# A key and its value may be quoted, and quoted again inside a JSON string (\").
_QUOTE = r"(?:\\*[\"'])"
_AUTHORIZATION = re.compile(
    rf"(?i)((?:authorization{_QUOTE}?\s*[:=]\s*{_QUOTE}?(?:basic|bearer|digest|negotiate|token)"
    r"|bearer)\s+)[^\s,;\"'\\]+"
)
# scheme://user:password@host. A port is no password, and an unescaped "/" is only
# taken as part of one when no "@" comes before it.
_URL_PASSWORD = re.compile(
    r"""(?i)([a-z][a-z0-9+.-]*://[^\s/?#:@"']*:)"""
    r"""(?!\d{1,5}(?:[/?#,;)\]}"'\s]|$))"""
    r"""(?:[^\s/?#"']+|[^\s"']+?)(?=@)"""
)
# The value is a quoted string, up to its closing quote or the end of the line, or
# a bare word. JSON null and booleans hold no secret.
_SECRET = re.compile(
    rf"(?i)((?:password|passwd|secret|token|api[_-]?key){_QUOTE}?\s*[:=]\s*)"
    r"(?!(?:null|true|false)\b)"
    r"""(?:(?P<nested>\\+["']).*?(?:(?P=nested)|$)"""
    r"""|(?P<double>")(?:\\.|[^"\\])*(?:"|$)"""
    r"""|(?P<single>')[^']*(?:'|$)"""
    r"""|[^\s,;]+)"""
)
_PRIVATE_KEY = re.compile(
    r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?-----END [A-Z0-9 ]*PRIVATE KEY-----", re.S
)
_PRIVATE_KEY_BEGIN = re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----")
_PRIVATE_KEY_END = re.compile(r"-----END [A-Z0-9 ]*PRIVATE KEY-----")
_PRIVATE_KEY_BODY = re.compile(r"\s*(?:[A-Za-z0-9+/=]*|(?:Proc-Type|DEK-Info):.*)\s*")
_CONTROL = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")


def redact_log_line(value: str) -> tuple[str, int]:
    line = _ANSI.sub("", value)
    line = _CONTROL.sub("", line)
    count = 0
    line, private_count = _PRIVATE_KEY.subn("<redacted>", line)
    count += private_count
    for pattern in (_URL_PASSWORD, _AUTHORIZATION, _SECRET):
        line, secret_count = pattern.subn(_redacted, line)
        count += secret_count
    return line.encode("utf-8")[:4096].decode("utf-8", errors="ignore"), count


def _redacted(match: re.Match[str]) -> str:
    """Keep the key and the quotes, so a redacted JSON line is still JSON."""
    quotes = [value for name, value in match.groupdict().items() if value]
    quote_mark = quotes[0] if quotes else ""
    return f"{match.group(1)}{quote_mark}<redacted>{quote_mark}"


def redact_log_lines(values: Iterable[str]) -> Iterator[tuple[str, int]]:
    """redact_log_line per line, plus private keys printed over several lines."""
    inside = False
    for value in values:
        if inside:
            ends = _PRIVATE_KEY_END.search(value) is not None
            if ends or _PRIVATE_KEY_BODY.fullmatch(value):
                inside = not ends
                yield "<redacted>", 0
                continue
            inside = False
        line, count = redact_log_line(value)
        begin = _PRIVATE_KEY_BEGIN.search(line)
        if begin:
            inside = True
            line, count = line[: begin.start()] + "<redacted>", count + 1
        yield line, count


def _port_rows(ports: Mapping[str, Any]) -> list[dict[str, Any]]:
    """One row per published port; an exposed port without a host port has null there."""
    rows: set[tuple[int, str, int | None]] = set()
    for key, bindings in ports.items():
        port, _, protocol = str(key).partition("/")
        if not port.isdecimal() or protocol not in {"tcp", "udp"}:
            continue
        hosts: set[int | None] = {
            int(str(item["HostPort"]))
            for item in (bindings if isinstance(bindings, list) else [])
            if isinstance(item, Mapping) and str(item.get("HostPort", "")).isdecimal()
        }
        # The same port on IPv4 and IPv6 is one row; Docker reports 0 for "not chosen yet".
        rows |= {(int(port), protocol, host) for host in hosts - {0} or {None}}
    return [
        {"containerPort": port, "hostPort": host, "protocol": protocol}
        for port, protocol, host in sorted(rows, key=lambda row: (row[0], row[1], row[2] or 0))
    ][:100]


def _health_checks(log: Any) -> list[dict[str, Any]]:
    """The latest probe results. Their output is application text, so it is redacted."""
    checks = []
    for entry in (log if isinstance(log, list) else [])[-10:]:
        if not isinstance(entry, Mapping):
            continue
        output = str(entry.get("Output", ""))[:4096].splitlines()
        summary = "\n".join(line for line, _ in redact_log_lines(output)).strip()
        checks.append(
            {
                "at": str(entry.get("End") or entry.get("Start") or "")[:64],
                "exitCode": int(entry.get("ExitCode", 0)),
                "summary": summary[:1000],
            }
        )
    return checks


def normalize_container(raw: Mapping[str, Any], registered_id: str) -> dict[str, Any]:
    config_value = raw.get("Config")
    config = config_value if isinstance(config_value, Mapping) else {}
    state_value = raw.get("State")
    state = state_value if isinstance(state_value, Mapping) else {}
    network_value = raw.get("NetworkSettings")
    network_settings = network_value if isinstance(network_value, Mapping) else {}
    labels_value = config.get("Labels")
    labels = labels_value if isinstance(labels_value, Mapping) else {}
    networks_value = network_settings.get("Networks")
    networks = networks_value if isinstance(networks_value, Mapping) else {}
    ports_value = network_settings.get("Ports")
    ports = ports_value if isinstance(ports_value, Mapping) else {}
    safe_labels = {
        key: str(labels[key])[:200]
        for key in ("com.docker.compose.project", "com.docker.compose.service", "com.example.owner")
        if key in labels
    }
    health_value = state.get("Health")
    health = health_value if isinstance(health_value, Mapping) else {}
    safe_ports = {
        str(key)[:64]: [
            {
                "hostIp": str(item.get("HostIp", ""))[:64],
                "hostPort": str(item.get("HostPort", ""))[:16],
            }
            for item in value
            if isinstance(item, Mapping)
        ][:8]
        for key, value in ports.items()
        if isinstance(value, list)
    }
    return {
        "containerRef": registered_id,
        "name": str(raw.get("Name", "")).lstrip("/")[:255],
        "image": str(config.get("Image", ""))[:500],
        "state": str(state.get("Status", "unknown"))[:32],
        "health": str(health.get("Status", "none"))[:32],
        "startedAt": str(state.get("StartedAt", ""))[:64],
        "restartCount": int(raw.get("RestartCount", 0)),
        "ports": safe_ports,
        "networks": sorted(str(name)[:128] for name in networks),
        "labels": safe_labels,
    }


def _tool_container(raw: Mapping[str, Any], registered_id: str) -> dict[str, Any]:
    """A container as the unraid.container.* catalog entries describe it.

    The ServiceMap inventory keeps the plain normalize_container form.
    """
    item = normalize_container(raw, registered_id)
    settings = raw.get("NetworkSettings")
    ports = settings.get("Ports") if isinstance(settings, Mapping) else None
    return {
        **item,
        "service": item["labels"].get("com.docker.compose.service", ""),
        "imageDigest": str(raw["Image"])[:200] if raw.get("Image") else None,
        "startedAt": item["startedAt"] or None,
        "ports": _port_rows(ports if isinstance(ports, Mapping) else {}),
        "networks": item["networks"][:50],
    }


class ServiceTokenVerifier:
    """Verify short-lived HMAC service tokens without exposing their values."""

    def __init__(self, secret: str, audience: str = "docker-read-broker") -> None:
        self._secret = secret.encode()
        self.audience = audience

    def verify(self, token: str) -> tuple[str, str]:
        try:
            encoded_payload, encoded_signature = token.split(".", 1)
            expected = hmac.new(self._secret, encoded_payload.encode(), hashlib.sha256).digest()
            if not hmac.compare_digest(_b64decode(encoded_signature), expected):
                raise ValueError
            payload = json.loads(_b64decode(encoded_payload).decode())
            if payload.get("aud") != self.audience or int(payload.get("exp", 0)) < int(time.time()):
                raise ValueError
            project, environment = str(payload["project"]), str(payload["environment"])
            if not re.fullmatch(r"[a-z0-9][a-z0-9-]{0,62}", project) or not re.fullmatch(
                r"[a-z0-9][a-z0-9-]{0,31}", environment
            ):
                raise ValueError
            return project, environment
        except (ValueError, KeyError, TypeError, json.JSONDecodeError) as exc:
            raise BrokerError(
                "BROKER_AUTH_INVALID", "internal service authentication failed", 401
            ) from exc


def _b64decode(value: str) -> bytes:
    return base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))


class BrokerApp:
    def __init__(
        self,
        backend: DockerBackend,
        registrations: RegistrationStore,
        verifier: ServiceTokenVerifier,
    ) -> None:
        self.backend = backend
        self.registrations = registrations
        self.verifier = verifier

    def handle(
        self, method: str, path: str, headers: Mapping[str, str] | None = None
    ) -> tuple[int, dict[str, Any]]:
        if path == "/healthz" and method == "GET":
            return 200, {"status": "ok", "capability": "docker-read-broker"}
        if method != "GET":
            return 405, {"code": "BROKER_METHOD_NOT_ALLOWED", "message": "only GET is supported"}
        headers = headers or {}
        auth = headers.get("authorization", headers.get("Authorization", ""))
        if not auth.startswith("Bearer "):
            return 401, {
                "code": "BROKER_AUTH_REQUIRED",
                "message": "internal service authentication required",
            }
        try:
            project, environment = self.verifier.verify(auth.removeprefix("Bearer "))
            parsed = urlparse(path)
            route = parsed.path.rstrip("/")
            query = parse_qs(parsed.query)
            return 200, self._route(project, environment, route, query)
        except BrokerError as exc:
            return exc.status, {"code": exc.code, "message": str(exc)}

    @staticmethod
    def _assert_registered(raw: Mapping[str, Any], registration: Registration) -> None:
        if str(raw.get("Id", "")) != registration.container_id:
            raise BrokerError(
                "BROKER_REGISTRATION_MISMATCH", "Docker identity does not match registration", 403
            )
        config_value = raw.get("Config")
        config = config_value if isinstance(config_value, Mapping) else {}
        labels_value = config.get("Labels")
        labels = labels_value if isinstance(labels_value, Mapping) else {}
        if (
            labels.get("com.docker.compose.project") != registration.compose_project
            or labels.get("com.docker.compose.service") != registration.service
        ):
            raise BrokerError(
                "BROKER_REGISTRATION_MISMATCH", "Docker labels do not match registration", 403
            )

    def _located(
        self, containers: Sequence[Mapping[str, Any]], registration: Registration
    ) -> Registration:
        """The registration with the id of the container that carries its labels now."""
        container_id = find_container_id(
            containers, registration.compose_project, registration.service
        )
        if container_id is None:
            raise BrokerError(
                "BROKER_TARGET_NOT_FOUND", "registered container does not exist right now", 404
            )
        return replace(registration, container_id=container_id)

    def _registered_containers(
        self, project: str, environment: str, state: str | None = None
    ) -> list[dict[str, Any]]:
        containers = self.backend.containers()
        selected = containers if state is None else self.backend.containers(state)
        selected_ids = {str(item.get("Id", "")) for item in selected if isinstance(item, Mapping)}
        items = []
        for registration in self.registrations.list(project, environment):
            try:
                located = self._located(containers, registration)
            except BrokerError:
                continue  # absent or ambiguous; asking for it by name says which
            if located.container_id not in selected_ids:
                continue
            inspected = self.backend.inspect(str(located.container_id))
            self._assert_registered(inspected, located)
            items.append(_tool_container(inspected, registration.registered_id))
        return items

    def _attached_networks(self, project: str, environment: str) -> list[str]:
        """The network names of this project's registered containers, once per container."""
        return [
            name
            for item in self._registered_containers(project, environment)
            for name in item["networks"]
        ]

    def _route(
        self, project: str, environment: str, route: str, query: Mapping[str, list[str]]
    ) -> dict[str, Any]:
        if route == "/v1/host":
            raw = self.backend.host()
            return {
                "hostname": str(raw.get("hostname", ""))[:255],
                "uptimeSeconds": _count_or_none(raw.get("uptimeSeconds")),
                "cpuPercent": raw.get("cpuPercent"),
                "memoryUsedBytes": _count_or_none(raw.get("memoryUsedBytes")),
                "memoryTotalBytes": max(int(raw.get("memoryTotalBytes", 0)), 0),
                "dockerVersion": str(raw.get("dockerVersion"))[:100]
                if raw.get("dockerVersion") is not None
                else None,
            }
        if route == "/v1/storage":
            return {
                "items": [_storage_item(item) for item in self.backend.storage()],
            }
        if route == "/v1/networks":
            attached = self._attached_networks(project, environment)
            return {
                "items": [
                    self._network(item, attached.count(str(item.get("Name", ""))))
                    for item in self.backend.networks()
                ]
            }
        if route == "/v1/containers":
            state_values = query.get("state")
            state = state_values[0] if state_values else None
            return {"items": self._registered_containers(project, environment, state)}
        match = re.fullmatch(r"/v1/containers/([a-z0-9][a-z0-9-]{0,127})(?:/(health|logs))?", route)
        if not match:
            raise BrokerError("BROKER_ROUTE_DENIED", "broker route is not allowlisted", 404)
        registered_id, suffix = match.groups()
        operation = "inspect" if suffix is None else suffix
        registration = self._located(
            self.backend.containers(),
            self.registrations.resolve(project, environment, registered_id, operation),
        )
        container_id = str(registration.container_id)
        inspected = self.backend.inspect(container_id)
        self._assert_registered(inspected, registration)
        if suffix is None:
            return _tool_container(inspected, registered_id)
        if suffix == "health":
            raw_health = self.backend.health(container_id)
            status = str(raw_health.get("status", "unknown"))[:32]
            return {
                "containerRef": registered_id,
                "state": normalize_container(inspected, registered_id)["state"],
                "health": None if status == "unknown" else status,
                "failingStreak": _count_or_none(raw_health.get("failingStreak")),
                "lastChecks": _health_checks(raw_health.get("log")),
                "status": status,
                "running": bool(raw_health.get("running", False)),
                "restartCount": max(int(raw_health.get("restartCount", 0)), 0),
            }
        try:
            tail = min(max(int((query.get("tail") or ["200"])[0]), 1), 500)
            since_values = query.get("sinceSeconds")
            since = since_values[0] if since_values else None
            since_seconds = int(since) if since is not None else None
        except (TypeError, ValueError) as exc:
            raise BrokerError("BROKER_QUERY_INVALID", "log query is invalid") from exc
        if since_seconds is not None and not 1 <= since_seconds <= 86400:
            raise BrokerError("BROKER_QUERY_INVALID", "sinceSeconds is outside the allowed range")
        contains_values = query.get("contains")
        contains = contains_values[0] if contains_values else None
        lines = []
        redactions = 0
        raw_lines = self.backend.logs(container_id, tail=tail, since_seconds=since_seconds)
        for line, count in redact_log_lines(str(raw_line) for raw_line in raw_lines):
            if contains and contains not in line:
                continue
            lines.append(line)
            redactions += count
        return {
            "containerRef": registered_id,
            "lines": lines[-tail:],
            "truncated": len(lines) > tail,
            "redactionsApplied": redactions,
        }

    @staticmethod
    def _network(raw: Mapping[str, Any], attached: int) -> dict[str, Any]:
        return {
            "name": str(raw.get("Name", ""))[:128],
            "networkRef": str(raw.get("Id", ""))[:128],
            "driver": str(raw.get("Driver", ""))[:64],
            "scope": str(raw.get("Scope", ""))[:32],
            "internal": bool(raw.get("Internal", False)),
            "attachedRegisteredContainers": attached,
        }


SERVICEMAP_INVENTORY_AUDIENCE = "servicemap-inventory"
_SERVICEMAP_LABELS = frozenset(
    {
        "com.docker.compose.project",
        "com.docker.compose.service",
        "com.docker.compose.depends_on",
        "servicemap.application",
        "servicemap.category",
        "servicemap.depends_on",
        "servicemap.enabled",
        "servicemap.group",
        "servicemap.ignore",
        "servicemap.name",
        "servicemap.port",
        "servicemap.probe",
        "servicemap.visible",
    }
)
_SERVICEMAP_CONTAINER_LIMIT = 512
_SERVICEMAP_RESPONSE_LIMIT = 8 * 1024 * 1024


_RELATION_ENV = re.compile(
    r"URL|HOST|ADDRESS|ENDPOINT|DSN|DATABASE|REDIS|POSTGRES|MYSQL|MONGO|BROKER|UPSTREAM|S3|STORAGE",
    re.I,
)
_SECRET_ENV = re.compile(
    r"PASSWORD|PASSWD|SECRET|TOKEN|API[_-]?KEY|PRIVATE[_-]?KEY|CREDENTIAL|AUTHORIZATION|BEARER",
    re.I,
)
_INVENTORY_HOST = re.compile(r"[a-z0-9][a-z0-9_.-]{0,252}")


def _inventory_aliases(containers: Sequence[object]) -> set[str]:
    aliases: set[str] = set()
    for item in containers:
        if not isinstance(item, Mapping):
            continue
        names = item.get("Names")
        labels = item.get("Labels")
        service = (
            labels.get("com.docker.compose.service", "") if isinstance(labels, Mapping) else ""
        )
        for name in (*(names if isinstance(names, list) else []), service):
            if isinstance(name, str):
                alias = name.lstrip("/").casefold()
                if _INVENTORY_HOST.fullmatch(alias):
                    aliases.add(alias)
    return aliases


def _inventory_environment_hosts(env: Sequence[object], aliases: set[str]) -> list[str]:
    hosts = set()
    for entry in env:
        if not isinstance(entry, str):
            continue
        key, separator, value = entry.partition("=")
        if not separator or not value or _SECRET_ENV.search(key) or not _RELATION_ENV.search(key):
            continue
        try:
            parsed = urlparse(value if "://" in value else f"//{value}")
            hostname = parsed.hostname
        except ValueError:
            continue
        if (
            hostname
            and hostname in aliases
            and hostname not in {"localhost", "127.0.0.1", "0.0.0.0"}  # noqa: S104
        ):
            hosts.add(hostname)
    return sorted(hosts)


# A collection may outlast its client. The client's next attempt then waits for
# the running collection, or gets its result while that is still this recent.
_INVENTORY_COLLECT_SECONDS = 12.0
_INVENTORY_WAIT_SECONDS = 4.0
_INVENTORY_REUSE_SECONDS = 10.0


class ServiceMapInventoryApp(BrokerApp):
    """A dedicated ServiceMap identity with a single bounded inventory route."""

    def __init__(self, backend: DockerBackend, verifier: ServiceTokenVerifier) -> None:
        super().__init__(backend, RegistrationStore(), verifier)
        self._inventory_lock = Lock()
        self._inventory: tuple[float, dict[str, Any]] | None = None

    def _route(
        self, project: str, environment: str, route: str, query: Mapping[str, list[str]]
    ) -> dict[str, Any]:
        if (project, environment, route) != ("servicemap", "prod", "/v1/containers") or query:
            raise BrokerError(
                "BROKER_SCOPE_DENIED", "ServiceMap inventory scope does not allow this request", 403
            )
        if not self._inventory_lock.acquire(timeout=_INVENTORY_WAIT_SECONDS):
            raise BrokerError(
                "BROKER_INVENTORY_BUSY", "ServiceMap inventory already being collected", 503
            )
        try:
            started = time.monotonic()
            if self._inventory and started - self._inventory[0] < _INVENTORY_REUSE_SECONDS:
                return self._inventory[1]
            deadline = started + _INVENTORY_COLLECT_SECONDS
            containers = self.backend.containers()
            if not containers:
                raise BrokerError(
                    "BROKER_INVENTORY_EMPTY", "Docker returned no ServiceMap inventory", 503
                )
            if len(containers) > _SERVICEMAP_CONTAINER_LIMIT:
                raise BrokerError(
                    "BROKER_RESPONSE_TOO_LARGE",
                    "ServiceMap inventory exceeds its container budget",
                    502,
                )
            aliases = _inventory_aliases(containers)
            identifiers: set[str] = set()
            items = []
            remaining_bytes = _SERVICEMAP_RESPONSE_LIMIT - len(b'{"items":[]}')
            for container in containers:
                if time.monotonic() >= deadline:
                    raise BrokerError(
                        "BROKER_INVENTORY_TIMEOUT", "ServiceMap inventory collection timed out", 503
                    )
                container_id = container.get("Id") if isinstance(container, Mapping) else None
                if (
                    not isinstance(container_id, str)
                    or not re.fullmatch(r"[0-9a-f]{64}", container_id)
                    or container_id in identifiers
                ):
                    raise BrokerError(
                        "BROKER_INVALID_ENGINE_RESPONSE",
                        "Docker inventory returned an invalid identity",
                        502,
                    )
                identifiers.add(container_id)
                try:
                    raw = self.backend.inspect(container_id)
                except EngineNotFoundError:
                    continue  # removed since the list was read
                if not isinstance(raw, Mapping):
                    raise BrokerError(
                        "BROKER_INVALID_ENGINE_RESPONSE", "Docker inspect is not an object", 502
                    )
                if raw.get("Id") != container_id:
                    raise BrokerError(
                        "BROKER_INVENTORY_CHANGED",
                        "Docker inventory changed during collection",
                        503,
                    )
                item = normalize_container(raw, container_id)
                config = raw.get("Config")
                if not isinstance(config, Mapping):
                    raise BrokerError(
                        "BROKER_INVALID_ENGINE_RESPONSE", "Docker inspect config is invalid", 502
                    )
                labels = config.get("Labels")
                labels = labels if isinstance(labels, Mapping) else {}
                safe_labels = {
                    key: labels[key] for key in sorted(_SERVICEMAP_LABELS & labels.keys())
                }
                if any(
                    not isinstance(value, str) or len(value) > 4096
                    for value in safe_labels.values()
                ):
                    raise BrokerError(
                        "BROKER_INVALID_ENGINE_RESPONSE", "ServiceMap label is invalid", 502
                    )
                item["labels"] = safe_labels
                env = config.get("Env")
                item["environmentHosts"] = (
                    _inventory_environment_hosts(env, aliases) if isinstance(env, list) else []
                )
                item["healthcheckPresent"] = bool(config.get("Healthcheck"))
                network = raw.get("NetworkSettings")
                ports = network.get("Ports") if isinstance(network, Mapping) else None
                if isinstance(ports, Mapping):
                    item["ports"].update(
                        {key: None for key, value in ports.items() if value is None}
                    )
                remaining_bytes -= len(json.dumps(item, separators=(",", ":")).encode()) + 1
                if remaining_bytes < 0:
                    raise BrokerError(
                        "BROKER_RESPONSE_TOO_LARGE",
                        "ServiceMap inventory exceeds its response budget",
                        502,
                    )
                items.append(item)
            if time.monotonic() >= deadline:
                raise BrokerError(
                    "BROKER_INVENTORY_TIMEOUT", "ServiceMap inventory collection timed out", 503
                )
            if not items:
                raise BrokerError(
                    "BROKER_INVENTORY_EMPTY", "Docker returned no ServiceMap inventory", 503
                )
            result = {"items": items}
            self._inventory = (time.monotonic(), result)
            return result
        finally:
            self._inventory_lock.release()


def make_handler(app: BrokerApp) -> type[BaseHTTPRequestHandler]:
    class Handler(BaseHTTPRequestHandler):
        server_version = "ITWorxDockerReadBroker/1.0"

        def do_GET(self) -> None:  # noqa: N802
            self._dispatch("GET")

        def do_POST(self) -> None:  # noqa: N802
            self._dispatch("POST")

        def do_PUT(self) -> None:  # noqa: N802
            self._dispatch("PUT")

        def do_DELETE(self) -> None:  # noqa: N802
            self._dispatch("DELETE")

        def _dispatch(self, method: str) -> None:
            status, body = app.handle(method, self.path, dict(self.headers.items()))
            encoded = json.dumps(body, separators=(",", ":")).encode()
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(encoded)))
            self.end_headers()
            self.wfile.write(encoded)

        def log_message(self, _format: str, *_args: object) -> None:
            return

    return Handler
