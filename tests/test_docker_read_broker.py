"""WP-100 broker security and bounded-output tests."""

from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from services.docker_read_broker import (
    BrokerApp,
    FakeDockerBackend,
    RegistrationStore,
    ServiceTokenVerifier,
    issue_service_token,
)
from services.docker_read_broker.broker import (
    BrokerError,
    DockerEngineBackend,
    Registration,
    _decode_docker_log_stream,
    _decode_http_response,
    _json_query,
    _storage_rows,
    redact_log_line,
)
from services.docker_read_broker.server import _load_registrations


class SocketUnavailableBackend(FakeDockerBackend):
    def host(self):
        raise BrokerError("BROKER_SOCKET_UNAVAILABLE", "Docker socket is unavailable", 503)


class SpoofedLabelBackend(FakeDockerBackend):
    def inspect(self, container_id: str):
        value = dict(super().inspect(container_id))
        config = dict(value["Config"])
        config["Labels"] = dict(config["Labels"], **{"com.docker.compose.service": "spoofed"})
        value["Config"] = config
        return value


class AmbiguousLabelBackend(FakeDockerBackend):
    def containers(self, state=None):
        first = dict(super().containers(state)[0])
        second = dict(first, Id="container-web-002")
        return [first, second]


def make_app(backend=None) -> tuple[BrokerApp, str]:
    secret = "test-broker-secret"  # noqa: S105
    registration = Registration(
        project="ludarium",
        environment="prod",
        registered_id="ludarium-web",
        container_id="container-web-001",
        compose_project="ludarium",
        service="web",
        allowed_reads=frozenset({"inspect", "health", "logs"}),
    )
    app = BrokerApp(
        backend or FakeDockerBackend(),
        RegistrationStore((registration,)),
        ServiceTokenVerifier(secret),
    )
    token = issue_service_token(secret, "ludarium", "prod")
    return app, token


class DockerReadBrokerTests(unittest.TestCase):
    def test_broker_runtime_import_does_not_require_the_mcp_sdk(self) -> None:
        script = """
import builtins

real_import = builtins.__import__
def without_mcp(name, *args, **kwargs):
    if name == "mcp" or name.startswith("mcp."):
        raise ModuleNotFoundError("mcp is intentionally unavailable")
    return real_import(name, *args, **kwargs)

builtins.__import__ = without_mcp
from services.docker_read_broker import issue_service_token
assert callable(issue_service_token)
"""
        result = subprocess.run(  # noqa: S603 - fixed interpreter and static script
            [sys.executable, "-c", script],
            cwd=Path(__file__).resolve().parents[1],
            check=False,
            capture_output=True,
            text=True,
        )
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_docker_chunked_http_response_is_decoded(self) -> None:
        body = b'[{"Id":"container-web-001"}]'
        response = (
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n"
            + f"{len(body):X}\r\n".encode()
            + body
            + b"\r\n0\r\n\r\n"
        )
        self.assertEqual(_decode_http_response(response), body)

    def test_docker_http_parser_fails_closed_on_invalid_chunk(self) -> None:
        response = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nZZ\r\n{}\r\n0\r\n\r\n"
        with self.assertRaisesRegex(BrokerError, "invalid chunks"):
            _decode_http_response(response)

    def test_docker_http_parser_hides_engine_error_body(self) -> None:
        response = b"HTTP/1.1 500 Error\r\nContent-Length: 20\r\n\r\nsensitive engine msg"
        with self.assertRaisesRegex(BrokerError, "Docker read request failed") as raised:
            _decode_http_response(response)
        self.assertNotIn("sensitive", str(raised.exception))

    def test_docker_multiplexed_logs_are_decoded(self) -> None:
        stdout = b"first line\n"
        stderr = b"second line\n"
        payload = (
            b"\x01\x00\x00\x00"
            + len(stdout).to_bytes(4, "big")
            + stdout
            + b"\x02\x00\x00\x00"
            + len(stderr).to_bytes(4, "big")
            + stderr
        )
        self.assertEqual(_decode_docker_log_stream(payload), ["first line", "second line"])

    def test_docker_log_parser_rejects_invalid_frame_header(self) -> None:
        payload = b"\x01\x01\x00\x00\x00\x00\x00\x01x"
        with self.assertRaisesRegex(BrokerError, "invalid log frames"):
            _decode_docker_log_stream(payload)

    def test_docker_filters_are_url_encoded_json(self) -> None:
        self.assertEqual(
            _json_query({"status": ["running"]}),
            "%7B%22status%22%3A%5B%22running%22%5D%7D",
        )

    def test_host_reports_real_uptime_and_memory_and_null_when_unreadable(self) -> None:
        class Engine(DockerEngineBackend):
            def _get(self, path: str):
                return {"/version": {"Version": "27.0.0"}, "/info": {"Name": "Tower"}}[path]

        def host(proc: Path) -> dict:
            app, token = make_app(Engine(proc_root=proc))
            status, body = app.handle("GET", "/v1/host", {"Authorization": f"Bearer {token}"})
            self.assertEqual(status, 200)
            return body

        with tempfile.TemporaryDirectory() as directory:
            proc = Path(directory)
            unreadable = host(proc)
            self.assertIsNone(unreadable["uptimeSeconds"])
            self.assertIsNone(unreadable["memoryUsedBytes"])

            (proc / "uptime").write_text("86461.57 1012345.10\n", encoding="ascii")
            (proc / "meminfo").write_text(
                "MemTotal:       65536 kB\nMemFree:         1000 kB\nMemAvailable:    16384 kB\n",
                encoding="ascii",
            )
            readable = host(proc)
            self.assertEqual(readable["uptimeSeconds"], 86461)
            self.assertEqual(readable["memoryUsedBytes"], (65536 - 16384) * 1024)

            (proc / "uptime").write_text("soon\n", encoding="ascii")
            (proc / "meminfo").write_text("MemTotal:       65536 kB\n", encoding="ascii")
            garbled = host(proc)
            self.assertIsNone(garbled["uptimeSeconds"])
            self.assertIsNone(garbled["memoryUsedBytes"])

        manifest = json.loads(
            (
                Path(__file__).resolve().parents[1] / "catalog/tools/unraid-host-status.yaml"
            ).read_text(encoding="utf-8")
        )
        properties = manifest["spec"]["outputSchema"]["properties"]
        for name in ("uptimeSeconds", "memoryUsedBytes"):
            self.assertEqual(properties[name]["type"], ["integer", "null"])

    def test_docker_storage_projection_is_bounded_and_structured(self) -> None:
        target = "services.docker_read_broker.broker.shutil.disk_usage"
        with patch(target, return_value=SimpleNamespace(total=500, used=400, free=100)):
            rows = _storage_rows({"Driver": "btrfs", "DockerRootDir": "/secret/host/path"})
        self.assertEqual(
            rows,
            [{"name": "docker-root", "driver": "btrfs", "usageBytes": 400, "capacityBytes": 500}],
        )
        self.assertNotIn("/secret/host/path", repr(rows))

    def test_unmeasured_docker_storage_is_unknown_and_not_zero(self) -> None:
        with patch("services.docker_read_broker.broker.shutil.disk_usage", side_effect=OSError):
            row = _storage_rows({"Driver": "btrfs"})[0]
        self.assertIsNone(row["usageBytes"])
        self.assertIsNone(row["capacityBytes"])

    def test_runtime_registration_resolves_stable_compose_labels(self) -> None:
        document = {
            "schemaVersion": "1.0",
            "defaultDecision": "deny",
            "containers": [
                {
                    "registeredId": "ludarium-web",
                    "project": "ludarium",
                    "environment": "prod",
                    "match": {"composeProject": "ludarium", "service": "web"},
                    "allowedReads": ["inspect", "health", "logs"],
                }
            ],
        }
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "registrations.json"
            path.write_text(json.dumps(document), encoding="utf-8")
            with patch.dict(os.environ, {"BROKER_REGISTRATIONS_FILE": str(path)}):
                store = _load_registrations(FakeDockerBackend())
        registration = store.resolve("ludarium", "prod", "ludarium-web", "inspect")
        self.assertEqual(registration.container_id, "container-web-001")

    def test_runtime_registration_fails_closed_on_ambiguous_labels(self) -> None:
        document = {
            "schemaVersion": "1.0",
            "defaultDecision": "deny",
            "containers": [
                {
                    "registeredId": "ludarium-web",
                    "project": "ludarium",
                    "environment": "prod",
                    "match": {"composeProject": "ludarium", "service": "web"},
                    "allowedReads": ["inspect"],
                }
            ],
        }
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "registrations.json"
            path.write_text(json.dumps(document), encoding="utf-8")
            with patch.dict(os.environ, {"BROKER_REGISTRATIONS_FILE": str(path)}):
                with self.assertRaisesRegex(SystemExit, "registration validation failed"):
                    _load_registrations(AmbiguousLabelBackend())

    def test_a_missing_target_does_not_stop_the_broker_and_is_found_once_it_exists(self) -> None:
        def target(name: str) -> dict:
            return {
                "registeredId": f"ludarium-{name}",
                "project": "ludarium",
                "environment": "prod",
                "match": {"composeProject": "ludarium", "service": name},
                "allowedReads": ["inspect", "health", "logs"],
            }

        document = {"defaultDecision": "deny", "containers": [target("web"), target("api")]}
        backend = FakeDockerBackend()
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "registrations.json"
            path.write_text(json.dumps(document), encoding="utf-8")
            with patch.dict(os.environ, {"BROKER_REGISTRATIONS_FILE": str(path)}):
                store = _load_registrations(backend)
        secret = "test-broker-secret"  # noqa: S105
        app = BrokerApp(backend, store, ServiceTokenVerifier(secret))
        headers = {"Authorization": f"Bearer {issue_service_token(secret, 'ludarium', 'prod')}"}

        def listed() -> list[str]:
            status, body = app.handle("GET", "/v1/containers", headers)
            self.assertEqual(status, 200)
            return [item["containerRef"] for item in body["items"]]

        self.assertEqual(listed(), ["ludarium-web"])
        status, body = app.handle("GET", "/v1/containers/ludarium-api/health", headers)
        self.assertEqual((status, body["code"]), (404, "BROKER_TARGET_NOT_FOUND"))

        web = backend._containers["container-web-001"]
        labels = {**web["Config"]["Labels"], "com.docker.compose.service": "api"}
        backend._containers["container-api-001"] = {
            **web,
            "Id": "container-api-001",
            "Config": {**web["Config"], "Labels": labels},
        }
        self.assertEqual(listed(), ["ludarium-api", "ludarium-web"])
        self.assertEqual(app.handle("GET", "/v1/containers/ludarium-api", headers)[0], 200)

    def test_a_recreated_container_is_found_again(self) -> None:
        backend = FakeDockerBackend()
        app, token = make_app(backend)
        headers = {"Authorization": f"Bearer {token}"}
        backend._containers["container-web-002"] = {
            **backend._containers.pop("container-web-001"),
            "Id": "container-web-002",
        }
        backend._logs["container-web-002"] = ["INFO started again"]

        status, body = app.handle("GET", "/v1/containers", headers)
        self.assertEqual((status, len(body["items"])), (200, 1))
        for suffix in ("", "/health", "/logs"):
            status, body = app.handle("GET", f"/v1/containers/ludarium-web{suffix}", headers)
            self.assertEqual(status, 200, suffix)
        self.assertEqual(body["lines"], ["INFO started again"])

    def test_two_containers_with_the_registered_labels_are_denied_at_request_time(self) -> None:
        app, token = make_app(AmbiguousLabelBackend())
        headers = {"Authorization": f"Bearer {token}"}
        status, body = app.handle("GET", "/v1/containers/ludarium-web/logs", headers)
        self.assertEqual((status, body["code"]), (409, "BROKER_TARGET_AMBIGUOUS"))
        status, body = app.handle("GET", "/v1/containers", headers)
        self.assertEqual((status, body["items"]), (200, []))

    def test_log_redaction_covers_json_urls_and_basic_authorization(self) -> None:
        for line, secret in (
            ('{"user":"hub","password":"hunter2 with space","ok":true}', "hunter2 with space"),
            ('{"access_token": "ab\\"cd", "n": 1}', 'ab\\"cd'),
            ('{"msg":"{\\"client_secret\\":\\"abc123\\",\\"n\\":1}"}', "abc123"),
            ('{"password":"cut off before the closing quo', "cut off before"),
            ("api_key: 'abc def'", "abc def"),
            ("connect postgres://hub:S3cretPw@postgres:5432/hub failed", "S3cretPw"),
            ("redis://:p@ss@redis:6379/0", "p@ss"),
            ("amqp://hub:ab/cd@mq/vhost", "ab/cd"),
            ("Authorization: Basic aHViOnNlY3JldA==", "aHViOnNlY3JldA"),
            ('{"authorization":"Basic aHViOnNlY3JldA==","n":1}', "aHViOnNlY3JldA"),
            ("Authorization: token 0123456789abcdef", "0123456789abcdef"),
            ("Authorization: Bearer super-secret-token", "super-secret-token"),
            ("HUB_DATABASE_PASSWORD=plain-value next", "plain-value"),
        ):
            with self.subTest(line=line):
                redacted, count = redact_log_line(line)
                self.assertNotIn(secret, redacted)
                self.assertIn("<redacted>", redacted)
                self.assertEqual(count, 1)
        redacted, _ = redact_log_line('{"user":"hub","password":"hunter2","ok":true}')
        self.assertEqual(
            json.loads(redacted), {"user": "hub", "password": "<redacted>", "ok": True}
        )
        redacted, _ = redact_log_line("connect postgres://hub:S3cretPw@postgres:5432/hub failed")
        self.assertEqual(redacted, "connect postgres://hub:<redacted>@postgres:5432/hub failed")

    def test_log_redaction_leaves_ordinary_text_alone(self) -> None:
        for line in (
            "GET http://web:8080/api?email=jan@example.test 200",
            "cloned ssh://git@gitea.example.test:2222/jens/hub.git",
            "Basic usage: see https://example.test/docs",
            'WWW-Authenticate: Basic realm="Hub"',
            '{"tokenCount": 12, "message": "password changed", "secretName": "db"}',
            '{"token": null, "password": false}',
            "listening on http://0.0.0.0:8080, admin@example.test notified",
            "used 512 tokens: 300 in, 212 out",
        ):
            with self.subTest(line=line):
                self.assertEqual(redact_log_line(line), (line, 0))

    def test_a_private_key_over_several_log_lines_is_redacted(self) -> None:
        backend = FakeDockerBackend()
        kind = "PRIVATE KEY"
        backend._logs["container-web-001"] = [
            "before",
            f"-----BEGIN {kind}-----",
            "MIIEvQIBADANBgkqhkiG9w0BAQEFAASC",
            f"-----END {kind}-----",
            "after",
        ]
        app, token = make_app(backend)
        status, body = app.handle(
            "GET", "/v1/containers/ludarium-web/logs", {"Authorization": f"Bearer {token}"}
        )
        self.assertEqual(status, 200)
        self.assertEqual(
            body["lines"], ["before", "<redacted>", "<redacted>", "<redacted>", "after"]
        )
        self.assertEqual(body["redactionsApplied"], 1)

    def test_only_registered_safe_inventory_is_returned(self) -> None:
        app, token = make_app()
        status, body = app.handle("GET", "/v1/containers", {"Authorization": f"Bearer {token}"})
        self.assertEqual(status, 200)
        item = body["items"][0]
        self.assertEqual(item["containerRef"], "ludarium-web")
        self.assertNotIn("Env", item)
        self.assertNotIn("Mounts", item)
        self.assertNotIn("TOKEN", repr(body))

    def test_inspect_health_and_logs_are_registration_bound(self) -> None:
        app, token = make_app()
        headers = {"Authorization": f"Bearer {token}"}
        for route in (
            "/v1/containers/ludarium-web",
            "/v1/containers/ludarium-web/health",
            "/v1/containers/ludarium-web/logs?tail=10",
        ):
            status, body = app.handle("GET", route, headers)
            self.assertEqual(status, 200, route)
            if route.endswith("logs?tail=10"):
                self.assertIn("<redacted>", repr(body))
                self.assertNotIn("super-secret-token", repr(body))

        status, _ = app.handle("GET", "/v1/containers/unknown/inspect", headers)
        self.assertEqual(status, 404)

    def test_mutation_exec_and_raw_routes_are_denied(self) -> None:
        app, token = make_app()
        headers = {"Authorization": f"Bearer {token}"}
        for method, path in (
            ("POST", "/v1/containers/ludarium-web/start"),
            ("POST", "/v1/containers/ludarium-web/exec"),
            ("GET", "/v1/containers/json"),
            ("GET", "/v1/images/json"),
        ):
            status, body = app.handle(method, path, headers)
            self.assertIn(status, {403, 404, 405})
            self.assertTrue(body["code"].startswith("BROKER_"))

    def test_auth_scope_and_token_expiry_are_enforced(self) -> None:
        app, _ = make_app()
        status, _ = app.handle("GET", "/v1/host")
        self.assertEqual(status, 401)
        foreign = issue_service_token("test-broker-secret", "other-project", "prod")
        status, _ = app.handle(
            "GET", "/v1/containers/ludarium-web", {"Authorization": f"Bearer {foreign}"}
        )
        self.assertEqual(status, 403)
        expired = issue_service_token("test-broker-secret", "ludarium", "prod", ttl_seconds=-1)
        status, _ = app.handle("GET", "/v1/host", {"Authorization": f"Bearer {expired}"})
        self.assertEqual(status, 401)

    def test_label_spoof_is_denied(self) -> None:
        app, token = make_app(SpoofedLabelBackend())
        status, body = app.handle(
            "GET", "/v1/containers/ludarium-web", {"Authorization": f"Bearer {token}"}
        )
        self.assertEqual(status, 403)
        self.assertEqual(body["code"], "BROKER_REGISTRATION_MISMATCH")

    def test_socket_unavailable_degrades_broker_capability(self) -> None:
        app, token = make_app(SocketUnavailableBackend())
        status, body = app.handle("GET", "/v1/host", {"Authorization": f"Bearer {token}"})
        self.assertEqual(status, 503)
        self.assertEqual(body["code"], "BROKER_SOCKET_UNAVAILABLE")


if __name__ == "__main__":
    unittest.main()
