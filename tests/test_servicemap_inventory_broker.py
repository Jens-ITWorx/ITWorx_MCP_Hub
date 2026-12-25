import tempfile
import threading
import unittest
from pathlib import Path
from unittest.mock import patch

from packages.hub_runtime import issue_broker_service_token
from services.docker_read_broker.broker import (
    SERVICEMAP_INVENTORY_AUDIENCE,
    BrokerError,
    ServiceMapInventoryApp,
    ServiceTokenVerifier,
    _decode_http_response,
)
from services.docker_read_broker.servicemap_issuer import rotate_token

_CONTAINER_ID = "a" * 64
_KEY = "test-inventory-signing-key"  # noqa: S105


class InventoryBackend:
    def containers(self):
        return [{"Id": _CONTAINER_ID, "Names": ["/db"]}]

    def inspect(self, container_id):
        assert container_id == _CONTAINER_ID
        return {
            "Id": container_id,
            "Name": "/db",
            "Config": {
                "Image": "postgres:17",
                "Healthcheck": {"Test": ["CMD", "pg_isready"]},
                "Labels": {"servicemap.name": "Database", "servicemap.secret": "redacted"},
                "Env": [
                    "PASSWORD=hidden",
                    "DB_URL=postgres://user:pass@db:5432/db",
                    "OTHER_HOST=outside.example",
                ],
            },
            "State": {"Status": "running", "Health": {"Status": "healthy"}},
            "NetworkSettings": {"Ports": {"5432/tcp": None}, "Networks": {"backend": {}}},
        }


class InventoryScopeTests(unittest.TestCase):
    def setUp(self):
        self.app = ServiceMapInventoryApp(
            InventoryBackend(), ServiceTokenVerifier(_KEY, audience=SERVICEMAP_INVENTORY_AUDIENCE)
        )

    def request(
        self, path="/v1/containers", *, project="servicemap", environment="prod", method="GET"
    ):
        token = issue_broker_service_token(
            _KEY, project, environment, audience=SERVICEMAP_INVENTORY_AUDIENCE
        )
        return self.app.handle(method, path, {"Authorization": f"Bearer {token}"})

    def test_preserves_inventory_identity_and_exposed_ports_without_secrets(self):
        status, result = self.request()
        self.assertEqual(status, 200)
        self.assertEqual(len(result["items"]), 1)
        container = result["items"][0]
        self.assertEqual(container["containerRef"], _CONTAINER_ID)
        self.assertEqual(container["ports"], {"5432/tcp": None})
        self.assertEqual(container["labels"], {"servicemap.name": "Database"})
        self.assertTrue(container["healthcheckPresent"])
        self.assertEqual(container["environmentHosts"], ["db"])
        self.assertNotIn("user:pass", str(container))
        self.assertNotIn("outside.example", str(container))
        self.assertNotIn("hidden", str(container))
        self.assertNotIn("redacted", str(container))

    def test_inventory_token_cannot_access_other_scopes_or_operations(self):
        for path in (
            "/v1/host",
            "/v1/storage",
            "/v1/networks",
            f"/v1/containers/{_CONTAINER_ID}/logs",
            "/v1/containers?state=running",
        ):
            self.assertEqual(self.request(path)[0], 403)
        self.assertEqual(self.request(project="other")[0], 403)
        self.assertEqual(self.request(environment="test")[0], 403)
        self.assertEqual(self.request(method="POST")[0], 405)
        self.assertEqual(self.app.handle("GET", "/v1/containers")[0], 401)
        wrong_audience = issue_broker_service_token(_KEY, "servicemap", "prod")
        self.assertEqual(
            self.app.handle("GET", "/v1/containers", {"Authorization": f"Bearer {wrong_audience}"})[
                0
            ],
            401,
        )

    def test_container_removed_during_collection_is_left_out(self):
        backend = self.app.backend
        listed = [*backend.containers(), {"Id": "b" * 64, "Names": ["/ci-job"]}]
        inspect = backend.inspect

        def engine(container_id):
            if container_id == _CONTAINER_ID:
                return inspect(container_id)
            return _decode_http_response(b"HTTP/1.1 404 Not Found\r\nContent-Length: 2\r\n\r\n{}")

        with (
            patch.object(backend, "containers", lambda: listed),
            patch.object(backend, "inspect", engine),
        ):
            status, result = self.request()
        self.assertEqual(status, 200)
        self.assertEqual([item["containerRef"] for item in result["items"]], [_CONTAINER_ID])

    def test_other_engine_errors_and_an_emptied_inventory_still_fail(self):
        for response, status in ((b"500 Error", 502), (b"404 Not Found", 503)):
            raw = b"HTTP/1.1 " + response + b"\r\nContent-Length: 2\r\n\r\n{}"
            with patch.object(
                self.app.backend, "inspect", lambda _id, raw=raw: _decode_http_response(raw)
            ):
                self.assertEqual(self.request()[0], status)

    def test_next_attempt_gets_the_running_collection(self):
        backend, calls = self.app.backend, []
        inspect, busy, go = backend.inspect, threading.Event(), threading.Event()

        def slow(container_id):
            calls.append(container_id)
            busy.set()
            go.wait(5)
            return inspect(container_id)

        results = []
        with patch.object(backend, "inspect", slow):
            threads = [
                threading.Thread(target=lambda: results.append(self.request())) for _ in range(2)
            ]
            threads[0].start()
            busy.wait(5)
            threads[1].start()
            go.set()
            for thread in threads:
                thread.join(5)
        self.assertEqual([status for status, _ in results], [200, 200])
        self.assertEqual(len(calls), 1)

    def test_result_is_reused_only_briefly_and_failures_are_not_kept(self):
        backend = self.app.backend
        with patch("services.docker_read_broker.broker.time.monotonic") as clock:
            clock.return_value = 100.0
            self.assertEqual(self.request()[0], 200)
            unavailable = BrokerError("BROKER_SOCKET_UNAVAILABLE", "x", 503)
            with patch.object(backend, "containers", side_effect=unavailable):
                clock.return_value = 109.0
                self.assertEqual(self.request()[0], 200)
                clock.return_value = 111.0
                self.assertEqual(self.request()[0], 503)
            self.assertEqual(self.request()[0], 200)

    def test_rotated_token_expires_and_replacement_remains_valid(self):
        with tempfile.TemporaryDirectory() as directory:
            target = Path(directory) / "servicemap-docker-broker.token"
            with patch("packages.hub_runtime.service_tokens.time.time", return_value=1000):
                rotate_token(_KEY, target)
            first = target.read_text(encoding="utf-8").strip()
            with patch("packages.hub_runtime.service_tokens.time.time", return_value=1080):
                rotate_token(_KEY, target)
            second = target.read_text(encoding="utf-8").strip()
            self.assertNotEqual(first, second)
            with patch("packages.hub_runtime.service_tokens.time.time", return_value=1091):
                self.assertEqual(
                    self.app.handle("GET", "/v1/containers", {"Authorization": f"Bearer {first}"})[
                        0
                    ],
                    401,
                )
                self.assertEqual(
                    self.app.handle("GET", "/v1/containers", {"Authorization": f"Bearer {second}"})[
                        0
                    ],
                    200,
                )
