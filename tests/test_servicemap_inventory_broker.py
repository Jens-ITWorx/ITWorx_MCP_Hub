import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from packages.hub_runtime import issue_broker_service_token
from services.docker_read_broker.broker import (
    SERVICEMAP_INVENTORY_AUDIENCE,
    ServiceMapInventoryApp,
    ServiceTokenVerifier,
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
