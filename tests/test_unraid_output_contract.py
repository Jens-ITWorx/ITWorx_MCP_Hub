"""Every Unraid tool returns what its catalog entry promises, from broker to connector."""

from __future__ import annotations

import json
from pathlib import Path
from types import SimpleNamespace
from typing import Any
from unittest.mock import patch
from uuid import uuid4

import httpx
import pytest
from jsonschema import Draft202012Validator, FormatChecker

from connectors.unraid.client import HttpBrokerClient
from connectors.unraid.server import RegisteredContainer, UnraidConnector
from packages.connector_kit import ConnectorContext
from services.docker_read_broker import (
    BrokerApp,
    FakeDockerBackend,
    ServiceTokenVerifier,
    issue_service_token,
)
from services.docker_read_broker.broker import Registration, RegistrationStore, _port_rows
from services.runtime.control_api import _project_connector_output

ROOT = Path(__file__).resolve().parents[1]
SECRET = "k" * 40
CONTAINER = "ludarium-web"


def _schema(tool: str) -> dict[str, Any]:
    path = ROOT / "catalog/tools" / f"{tool.replace('.', '-')}.yaml"
    document: dict[str, Any] = json.loads(path.read_text(encoding="utf-8"))
    schema: dict[str, Any] = document["spec"]["outputSchema"]
    return schema


@pytest.fixture
def connector() -> tuple[UnraidConnector, ConnectorContext]:
    app = BrokerApp(
        FakeDockerBackend(),
        RegistrationStore(
            [
                Registration(
                    "ludarium",
                    "prod",
                    CONTAINER,
                    None,
                    "ludarium",
                    "web",
                    frozenset({"inspect", "health", "logs"}),
                )
            ]
        ),
        ServiceTokenVerifier(SECRET),
    )

    def handle(request: httpx.Request) -> httpx.Response:
        status, body = app.handle("GET", request.url.raw_path.decode(), dict(request.headers))
        return httpx.Response(status, json=body)

    tokens = SimpleNamespace(
        get_token=lambda context: issue_service_token(SECRET, "ludarium", "prod")
    )
    context = ConnectorContext(
        workspace_id=uuid4(), project_id=uuid4(), project_slug="ludarium", environment="prod"
    )
    client = HttpBrokerClient("http://broker", tokens, transport=httpx.MockTransport(handle))
    registered = RegisteredContainer(CONTAINER, context.project_id, "prod")
    return UnraidConnector(client, (registered,)), context


@pytest.mark.parametrize(
    ("tool", "method", "arguments"),
    [
        ("unraid.host.status", "host_status", ()),
        ("unraid.storage.list", "storage_list", ()),
        ("unraid.network.list", "network_list", ()),
        ("unraid.container.list", "container_list", ()),
        ("unraid.container.inspect", "container_inspect", (CONTAINER,)),
        ("unraid.container.health", "container_health", (CONTAINER,)),
        ("unraid.container.logs", "container_logs", (CONTAINER,)),
        ("unraid.project.summary", "project_summary", ()),
    ],
)
def test_tool_output_matches_its_catalog_contract(
    connector: tuple[UnraidConnector, ConnectorContext],
    tool: str,
    method: str,
    arguments: tuple[str, ...],
) -> None:
    server, context = connector
    schema = _schema(tool)
    result = getattr(server, method)(context, *arguments)
    projected, _ = _project_connector_output(result, schema)
    errors = Draft202012Validator(schema, format_checker=FormatChecker()).iter_errors(projected)
    assert [f"{list(item.path)}: {item.message}" for item in errors] == []


def test_health_reports_the_restart_count_and_redacts_probe_output(
    connector: tuple[UnraidConnector, ConnectorContext],
) -> None:
    server, context = connector
    health = server.container_health(context, CONTAINER)["data"]
    assert health["restartCount"] == 2
    assert health["lastChecks"][0]["summary"] == "ok token=<redacted>"
    assert server.container_inspect(context, CONTAINER)["data"]["restartCount"] == 2


def test_unmeasured_storage_stays_within_the_contract(
    connector: tuple[UnraidConnector, ConnectorContext],
) -> None:
    server, context = connector
    unknown = {"name": "docker-root", "driver": "btrfs", "usageBytes": None, "capacityBytes": None}
    with patch.object(FakeDockerBackend, "storage", return_value=[unknown]):
        projected, _ = _project_connector_output(
            server.storage_list(context), _schema("unraid.storage.list")
        )
    assert projected["items"][0]["status"] == "unknown"
    assert projected["items"][0]["availableBytes"] is None
    Draft202012Validator(_schema("unraid.storage.list")).validate(projected)


def test_ports_are_listed_once_and_exposed_ports_have_no_host_port() -> None:
    rows = _port_rows(
        {
            "8080/tcp": [
                {"HostIp": "192.0.2.1", "HostPort": "18080"},
                {"HostIp": "::", "HostPort": "18080"},
            ],
            "5432/tcp": None,
            "9/sctp": None,
        }
    )
    assert rows == [
        {"containerPort": 5432, "hostPort": None, "protocol": "tcp"},
        {"containerPort": 8080, "hostPort": 18080, "protocol": "tcp"},
    ]
