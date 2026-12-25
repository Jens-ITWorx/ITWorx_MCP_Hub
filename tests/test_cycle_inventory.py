"""Cycle-local ContextForge inventory must preserve gateway isolation."""

from typing import Any
from unittest.mock import patch

from services.control_api.contextforge import ContextForgeClient


def test_cycle_inventory_is_scoped_and_fresh() -> None:
    client = object.__new__(ContextForgeClient)
    tools = [{"id": gid, "gatewayId": gid, "name": "same"} for gid in ("a", "b", "foreign")]
    prompts = [{"id": "p", "gatewayId": "a", "name": "private"}]
    with patch.object(client, "_request", side_effect=[tools, prompts, tools[1:], []]) as read:
        page = client.cycle_inventory({"a", "b"})
        assert set(page) == {"a", "b"}
        assert page["b"][0][0].external_id == "b"
        assert not page["b"][1]
        assert page["a"][1][0].external_id == "p"
        assert set(client.cycle_inventory({"a", "b"})) == {"b"}
        assert read.call_count == 4


def test_cycle_inventory_rejects_ambiguous_pages() -> None:
    client = object.__new__(ContextForgeClient)
    row = {"id": "t", "gatewayId": "a", "name": "tool"}
    invalid: list[Any] = [
        {"tools": [row], "next": "page2"},
        [row, {**row, "gatewayId": "b"}],
        [{**row, "gateway_id": "b"}],
        [{"id": "t"}],
    ]
    for page in invalid:
        with patch.object(client, "_request", return_value=page):
            assert client.cycle_inventory({"a", "b"}) == {}
