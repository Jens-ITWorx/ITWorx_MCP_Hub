"""Publish the reviewed catalog manifest of a tool as its MCP contract."""

from __future__ import annotations

from copy import deepcopy
from pathlib import Path
from typing import Any

from jsonschema import Draft202012Validator  # type: ignore[import-untyped]
from mcp.server.mcpserver import MCPServer
from mcp.types import ToolAnnotations

from services.control_api.catalog.loader import load_document

CATALOG_TOOLS = Path(__file__).resolve().parents[2] / "catalog" / "tools"


def _manifests(connector: str) -> dict[str, dict[str, Any]]:
    specs = (load_document(path)["spec"] for path in sorted(CATALOG_TOOLS.glob("*.yaml")))
    return {spec["canonicalName"]: spec for spec in specs if spec["connectorType"] == connector}


def publish_catalog_contracts(
    server: MCPServer[Any], connector: str, *, input_schemas: bool = True
) -> dict[str, Draft202012Validator]:
    """Give every registered tool the description, limits and hints from the catalog.

    Without this a tool reaches the model as a bare name with untyped arguments,
    while the reviewed text and limits stay behind in the catalog. A tool whose
    arguments differ from its manifest stops the connector at start: one of the two
    is then telling the model something untrue. Returns a validator per tool.
    """
    manifests = _manifests(connector)
    validators: dict[str, Draft202012Validator] = {}
    for tool in server._tool_manager.list_tools():
        spec = manifests.get(tool.name)
        if spec is None:
            raise ValueError(f"{tool.name} has no catalog manifest")
        read_only = bool(spec["readOnly"])
        tool.description = str(spec["description"])
        tool.annotations = ToolAnnotations(
            read_only_hint=read_only,
            destructive_hint=not read_only and spec["riskClass"] not in {"R0", "R1", "R2"},
            idempotent_hint=bool(spec.get("idempotent", False)),
            open_world_hint=False,
        )
        if not input_schemas:
            continue
        schema = deepcopy(spec["inputSchema"])
        registered = tool.parameters
        if set(schema.get("properties", {})) != set(registered.get("properties", {})) or set(
            schema.get("required", [])
        ) != set(registered.get("required", [])):
            raise ValueError(f"{tool.name} arguments differ from the catalog manifest")
        tool.parameters = schema
        validators[tool.name] = Draft202012Validator(schema)
    return validators
