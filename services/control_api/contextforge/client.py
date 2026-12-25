"""Typed, retry-bounded ContextForge HTTP adapter."""

from __future__ import annotations

import hashlib
import json
import os
import time
from base64 import b64encode
from collections.abc import Callable, Mapping, Sequence
from collections.abc import Set as AbstractSet
from datetime import UTC, datetime
from typing import Any, Literal, NoReturn, Protocol, cast
from uuid import UUID

import httpx

from .errors import ContextForgeError
from .models import (
    ContextForgeSettings,
    GatewayCapabilities,
    GatewayDesiredState,
    GatewayHandle,
    GatewayPrompt,
    GatewaySnapshot,
    GatewayTestResult,
    GatewayTool,
    SanitizedGatewayInventory,
    VirtualServerDesiredState,
    VirtualServerHandle,
)

ROMBUILDER_PRODUCTION_SERVER_ID = UUID("5d41414c-8f37-5c8e-9814-eeb1360a1e8a")
ROMBUILDER_PRODUCTION_SERVER_NAME = "rombuilder-prod"


class GatewayAdapter(Protocol):
    def health(self) -> dict[str, Any]: ...

    def capabilities(self) -> GatewayCapabilities: ...

    def list_gateways(
        self, *, cursor: str | None = None, limit: int = 50
    ) -> tuple[GatewaySnapshot, ...]: ...

    def ensure_gateway(self, desired: GatewayDesiredState) -> GatewayHandle: ...

    def update_gateway(
        self, handle: GatewayHandle, desired: GatewayDesiredState
    ) -> GatewayHandle: ...

    def delete_gateway(self, handle: GatewayHandle) -> None: ...

    def refresh_gateway(self, handle: GatewayHandle) -> None: ...

    def list_gateway_tools(self, handle: GatewayHandle) -> tuple[GatewayTool, ...]: ...

    def ensure_canonical_tool_names(
        self, tools: tuple[GatewayTool, ...]
    ) -> tuple[GatewayTool, ...]: ...

    def list_gateway_prompts(self, handle: GatewayHandle) -> tuple[GatewayPrompt, ...]: ...

    def test_gateway(self, handle: GatewayHandle) -> GatewayTestResult: ...


class ContextForgeClient:
    """ContextForge API client; raw gateway IDs stay inside this adapter."""

    def __init__(
        self,
        settings: ContextForgeSettings,
        *,
        transport: httpx.BaseTransport | None = None,
        environ: Mapping[str, str] | None = None,
    ) -> None:
        self.batch_inventory_enabled = False
        self.settings = settings
        self._environ = environ if environ is not None else os.environ
        self._http = httpx.Client(
            base_url=str(settings.base_url).rstrip("/"),
            timeout=settings.timeout_seconds,
            limits=httpx.Limits(max_connections=100, max_keepalive_connections=2),
            transport=transport,
        )
        self._capabilities: GatewayCapabilities | None = None

    def close(self) -> None:
        self._http.close()

    def _auth_headers(self) -> dict[str, str]:
        token = self.settings.credential(self._environ)
        scheme = self.settings.auth_scheme
        if scheme == "Basic":
            encoded = b64encode(f"{self.settings.basic_username}:{token}".encode()).decode("ascii")
            credential = f"Basic {encoded}"
        else:
            credential = f"Bearer {token}"
        return {"Accept": "application/json", "Authorization": credential}

    def authorization_header(self) -> str:
        """Build the outbound credential only at the request boundary."""

        return self._auth_headers()["Authorization"]

    def _request(
        self,
        method: str,
        path: str,
        *,
        params: Mapping[str, str | int] | None = None,
        json_body: Mapping[str, Any] | None = None,
        retryable: bool = False,
    ) -> Any:
        attempts = self.settings.retries if retryable else 0
        for attempt in range(attempts + 1):
            try:
                response = self._http.request(
                    method,
                    path,
                    headers=self._auth_headers(),
                    params=params,
                    json=json_body,
                )
            except httpx.TimeoutException as exc:
                if attempt < attempts:
                    time.sleep(min(0.25 * (attempt + 1), 1.0))
                    continue
                raise ContextForgeError(
                    "gateway_timeout", "Gateway request timed out.", retryable=True
                ) from exc
            except httpx.HTTPError as exc:
                if attempt < attempts:
                    time.sleep(min(0.25 * (attempt + 1), 1.0))
                    continue
                raise ContextForgeError(
                    "gateway_unavailable", "Gateway could not be reached.", retryable=True
                ) from exc
            if response.status_code >= 400:
                error = ContextForgeError.from_status(response.status_code)
                if error.retryable and attempt < attempts:
                    time.sleep(min(0.25 * (attempt + 1), 1.0))
                    continue
                raise error
            if len(response.content) > self.settings.max_response_bytes:
                raise ContextForgeError(
                    "gateway_response_too_large", "Gateway response exceeded the output budget."
                )
            if not response.content:
                return {}
            try:
                return response.json()
            except (ValueError, json.JSONDecodeError) as exc:
                raise ContextForgeError(
                    "gateway_invalid_response", "Gateway returned an invalid response."
                ) from exc
        raise ContextForgeError("gateway_unavailable", "Gateway request failed.", retryable=True)

    def health(self) -> dict[str, Any]:
        value = self._request("GET", "/health", retryable=True)
        if not isinstance(value, dict):
            raise ContextForgeError(
                "gateway_invalid_response", "Gateway health response was invalid."
            )
        return {str(key): value[key] for key in value if key in {"status", "version"}}

    def readiness(self) -> dict[str, Any]:
        value = self._request("GET", "/ready", retryable=True)
        if not isinstance(value, dict):
            raise ContextForgeError(
                "gateway_invalid_response", "Gateway readiness response was invalid."
            )
        return {str(key): value[key] for key in value if key in {"status"}}

    def version(self) -> str | None:
        value = self._request("GET", "/version", retryable=True)
        if not isinstance(value, dict):
            raise ContextForgeError(
                "gateway_invalid_response", "Gateway version response was invalid."
            )
        raw = value.get("version") or value.get("release")
        if raw is None and isinstance(value.get("app"), dict):
            raw = value["app"].get("version")
        return str(raw) if raw is not None else None

    def capabilities(self) -> GatewayCapabilities:
        if self._capabilities is not None:
            return self._capabilities
        health_ok = False
        readiness_ok = False
        version_value: str | None = None
        try:
            self.health()
            health_ok = True
        except ContextForgeError:
            pass
        try:
            self.readiness()
            readiness_ok = True
        except ContextForgeError:
            pass
        try:
            version_value = self.version()
        except ContextForgeError:
            pass
        crud_ok = False
        if health_ok:
            try:
                self.list_gateways(limit=1)
                crud_ok = True
            except ContextForgeError:
                pass
        self._capabilities = GatewayCapabilities(
            health=health_ok,
            readiness=readiness_ok,
            version=version_value,
            gateway_crud=crud_ok,
            gateway_test=health_ok,
        )
        return self._capabilities

    @staticmethod
    def _snapshot(payload: Mapping[str, Any]) -> tuple[str, GatewaySnapshot]:
        external_id = payload.get("id")
        name = payload.get("name") or payload.get("slug")
        if (
            not isinstance(external_id, str)
            or not external_id
            or not isinstance(name, str)
            or not name
        ):
            raise ContextForgeError(
                "gateway_invalid_response", "Gateway resource identity was invalid."
            )
        snapshot = GatewaySnapshot(
            slug=name,
            url=str(payload.get("url", "")),
            description=str(payload.get("description", ""))[:1000],
            transport=str(payload.get("transport", "STREAMABLEHTTP")),
            enabled=bool(payload.get("enabled", True)),
            status=str(payload.get("status", "unknown")),
            passthrough_headers=tuple(
                str(item).lower()
                for item in payload.get(
                    "passthroughHeaders", payload.get("passthrough_headers", [])
                )
            ),
        )
        return external_id, snapshot

    def list_gateways(
        self, *, cursor: str | None = None, limit: int = 50
    ) -> tuple[GatewaySnapshot, ...]:
        if not 1 <= limit <= 100:
            raise ValueError("gateway list limit must be between 1 and 100")
        params: dict[str, str | int] = {"limit": limit, "include_pagination": "false"}
        if cursor:
            params["cursor"] = cursor
        return self.gateway_snapshots(self._gateway_records(params))

    def _gateway_records(self, params: dict[str, str | int]) -> tuple[Any, ...]:
        value = self._request("GET", "/gateways", params=params, retryable=True)
        entities = (
            value
            if isinstance(value, list)
            else value.get("gateways", [])
            if isinstance(value, dict)
            else []
        )
        if not isinstance(entities, list):
            raise ContextForgeError(
                "gateway_invalid_response", "Gateway inventory response was invalid."
            )
        return tuple(entities)

    def gateway_snapshots(self, entities: Sequence[Any]) -> tuple[GatewaySnapshot, ...]:
        """Project the same validated page used to ensure managed gateways."""
        return tuple(self._snapshot(item)[1] for item in entities if isinstance(item, dict))

    def gateway_inventory(self) -> tuple[Any, ...]:
        """Read the raw gateway records once, for a caller ensuring several in a row."""
        return self._gateway_records({"limit": 100, "include_pagination": "false"})

    def _find(self, slug: str, inventory: Sequence[Any] | None = None) -> GatewayHandle | None:
        for item in self.gateway_inventory() if inventory is None else inventory:
            if isinstance(item, dict) and (item.get("name") or item.get("slug")) == slug:
                external_id, snapshot = self._snapshot(item)
                return GatewayHandle(external_id=external_id, snapshot=snapshot)
        return None

    def registered_gateway(self, slug: str) -> GatewayHandle | None:
        """Read an existing gateway without creating, refreshing or renaming it."""
        value = self._request(
            "GET",
            "/gateways",
            params={"limit": 100, "include_pagination": "false"},
            retryable=True,
        )
        entities = (
            value
            if isinstance(value, list)
            else value.get("gateways")
            if isinstance(value, dict)
            else None
        )
        if (
            not isinstance(entities, list)
            or len(entities) >= 100
            or (
                isinstance(value, dict)
                and any(value.get(key) for key in ("nextCursor", "next_cursor", "has_more"))
            )
            or any(not isinstance(item, dict) for item in entities)
        ):
            raise ContextForgeError("gateway_invalid_response", "Gateway inventory is incomplete.")
        matches = [
            self._snapshot(item)
            for item in entities
            if (item.get("name") or item.get("slug")) == slug
        ]
        if len(matches) > 1:
            raise ContextForgeError("gateway_invalid_response", "Gateway identity is ambiguous.")
        return GatewayHandle(external_id=matches[0][0], snapshot=matches[0][1]) if matches else None

    def registered_virtual_server(self, external_id: UUID, name: str) -> VirtualServerHandle | None:
        """Read and strictly bind both external identity and name; never adopt a collision."""
        value = self._request(
            "GET",
            "/servers",
            params={"limit": 0, "include_pagination": "false", "include_inactive": "true"},
            retryable=True,
        )
        entities = (
            value
            if isinstance(value, list)
            else value.get("servers")
            if isinstance(value, dict)
            else None
        )
        if (
            not isinstance(entities, list)
            or len(entities) > 1000
            or (
                isinstance(value, dict)
                and any(value.get(key) for key in ("nextCursor", "next_cursor", "has_more"))
            )
            or any(not isinstance(item, dict) for item in entities)
        ):
            raise ContextForgeError("gateway_invalid_response", "Server inventory is incomplete.")
        matches = []
        for item in entities:
            candidate = self._server_handle(item)
            try:
                same_id = UUID(candidate.external_id) == external_id
            except ValueError:
                same_id = False
            if candidate.name == name or same_id:
                if not same_id or candidate.name != name:
                    raise ContextForgeError(
                        "gateway_invalid_response", "Server identity conflicts."
                    )
                matches.append(candidate)
        if len(matches) > 1:
            raise ContextForgeError("gateway_invalid_response", "Server identity is ambiguous.")
        return matches[0] if matches else None

    @staticmethod
    def _desired_payload(desired: GatewayDesiredState) -> dict[str, Any]:
        return {
            "name": desired.slug,
            "url": str(desired.url),
            "description": desired.description,
            "transport": desired.transport,
            "enabled": desired.enabled,
            "passthrough_headers": list(desired.passthrough_headers),
        }

    def create_gateway(self, desired: GatewayDesiredState) -> GatewayHandle:
        value = self._request("POST", "/gateways", json_body=self._desired_payload(desired))
        if not isinstance(value, dict):
            raise ContextForgeError(
                "gateway_invalid_response", "Gateway create response was invalid."
            )
        external_id, snapshot = self._snapshot(value)
        return GatewayHandle(external_id=external_id, snapshot=snapshot)

    def ensure_gateway(
        self,
        desired: GatewayDesiredState,
        *,
        before_write: Callable[[], None] | None = None,
        inventory: Sequence[Any] | None = None,
    ) -> GatewayHandle:
        """Create or update one gateway.

        ``inventory`` is an earlier :meth:`gateway_inventory` result. Without it the
        gateway list is read again, which is what a single ensure should do.
        """
        existing = self._find(desired.slug, inventory)
        if existing is None:
            if before_write is not None:
                before_write()
            return self.create_gateway(desired)
        # ContextForge can deactivate a gateway after repeated upstream failures
        # while leaving its configured ``enabled`` flag set.  Treat runtime status
        # as part of the desired state so a recovered connector is explicitly
        # reactivated instead of retaining a stale, offline tool inventory.
        runtime_status = existing.snapshot.status.strip().lower()
        if (
            existing.snapshot.url != str(desired.url)
            or existing.snapshot.description != desired.description
            or existing.snapshot.transport != desired.transport
            or existing.snapshot.enabled != desired.enabled
            or existing.snapshot.passthrough_headers != desired.passthrough_headers
            or runtime_status not in {"active", "healthy", "online", "ready"}
        ):
            if before_write is not None:
                before_write()
            return self.update_gateway(existing, desired)
        return existing

    def update_gateway(self, handle: GatewayHandle, desired: GatewayDesiredState) -> GatewayHandle:
        value = self._request(
            "PUT",
            f"/gateways/{handle.external_id}",
            json_body=self._desired_payload(desired),
        )
        if not isinstance(value, dict):
            raise ContextForgeError(
                "gateway_invalid_response", "Gateway update response was invalid."
            )
        external_id, snapshot = self._snapshot(value)
        return GatewayHandle(external_id=external_id, snapshot=snapshot)

    def delete_gateway(self, handle: GatewayHandle) -> None:
        self._request("DELETE", f"/gateways/{handle.external_id}")

    def cycle_inventory(
        self, ids: set[str]
    ) -> dict[str, tuple[tuple[GatewayTool, ...], tuple[GatewayPrompt, ...]]]:
        """One reconciliation only. Never reuse these rows after a refresh."""
        if len(ids) < 2:
            return {}
        pages: dict[str, dict[str, list[dict[str, Any]]]] = {}
        for kind in ("tools", "prompts"):
            rows = self._request(
                "GET",
                f"/{kind}",
                params={"limit": 0, "include_pagination": "false"},
                retryable=True,
            )
            # ContextForge returns a bare list for an unlimited page. Fall back
            # to scoped reads for envelopes, ambiguous ownership or duplicate IDs.
            if not isinstance(rows, list):
                return {}
            grouped: dict[str, list[dict[str, Any]]] = {key: [] for key in ids}
            seen: set[str] = set()
            for row in rows:
                if not isinstance(row, dict):
                    return {}
                owner = row.get("gatewayId")
                key = row.get("id")
                if (
                    not isinstance(owner, str)
                    or not owner
                    or row.get("gateway_id", owner) != owner
                    or not isinstance(key, str)
                    or not key
                    or key in seen
                ):
                    return {}
                seen.add(key)
                if owner in grouped:
                    grouped[owner].append(row)
            pages[kind] = grouped
        return {
            gid: (self._parse_tools(items), self._parse_prompts(pages["prompts"][gid]))
            for gid, items in pages["tools"].items()
            if items
        }

    def list_gateway_tools(self, handle: GatewayHandle) -> tuple[GatewayTool, ...]:
        value = self._request(
            "GET",
            "/tools",
            params={
                "gateway_id": handle.external_id,
                "limit": 0,
                "include_pagination": "false",
            },
            retryable=True,
        )
        return self._parse_tools(value)

    @staticmethod
    def _parse_tools(value: Any) -> tuple[GatewayTool, ...]:
        entities = (
            value
            if isinstance(value, list)
            else value.get("tools", [])
            if isinstance(value, dict)
            else []
        )
        tools: list[GatewayTool] = []
        for item in entities if isinstance(entities, list) else []:
            if not isinstance(item, dict):
                continue
            external_id = item.get("id")
            name = (
                item.get("originalName")
                or item.get("original_name")
                or item.get("customName")
                or item.get("name")
            )
            published_name = item.get("customName") or item.get("custom_name") or item.get("name")
            if isinstance(external_id, str) and isinstance(name, str):
                if not isinstance(published_name, str):
                    published_name = name
                raw_input_schema = item.get("inputSchema", item.get("input_schema"))
                tools.append(
                    GatewayTool(
                        external_id=external_id,
                        name=name,
                        published_name=published_name,
                        input_schema=(
                            raw_input_schema if isinstance(raw_input_schema, dict) else None
                        ),
                    )
                )
        return tuple(sorted(tools, key=lambda item: item.name))

    def ensure_canonical_tool_names(
        self,
        tools: tuple[GatewayTool, ...],
        *,
        before_write: Callable[[], None] | None = None,
    ) -> tuple[GatewayTool, ...]:
        """Publish connector names verbatim instead of ContextForge prefixes.

        ContextForge makes discovered tool names globally unique by prefixing the
        gateway slug.  The Hub catalog and ChatGPT app expose the connector's
        canonical MCP names, so leaving that prefix in place makes every routed
        ``tools/call`` miss even though discovery itself is healthy.
        """

        canonical: list[GatewayTool] = []
        for tool in tools:
            if tool.published_name == tool.name:
                canonical.append(tool)
                continue
            if before_write is not None:
                before_write()
            value = self._request(
                "PUT", f"/tools/{tool.external_id}", json_body={"customName": tool.name}
            )
            if not isinstance(value, dict) or value.get("customName") != tool.name:
                raise ContextForgeError(
                    "gateway_invalid_response", "Gateway tool rename was not applied."
                )
            canonical.append(tool.model_copy(update={"published_name": tool.name}))
        return tuple(canonical)

    def refresh_gateway(
        self,
        handle: GatewayHandle,
        *,
        before_write: Callable[[], None] | None = None,
    ) -> None:
        if before_write is not None:
            before_write()
        value = self._request(
            "POST",
            f"/gateways/{handle.external_id}/tools/refresh",
            params={"include_resources": "true", "include_prompts": "true"},
        )
        if not isinstance(value, dict) or value.get("success") is not True:
            raise ContextForgeError(
                "gateway_invalid_response", "Gateway refresh did not complete successfully."
            )

    def list_gateway_prompts(self, handle: GatewayHandle) -> tuple[GatewayPrompt, ...]:
        value = self._request(
            "GET",
            "/prompts",
            params={
                "gateway_id": handle.external_id,
                "limit": 0,
                "include_pagination": "false",
            },
            retryable=True,
        )
        return self._parse_prompts(value)

    @staticmethod
    def _parse_prompts(value: Any) -> tuple[GatewayPrompt, ...]:
        entities = (
            value
            if isinstance(value, list)
            else value.get("prompts", [])
            if isinstance(value, dict)
            else []
        )
        prompts: list[GatewayPrompt] = []
        for item in entities if isinstance(entities, list) else []:
            if not isinstance(item, dict):
                continue
            external_id = item.get("id")
            name = (
                item.get("originalName")
                or item.get("original_name")
                or item.get("customName")
                or item.get("name")
            )
            if isinstance(external_id, str) and isinstance(name, str):
                prompts.append(GatewayPrompt(external_id=external_id, name=name))
        return tuple(sorted(prompts, key=lambda item: item.name))

    @staticmethod
    def _server_handle(payload: Mapping[str, Any]) -> VirtualServerHandle:
        external_id = payload.get("id")
        name = payload.get("name")
        tool_ids = payload.get(
            "associated_tool_ids",
            payload.get("associatedToolIds", payload.get("associated_tools", [])),
        )
        prompt_ids = payload.get(
            "associated_prompt_ids",
            payload.get("associatedPromptIds", payload.get("associated_prompts", [])),
        )
        if (
            not isinstance(external_id, str)
            or not isinstance(name, str)
            or not isinstance(tool_ids, list)
            or not isinstance(prompt_ids, list)
        ):
            raise ContextForgeError(
                "gateway_invalid_response", "Virtual server response was invalid."
            )
        normalized = tuple(
            str(item.get("id")) if isinstance(item, dict) else str(item) for item in tool_ids
        )
        normalized_prompts = tuple(
            str(item.get("id")) if isinstance(item, dict) else str(item) for item in prompt_ids
        )
        return VirtualServerHandle(
            external_id=external_id,
            name=name,
            associated_tool_ids=tuple(sorted(normalized)),
            associated_prompt_ids=tuple(sorted(normalized_prompts)),
            enabled=bool(payload.get("enabled", True)),
            visibility=cast(
                Literal["public", "private", "team"],
                str(payload.get("visibility", "private")),
            ),
        )

    def server_inventory(self) -> tuple[Any, ...]:
        """Read the raw virtual server records once, for a caller ensuring several in a row."""
        value = self._request(
            "GET",
            "/servers",
            params={"limit": 0, "include_pagination": "false", "include_inactive": "true"},
            retryable=True,
        )
        entities = (
            value
            if isinstance(value, list)
            else value.get("servers", [])
            if isinstance(value, dict)
            else []
        )
        return tuple(entities) if isinstance(entities, list) else ()

    def _find_server(
        self, desired: VirtualServerDesiredState, inventory: Sequence[Any] | None = None
    ) -> VirtualServerHandle | None:
        for item in self.server_inventory() if inventory is None else inventory:
            if not isinstance(item, dict):
                continue
            candidate = self._server_handle(item)
            try:
                same_id = UUID(candidate.external_id) == desired.external_id
            except ValueError:
                same_id = False
            if same_id or candidate.name == desired.name:
                return candidate
        return None

    @staticmethod
    def _server_payload(desired: VirtualServerDesiredState, *, include_id: bool) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "name": desired.name,
            "description": desired.description,
            "associated_tools": list(desired.associated_tool_ids),
            "associated_prompts": list(desired.associated_prompt_ids),
            "visibility": desired.visibility,
        }
        if include_id:
            payload["id"] = str(desired.external_id)
        return payload

    def update_registered_virtual_server(
        self,
        desired: VirtualServerDesiredState,
        expected: VirtualServerHandle,
        *,
        before_write: Callable[[], None] | None = None,
    ) -> VirtualServerHandle:
        """Update only the captured UUID, never create or adopt a name collision.

        ContextForge has no upstream CAS. An external replacement after the last
        read can make this exact-ID PUT fail, but cannot redirect it to a new ID.
        """
        try:
            expected_id = UUID(expected.external_id)
        except ValueError as exc:
            raise ContextForgeError(
                "gateway_identity_conflict", "Virtual server identity is invalid."
            ) from exc
        if expected_id != desired.external_id or expected.name != desired.name:
            raise ContextForgeError("gateway_identity_conflict", "Virtual server identity changed.")
        current = self.registered_virtual_server(desired.external_id, desired.name)
        if current != expected or not expected.enabled:
            raise ContextForgeError(
                "gateway_identity_conflict", "Virtual server changed; obtain a fresh preview."
            )
        if before_write is not None:
            before_write()
        value = self._request(
            "PUT",
            f"/servers/{expected_id.hex}",
            json_body=self._server_payload(desired, include_id=False),
        )
        if not isinstance(value, dict):
            raise ContextForgeError(
                "gateway_invalid_response", "Virtual server response was invalid."
            )
        result = self._server_handle(value)
        try:
            matches = UUID(result.external_id) == expected_id and result.name == desired.name
        except ValueError:
            matches = False
        if not matches:
            raise ContextForgeError(
                "gateway_identity_conflict", "Virtual server readback identity changed."
            )
        return result

    def publish_rombuilder_production_server(
        self,
        desired: VirtualServerDesiredState,
        *,
        before_write: Callable[[], None],
    ) -> VirtualServerHandle:
        """Publish only ROMbuilder's deterministic production server identity."""
        if (
            desired.external_id != ROMBUILDER_PRODUCTION_SERVER_ID
            or desired.name != ROMBUILDER_PRODUCTION_SERVER_NAME
        ):
            raise ContextForgeError(
                "gateway_identity_conflict", "ROMbuilder server identity is not approved."
            )
        server_id = ROMBUILDER_PRODUCTION_SERVER_ID
        server_name = ROMBUILDER_PRODUCTION_SERVER_NAME
        current = self.registered_virtual_server(server_id, server_name)
        if current is None:
            before_write()
            value = self._request(
                "POST",
                "/servers",
                json_body={"server": self._server_payload(desired, include_id=True)},
            )
            if not isinstance(value, dict):
                raise ContextForgeError(
                    "gateway_invalid_response", "ROMbuilder server create was invalid."
                )
        else:
            matches = (
                current.associated_tool_ids == desired.associated_tool_ids
                and current.associated_prompt_ids == desired.associated_prompt_ids
                and current.visibility == desired.visibility
            )
            if not matches:
                confirmed = self.registered_virtual_server(server_id, server_name)
                if confirmed != current:
                    self._withdraw_after_rombuilder_publication_mismatch()
                before_write()
                value = self._request(
                    "PUT",
                    f"/servers/{server_id.hex}",
                    json_body=self._server_payload(desired, include_id=False),
                )
                if not isinstance(value, dict):
                    raise ContextForgeError(
                        "gateway_invalid_response", "ROMbuilder server update was invalid."
                    )
        current = self.registered_virtual_server(server_id, server_name)
        if current is None:
            raise ContextForgeError(
                "gateway_identity_conflict", "ROMbuilder server readback was missing."
            )
        if (
            current.associated_tool_ids != desired.associated_tool_ids
            or current.associated_prompt_ids != desired.associated_prompt_ids
            or current.visibility != desired.visibility
        ):
            self._withdraw_after_rombuilder_publication_mismatch()
        if not current.enabled:
            before_write()
            self._request(
                "POST",
                f"/servers/{server_id.hex}/state",
                params={"activate": "true"},
            )
        result = self.registered_virtual_server(server_id, server_name)
        if (
            result is None
            or not result.enabled
            or result.associated_tool_ids != desired.associated_tool_ids
            or result.associated_prompt_ids != desired.associated_prompt_ids
            or result.visibility != desired.visibility
        ):
            self._withdraw_after_rombuilder_publication_mismatch()
        return result

    def _withdraw_after_rombuilder_publication_mismatch(self) -> NoReturn:
        try:
            self.withdraw_rombuilder_production_server()
        except ContextForgeError:
            raise ContextForgeError(
                "gateway_identity_conflict",
                "ROMbuilder server mismatch and withdrawal did not verify.",
            ) from None
        raise ContextForgeError(
            "gateway_identity_conflict", "ROMbuilder server readback did not match."
        )

    def withdraw_rombuilder_production_server(self) -> bool:
        """Remove ROMbuilder's fixed production associations and disable its server.

        Fence the complete operation, including both inventory reads, so transport
        causes cannot escape through direct callers or publication cleanup.
        """
        try:
            return self._withdraw_rombuilder_production_server()
        except ContextForgeError:
            raise ContextForgeError(
                "gateway_identity_conflict", "ROMbuilder server withdrawal did not verify."
            ) from None

    def _withdraw_rombuilder_production_server(self) -> bool:
        server_id = ROMBUILDER_PRODUCTION_SERVER_ID
        server_name = ROMBUILDER_PRODUCTION_SERVER_NAME
        current = self.registered_virtual_server(server_id, server_name)
        if current is None:
            return False

        if current.associated_tool_ids or current.associated_prompt_ids:
            try:
                self._request(
                    "PUT",
                    f"/servers/{server_id.hex}",
                    json_body={
                        "name": server_name,
                        "description": "ITWorx managed ROMbuilder production MCP server",
                        "associated_tools": [],
                        "associated_prompts": [],
                        "visibility": current.visibility,
                    },
                )
            except ContextForgeError:
                # Attempt both restrictive operations; only exact final readback
                # can establish success, including after an uncertain response.
                pass
        if current.enabled or current.associated_tool_ids or current.associated_prompt_ids:
            try:
                self._request(
                    "POST",
                    f"/servers/{server_id.hex}/state",
                    params={"activate": "false"},
                )
            except ContextForgeError:
                # Attempt both restrictive operations; only exact final readback
                # can establish success, including after an uncertain response.
                pass

        result = self.registered_virtual_server(server_id, server_name)
        if result is None:
            return True
        if (
            not result.enabled
            and not result.associated_tool_ids
            and not result.associated_prompt_ids
        ):
            return True
        # Do not include upstream error details in exceptions or logs.
        raise ContextForgeError(
            "gateway_identity_conflict", "ROMbuilder server withdrawal did not verify."
        ) from None

    def ensure_virtual_server(
        self,
        desired: VirtualServerDesiredState,
        *,
        inventory: Sequence[Any] | None = None,
    ) -> VirtualServerHandle:
        """Create or update one virtual server.

        ``inventory`` is an earlier :meth:`server_inventory` result. Without it the
        server list is read again, which is what a single ensure should do.
        """
        existing = self._find_server(desired, inventory)
        if existing is None:
            server_payload = self._server_payload(desired, include_id=True)
            value = self._request("POST", "/servers", json_body={"server": server_payload})
        elif (
            existing.name != desired.name
            or existing.associated_tool_ids != desired.associated_tool_ids
            or existing.associated_prompt_ids != desired.associated_prompt_ids
            or existing.visibility != desired.visibility
        ):
            value = self._request(
                "PUT",
                f"/servers/{existing.external_id}",
                json_body=self._server_payload(desired, include_id=False),
            )
        else:
            return existing
        if not isinstance(value, dict):
            raise ContextForgeError(
                "gateway_invalid_response", "Virtual server response was invalid."
            )
        return self._server_handle(value)

    def narrow_virtual_servers(
        self,
        external_ids: AbstractSet[str],
        *,
        keep_tool: Callable[[str, str, str], bool],
        keep_prompt: Callable[[str, str], bool],
    ) -> int:
        """Withdraw what registered servers may no longer publish, and never add anything.

        ``keep_tool`` gets the server, the gateway slug and the tool name; ``keep_prompt``
        the server and the prompt name. An association whose name no gateway reports is
        left alone: it cannot be judged, and guessing would take down a working route.
        Returns the number of servers changed.
        """
        tools: dict[str, tuple[str, str]] = {}
        prompts: dict[str, str] = {}
        for item in self.gateway_inventory():
            if not isinstance(item, dict):
                continue
            external_id, snapshot = self._snapshot(item)
            handle = GatewayHandle(external_id=external_id, snapshot=snapshot)
            for tool in self.list_gateway_tools(handle):
                tools[tool.external_id] = (snapshot.slug, tool.name)
            for prompt in self.list_gateway_prompts(handle):
                prompts[prompt.external_id] = prompt.name
        changed = 0
        failure: ContextForgeError | None = None
        for item in self.server_inventory():
            if not isinstance(item, dict):
                continue
            server = self._server_handle(item)
            if server.external_id not in external_ids:
                continue
            kept_tools = [
                tool_id
                for tool_id in server.associated_tool_ids
                if tool_id not in tools or keep_tool(server.external_id, *tools[tool_id])
            ]
            kept_prompts = [
                prompt_id
                for prompt_id in server.associated_prompt_ids
                if prompt_id not in prompts or keep_prompt(server.external_id, prompts[prompt_id])
            ]
            if len(kept_tools) == len(server.associated_tool_ids) and len(kept_prompts) == len(
                server.associated_prompt_ids
            ):
                continue
            try:
                self._request(
                    "PUT",
                    f"/servers/{server.external_id}",
                    json_body={
                        "name": server.name,
                        "description": "ITWorx managed project and environment scoped MCP server",
                        "associated_tools": kept_tools,
                        "associated_prompts": kept_prompts,
                        "visibility": server.visibility,
                    },
                )
                changed += 1
            except ContextForgeError as exc:
                # One refused server must not keep the removals of the others back.
                failure = exc
        if failure is not None:
            raise failure
        return changed

    def test_gateway(self, handle: GatewayHandle) -> GatewayTestResult:
        try:
            value = self._request("GET", f"/gateways/{handle.external_id}/test", retryable=True)
        except ContextForgeError as exc:
            if exc.code == "gateway_not_found":
                return GatewayTestResult(
                    reachable=False,
                    status="unsupported",
                    detail="Gateway test endpoint unavailable.",
                )
            raise
        if not isinstance(value, dict):
            raise ContextForgeError(
                "gateway_invalid_response", "Gateway test response was invalid."
            )
        return GatewayTestResult(
            reachable=bool(value.get("reachable", value.get("status") in {"ok", "healthy"})),
            status=str(value.get("status", "unknown")),
            detail=str(value.get("detail", ""))[:256],
        )

    def test_gateway_by_slug(self, slug: str) -> GatewayTestResult:
        """Probe one registered gateway without exposing its external ID."""

        handle = self._find(slug)
        if handle is None:
            return GatewayTestResult(
                reachable=False,
                status="missing",
                detail="Connector gateway is not registered.",
            )
        return self.test_gateway(handle)

    def inventory(self) -> SanitizedGatewayInventory:
        capabilities = self.capabilities()
        value = self._request(
            "GET",
            "/gateways",
            params={"limit": 100, "include_pagination": "false"},
            retryable=True,
        )
        entities = (
            value
            if isinstance(value, list)
            else value.get("gateways", [])
            if isinstance(value, dict)
            else []
        )
        inventory: list[dict[str, Any]] = []
        for item in entities if isinstance(entities, list) else []:
            if not isinstance(item, dict):
                continue
            external_id = str(item.get("id", ""))
            inventory.append(
                {
                    "slug": str(item.get("name") or item.get("slug") or ""),
                    "external_id_digest": hashlib.sha256(external_id.encode()).hexdigest(),
                    "url": str(item.get("url", "")),
                    "status": str(item.get("status", "unknown")),
                    "enabled": bool(item.get("enabled", True)),
                }
            )
        return SanitizedGatewayInventory(
            generated_at=datetime.now(UTC), capabilities=capabilities, gateways=tuple(inventory)
        )
