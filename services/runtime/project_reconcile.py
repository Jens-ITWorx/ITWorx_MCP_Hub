"""Project-only routing reconciliation with preview fingerprints and readback.

The shared Hub lock serializes this helper and its worker, not external writers. The
upstream API has no compare-and-swap; readback detects but cannot prevent a
concurrent external write. No shared gateway or authorization state is mutated.
"""

from __future__ import annotations

import fnmatch
import hashlib
import json
import re
from collections import OrderedDict
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import Any, NoReturn
from uuid import UUID

from sqlalchemy import select

from packages.hub_runtime.rombuilder_activation import VerifiedActivation
from services.control_api.catalog import CatalogLoader
from services.control_api.contextforge import ContextForgeClient
from services.control_api.contextforge.errors import ContextForgeError
from services.control_api.contextforge.models import VirtualServerDesiredState, VirtualServerHandle
from services.control_api.persistence.models import (
    EnvironmentRow,
    ProjectRow,
    VirtualServerRow,
    WorkspaceRow,
)

from .reconcile_lock import ReconcileLockError, reconciliation_lock
from .rombuilder_activation_runtime import (
    ManagedActivationPreview,
    build_rombuilder_activation_guard,
    preview_rombuilder_activation,
)
from .state_sync import (
    APP_ENV,
    CONNECTOR_GATEWAYS,
    PASSTHROUGH_HEADERS,
    _withdraw_rombuilder_and_disable_locally,
    runtime_connector_gateways,
)
from .workflow_prompts import WORKFLOW_PROMPTS

_SUCCEEDED: OrderedDict[tuple[int, str, str], tuple[str, dict[str, Any]]] = OrderedDict()


class ProjectReconcileError(RuntimeError):
    def __init__(self, code: str, message: str) -> None:
        self.code = code
        super().__init__(message)


class _RomBuilderActivationDenied(RuntimeError):
    pass


@contextmanager
def _project_lock(sessions: Any) -> Iterator[None]:
    try:
        with reconciliation_lock(sessions):
            yield
    except ReconcileLockError as exc:
        raise ProjectReconcileError(
            "reconciliation_busy", "Reconciliation is busy; obtain a fresh preview."
        ) from exc


def _reject(code: str) -> NoReturn:
    raise ProjectReconcileError(code, f"Project reconciliation blocked: {code}.")


def _hash(value: Any) -> str:
    return hashlib.sha256(
        json.dumps(value, sort_keys=True, separators=(",", ":")).encode()
    ).hexdigest()


@dataclass
class _Route:
    desired: VirtualServerDesiredState
    current: VirtualServerHandle
    project_id: UUID
    workspace_id: UUID
    environment: str

    @property
    def matches(self) -> bool:
        return (
            self.current.associated_tool_ids == self.desired.associated_tool_ids
            and self.current.associated_prompt_ids == self.desired.associated_prompt_ids
            and self.current.visibility == self.desired.visibility
            and self.current.enabled
        )


@dataclass
class _Plan:
    fingerprint: str
    routes: list[_Route]
    rombuilder_activation: ManagedActivationPreview | None = None

    def view(self) -> dict[str, Any]:
        return {
            "valid": True,
            "scope": "project",
            "planHash": self.fingerprint,
            "errors": [],
            "changes": [
                f"{route.desired.name}: {'noop' if route.matches else 'update'} · "
                f"{len(route.desired.associated_tool_ids)} tools · "
                f"{len(route.desired.associated_prompt_ids)} prompts"
                for route in self.routes
            ],
        }


def _load_rombuilder_preview(sessions: Any) -> ManagedActivationPreview:
    try:
        preview = preview_rombuilder_activation(sessions)
        preview.verified.require_active()
        return preview
    except Exception:
        raise _RomBuilderActivationDenied from None


def _activation_evidence(preview: ManagedActivationPreview | None) -> dict[str, Any] | None:
    if preview is None:
        return None
    verified = preview.verified
    checkpoint = verified.checkpoint
    return {
        "inputsSha256": preview.inputs_sha256,
        "trustSha256": preview.trust_sha256,
        "generation": checkpoint.generation,
        "activationId": checkpoint.activation_id,
        "receiptSha256": checkpoint.receipt_sha256,
        "rollbackReceiptSha256": checkpoint.rollback_receipt_sha256,
        "state": verified.state,
        "expiresAt": verified.expires_at.isoformat(),
    }


def _require_rombuilder_plan_active(sessions: Any, plan: _Plan) -> VerifiedActivation:
    expected = plan.rombuilder_activation
    if expected is None:
        raise _RomBuilderActivationDenied
    try:
        verified = build_rombuilder_activation_guard(sessions).require_active()
        current = _load_rombuilder_preview(sessions)
    except Exception:
        raise _RomBuilderActivationDenied from None
    if (
        verified != expected.verified
        or current.verified != verified
        or current.inputs_sha256 != expected.inputs_sha256
        or current.trust_sha256 != expected.trust_sha256
    ):
        raise _RomBuilderActivationDenied
    return verified


def _plan(
    client: ContextForgeClient,
    sessions: Any,
    catalog_root: Path,
    project: str,
    *,
    rombuilder_activation: ManagedActivationPreview | None = None,
) -> _Plan:
    if not re.fullmatch(r"[a-z0-9][a-z0-9-]{0,62}", project):
        _reject("invalid_scope")
    report = CatalogLoader(catalog_root).load()
    if not report.valid:
        _reject("catalog_invalid")
    documents = {(item.kind, item.slug): item.payload for item in report.documents}
    document = documents.get(("Project", project))
    if document is None:
        _reject("unknown_project")
    assert document is not None
    spec = document["spec"]
    bindings = spec.get("connectorBindings", [])
    definitions = spec.get("virtualServers", [])
    if not definitions or len(definitions) > 16:
        _reject("invalid_scope")
    with sessions() as session:
        projects = list(
            session.scalars(
                select(ProjectRow)
                .join(WorkspaceRow, ProjectRow.workspace_id == WorkspaceRow.id)
                .where(
                    ProjectRow.slug == project,
                    WorkspaceRow.slug == spec["workspace"],
                    WorkspaceRow.status == "active",
                )
            )
        )
        if len(projects) != 1:
            _reject("unknown_project")
        row = projects[0]
        if row.status != "active":
            _reject("disabled_project")
        environments = {
            item.name: item
            for item in session.scalars(
                select(EnvironmentRow).where(
                    EnvironmentRow.workspace_id == row.workspace_id,
                    EnvironmentRow.project_id == row.id,
                )
            )
        }
        servers = {
            item.slug: item
            for item in session.scalars(
                select(VirtualServerRow).where(
                    VirtualServerRow.workspace_id == row.workspace_id,
                    VirtualServerRow.project_id == row.id,
                )
            )
        }
        # A server that left the catalog stays behind, disabled, and serves nothing.
        slugs = {item["slug"] for item in definitions}
        servers = {slug: item for slug, item in servers.items() if item.enabled or slug in slugs}
        if set(servers) != slugs:
            _reject("unregistered_route")
        db_scope = {
            "workspace": str(row.workspace_id),
            "project": str(row.id),
            "status": row.status,
        }
        # Copy scalar values before closing the read-only session.
        registered = []
        for definition in definitions:
            env = environments.get(definition["environment"])
            server = servers[definition["slug"]]
            if env is None or env.status != "active" or not server.enabled:
                _reject("disabled_project")
            if server.environment_id != env.id or not server.gateway_external_id:
                _reject("unregistered_route")
            try:
                same_id = UUID(server.gateway_external_id) == server.id
            except ValueError:
                same_id = False
            if not same_id:
                _reject("route_identity_conflict")
            registered.append((definition, server.id, row.id, row.workspace_id, env.name))
    catalog_evidence: list[Any] = [document]
    inventory: dict[str, tuple[Any, Any]] = {}
    gateway_evidence: dict[str, Any] = {}
    if project == "rombuilder" and APP_ENV != "development":
        if rombuilder_activation is None:
            rombuilder_activation = _load_rombuilder_preview(sessions)
        allowed_gateways = dict(runtime_connector_gateways(rombuilder_activation.verified))
    else:
        allowed_gateways = dict(CONNECTOR_GATEWAYS)
    routes: list[_Route] = []
    for definition, server_id, project_id, workspace_id, env_name in registered:
        connector_types = set()
        for binding in bindings:
            if env_name not in binding.get("environments", []):
                continue
            template = documents.get(("ConnectorTemplate", binding["ref"]))
            if template is None:
                _reject("invalid_connector_binding")
            assert template is not None
            connector_types.add(template["spec"]["connectorType"])
            catalog_evidence.append(template)
        if not connector_types:
            _reject("invalid_connector_binding")
        selected_tools: list[str] = []
        selected_prompts: list[str] = []
        for connector_type in sorted(connector_types):
            gateway_name = f"itworx-{connector_type}"
            if gateway_name not in allowed_gateways:
                _reject("disabled_connector")
            if gateway_name not in inventory:
                gateway = client.registered_gateway(gateway_name)
                if gateway is None or not gateway.snapshot.enabled:
                    _reject("inventory_unavailable")
                assert gateway is not None
                if (
                    gateway.snapshot.url.rstrip("/") != allowed_gateways[gateway_name].rstrip("/")
                    or gateway.snapshot.transport != "STREAMABLEHTTP"
                    or set(gateway.snapshot.passthrough_headers) != set(PASSTHROUGH_HEADERS)
                ):
                    _reject("gateway_contract_drift")
                tools = client.list_gateway_tools(gateway)
                prompts = client.list_gateway_prompts(gateway)
                tool_specs = [
                    item.payload["spec"]
                    for item in report.documents
                    if item.kind == "ToolManifest"
                    and item.payload["spec"].get("connectorType") == connector_type
                ]
                expected = {
                    item.get("connectorToolName", item["canonicalName"]): item
                    for item in tool_specs
                }
                if (
                    not expected
                    or len(expected) != len(tool_specs)
                    or len(tools) != len(expected)
                    or {item.name for item in tools} != set(expected)
                    or len({item.external_id for item in tools}) != len(tools)
                ):
                    _reject("inventory_parity_failed")
                for tool in tools:
                    if (
                        tool.published_name != tool.name
                        or tool.input_schema != expected[tool.name]["inputSchema"]
                    ):
                        _reject("schema_parity_failed")
                expected_prompts = {item[0] for item in WORKFLOW_PROMPTS.get(connector_type, ())}
                if (
                    len(prompts) != len(expected_prompts)
                    or {item.name for item in prompts} != expected_prompts
                ):
                    _reject("prompt_parity_failed")
                catalog_evidence.extend(tool_specs)
                inventory[gateway_name] = tools, prompts
                gateway_evidence[gateway_name] = {
                    "id": gateway.external_id,
                    "snapshot": gateway.snapshot.model_dump(),
                    "tools": [item.model_dump() for item in tools],
                    "prompts": [item.model_dump() for item in prompts],
                }
            tools, prompts = inventory[gateway_name]
            selected_tools.extend(
                item.external_id
                for item in tools
                if any(
                    fnmatch.fnmatchcase(item.name, pattern)
                    for pattern in definition["toolAllowPatterns"]
                )
            )
            selected_prompts.extend(
                item.external_id
                for item in prompts
                if any(
                    fnmatch.fnmatchcase(item.name, pattern)
                    for pattern in definition.get("promptAllowPatterns", [])
                )
            )
        if not selected_tools or (definition.get("promptAllowPatterns") and not selected_prompts):
            _reject("empty_allowlist")
        desired = VirtualServerDesiredState(
            external_id=server_id,
            name=definition["slug"],
            description="ITWorx managed project and environment scoped MCP server",
            associated_tool_ids=tuple(selected_tools),
            associated_prompt_ids=tuple(selected_prompts),
        )
        current = client.registered_virtual_server(server_id, desired.name)
        if current is None or not current.enabled:
            _reject("unregistered_route")
        assert current is not None
        routes.append(_Route(desired, current, project_id, workspace_id, env_name))
    routes.sort(key=lambda item: item.desired.name)
    fingerprint = _hash(
        {
            "scope": db_scope,
            "catalog": sorted(catalog_evidence, key=_hash),
            "gateways": gateway_evidence,
            "routes": [
                {
                    "desired": route.desired.model_dump(mode="json"),
                    "current": route.current.model_dump(mode="json"),
                    "environment": route.environment,
                }
                for route in routes
            ],
            "rombuilderActivation": _activation_evidence(rombuilder_activation),
        }
    )
    return _Plan(fingerprint, routes, rombuilder_activation)


def preview_project(
    client: ContextForgeClient, sessions: Any, catalog_root: Path, project: str
) -> dict[str, Any]:
    with _project_lock(sessions):
        try:
            activation = (
                _load_rombuilder_preview(sessions)
                if project == "rombuilder" and APP_ENV != "development"
                else None
            )
            return _plan(
                client,
                sessions,
                catalog_root,
                project,
                rombuilder_activation=activation,
            ).view()
        except _RomBuilderActivationDenied:
            code = "activation_unavailable"
        except ContextForgeError:
            code = "inventory_unavailable"
        except (ValueError, TypeError, KeyError):
            code = "inventory_invalid"
        except ProjectReconcileError as exc:
            code = exc.code
        return {
            "valid": False,
            "changes": [],
            "errors": [code],
            "planHash": None,
            "scope": "project",
        }


def apply_project(
    client: ContextForgeClient, sessions: Any, catalog_root: Path, project: str, plan_hash: str
) -> dict[str, Any]:
    if not re.fullmatch(r"[0-9a-f]{64}", plan_hash):
        _reject("stale_plan")
    with _project_lock(sessions):
        key = (id(sessions), project, plan_hash)
        write_attempted = False
        rombuilder_production = project == "rombuilder" and APP_ENV != "development"

        def before_rombuilder_write() -> None:
            if rombuilder_production:
                _require_rombuilder_plan_active(sessions, plan)

        try:
            activation = _load_rombuilder_preview(sessions) if rombuilder_production else None
            plan = _plan(
                client,
                sessions,
                catalog_root,
                project,
                rombuilder_activation=activation,
            )
            if rombuilder_production:
                _require_rombuilder_plan_active(sessions, plan)
            previous = _SUCCEEDED.get(key)
            if previous and previous[0] == plan.fingerprint:
                return {**previous[1], "idempotent": True}
            if plan.fingerprint != plan_hash:
                _reject("stale_plan")
            applied = 0
            for route in plan.routes:
                # Recheck external identity immediately before each external write.
                if (
                    client.registered_virtual_server(route.desired.external_id, route.desired.name)
                    != route.current
                ):
                    _reject("stale_plan")
                if not route.matches:
                    write_attempted = True
                    if rombuilder_production:
                        client.update_registered_virtual_server(
                            route.desired,
                            route.current,
                            before_write=before_rombuilder_write,
                        )
                    else:
                        client.update_registered_virtual_server(route.desired, route.current)
                    applied += 1
                readback = client.registered_virtual_server(
                    route.desired.external_id, route.desired.name
                )
                if (
                    readback is None
                    or not _Route(
                        route.desired,
                        readback,
                        route.project_id,
                        route.workspace_id,
                        route.environment,
                    ).matches
                ):
                    _reject("readback_failed")
                if rombuilder_production:
                    _require_rombuilder_plan_active(sessions, plan)
                with sessions() as session, session.begin():
                    server = session.scalar(
                        select(VirtualServerRow).where(
                            VirtualServerRow.id == route.desired.external_id,
                            VirtualServerRow.project_id == route.project_id,
                            VirtualServerRow.workspace_id == route.workspace_id,
                            VirtualServerRow.enabled.is_(True),
                        )
                    )
                    if server is None:
                        _reject("stale_plan")
                    assert server is not None
                    server.gateway_external_id = readback.external_id
                    server.health_state = "healthy"
            post_activation = _load_rombuilder_preview(sessions) if rombuilder_production else None
            post = _plan(
                client,
                sessions,
                catalog_root,
                project,
                rombuilder_activation=post_activation,
            )
            if not all(route.matches for route in post.routes):
                _reject("readback_failed")
            if rombuilder_production:
                _require_rombuilder_plan_active(sessions, post)
            result = {
                "accepted": True,
                "message": "Project catalog reconciliation completed and verified.",
                "status": "succeeded",
                "scope": "project",
                "planHash": plan_hash,
                "appliedCount": applied,
                "idempotent": False,
                "atomicity": "hub-lock-and-readback",
            }
            _SUCCEEDED[key] = post.fingerprint, result
            while len(_SUCCEEDED) > 128:
                _SUCCEEDED.popitem(last=False)
            return result
        except _RomBuilderActivationDenied:
            cleanup_ok = _withdraw_rombuilder_and_disable_locally(client, sessions)
            code = "activation_unavailable" if cleanup_ok else "activation_cleanup_failed"
            raise ProjectReconcileError(
                code,
                "ROMbuilder activation is unavailable; obtain a fresh preview after recovery.",
            ) from None
        except ContextForgeError as exc:
            raise ProjectReconcileError(
                "partial_apply" if write_attempted else "inventory_unavailable",
                "Project route apply requires a fresh preview.",
            ) from exc
        except (ValueError, TypeError, KeyError) as exc:
            raise ProjectReconcileError(
                "partial_apply" if write_attempted else "inventory_invalid",
                "Project route evidence is invalid; obtain a fresh preview.",
            ) from exc
