from __future__ import annotations

import os
from collections.abc import Callable
from copy import deepcopy
from functools import wraps
from typing import Annotated, Any, Literal
from uuid import UUID

from jsonschema import Draft202012Validator, ValidationError  # type: ignore[import-untyped]
from mcp.server.mcpserver import MCPServer
from mcp.server.mcpserver.context import Context
from mcp.server.mcpserver.exceptions import ToolError
from mcp_types import Tool as MCPTool
from pydantic import Field, StrictBool, StrictInt, StrictStr

from connectors.rombuilder import ROMbuilderConnector
from packages.connector_kit import (
    ConnectorContext,
    ROMbuilderClient,
    ROMbuilderError,
    ROMbuilderFileTokenProvider,
    ROMbuilderSettings,
    ToolPublication,
)
from packages.connector_kit.rombuilder_schemas import (
    DraftChange,
    DraftRevisionPatch,
    EncounterAuthoringRequest,
    ObjectAuthoringRequest,
    ProgressionAuthoringRequest,
    TrainerAuthoringRequest,
    WarpAuthoringRequest,
    model_mapping,
)
from packages.hub_runtime.rombuilder_managed_inputs import FixedManagedActivationSourceV2

from .catalog_contracts import publish_catalog_contracts
from .common import (
    connector_context,
    load_connector_identity_key,
    load_json_environment,
    request_headers,
)
from .mcp_server import add_operational_routes, add_workflow_prompts, failed_result, run_mcp
from .rombuilder_activation_admission import ROMBUILDER_TOOLS, request_connector_admission

DraftId = Annotated[StrictStr, Field(min_length=1, max_length=300)]
DraftDigest = Annotated[StrictStr, Field(pattern=r"^[0-9a-f]{64}$")]
JobId = Annotated[StrictStr, Field(pattern=r"^build_[0-9]{8}_[0-9]{6}_[0-9a-f]{8}$")]
IdempotencyKey = Annotated[
    StrictStr,
    Field(pattern=r"^[A-Za-z0-9][A-Za-z0-9._:-]{0,199}$"),
]


class _ROMbuilderMCPServer(MCPServer[Any]):
    """Expose and enforce ROMbuilder's reviewed connector contracts at the MCP boundary."""

    def __init__(
        self,
        *args: Any,
        publications: tuple[ToolPublication, ...],
        **kwargs: Any,
    ) -> None:
        super().__init__(*args, **kwargs)
        self._rombuilder_publications = {item.canonical_name: item for item in publications}
        self._rombuilder_input_validators = {
            name: Draft202012Validator(item.input_schema)
            for name, item in self._rombuilder_publications.items()
        }

    async def list_tools(self) -> list[MCPTool]:
        tools = await super().list_tools()
        published: list[MCPTool] = []
        for tool in tools:
            publication = self._rombuilder_publications.get(tool.name)
            if publication is None:
                published.append(tool)
                continue
            published.append(
                tool.model_copy(
                    update={
                        "input_schema": deepcopy(publication.input_schema),
                        "output_schema": deepcopy(publication.output_schema),
                    }
                )
            )
        return published

    async def call_tool(
        self,
        name: str,
        arguments: dict[str, Any],
        context: Context[Any, Any] | None = None,
    ) -> Any:
        validator = self._rombuilder_input_validators.get(name)
        if validator is not None:
            try:
                validator.validate(arguments)
            except (ValidationError, TypeError, ValueError):
                raise ToolError("Invalid ROMbuilder tool arguments") from None
        try:
            return await super().call_tool(name, arguments, context)
        except ToolError as error:
            # Its code tells the caller what to do; the library reduces it to
            # "Error executing tool".
            if isinstance(error.__cause__, ROMbuilderError):
                return failed_result(name, error.__cause__)
            raise


def _truthy(value: str | None) -> bool:
    return str(value or "").strip().lower() in {"1", "true", "yes", "on"}


def build_connector() -> tuple[ROMbuilderConnector, set[str]]:
    bindings = load_json_environment("MCP_CLIENT_BINDINGS_JSON", list)
    allowed_client_ids: set[UUID] = set()
    for binding in bindings:
        if not isinstance(binding, dict):
            raise ValueError("MCP client binding entry is invalid")
        if binding.get("project") != "rombuilder" or binding.get("environment") != "prod":
            continue
        if binding.get("enabled") is not True:
            continue
        try:
            allowed_client_ids.add(UUID(str(binding.get("clientId", ""))))
        except ValueError as exc:
            raise ValueError("enabled ROMbuilder client binding is invalid") from exc
    if not allowed_client_ids:
        raise ValueError("an enabled rombuilder/prod client binding is required")
    settings = ROMbuilderSettings(
        base_url=os.environ["ROMBUILDER_ENDPOINT"],
        status_read_seconds=40.0,
        token_reference=os.environ.get(
            "ROMBUILDER_SERVICE_TOKEN_FILE",
            "/run/secrets/rombuilder_mcp_service_token",
        ),
        allow_insecure_http=_truthy(os.environ.get("ROMBUILDER_ALLOW_INSECURE_HTTP")),
    )
    client = ROMbuilderClient(settings, ROMbuilderFileTokenProvider())
    return ROMbuilderConnector(client, allowed_client_ids=allowed_client_ids), {"rombuilder"}


def build_server() -> MCPServer[Any]:
    connector, projects = build_connector()
    signing_key = load_connector_identity_key()
    server: MCPServer[Any] = _ROMbuilderMCPServer(
        "itworx-rombuilder",
        title="ROMbuilder governed authoring connector",
        version="1.3.0",
        instructions=(
            "Use ROMbuilder read tools first. Prefer typed object, warp, trainer, "
            "encounter and progression proposal tools; proposals are always unapproved drafts. "
            "Use draft.revise or draft.discard only with a fresh review digest. Use "
            "draft.review only after explicit user approval. Chimera builds are "
            "server-owned generated-source builds; never request shell commands, "
            "force controls or original-source writes."
        ),
        publications=connector.tools(),
    )
    add_operational_routes(server, "rombuilder-connector", readiness=connector.readiness)
    add_workflow_prompts(server, "rombuilder")

    def current(context: Context[Any, Any]) -> ConnectorContext:
        headers = request_headers(context)
        current_context = connector_context(headers, projects, signing_key=signing_key)
        # Keep the connector's exact client allowlist ahead of every upstream call.
        connector._client_id(current_context)
        if current_context.client_id is None or current_context.correlation_id is None:
            raise PermissionError("ROMbuilder invocation scope is denied")
        return current_context

    def rombuilder_tool(tool_name: str) -> Callable[[Callable[..., Any]], Any]:
        if tool_name not in ROMBUILDER_TOOLS:
            raise ValueError("ROMbuilder tool registration is not allowlisted")

        def register(handler: Callable[..., Any]) -> Any:
            @wraps(handler)
            async def guarded_handler(*args: Any, **kwargs: Any) -> Any:
                invocation_context = kwargs.get("context")
                if invocation_context is None:
                    invocation_context = next(
                        (
                            value
                            for value in (*args, *kwargs.values())
                            if hasattr(value, "request_context")
                        ),
                        None,
                    )
                if invocation_context is None:
                    raise PermissionError("ROMbuilder invocation context is unavailable")

                def require_fresh_admission() -> None:
                    headers = request_headers(invocation_context)
                    scoped_context = current(invocation_context)
                    if scoped_context.client_id is None or scoped_context.correlation_id is None:
                        raise PermissionError("ROMbuilder invocation scope is denied")
                    snapshot = FixedManagedActivationSourceV2().load_snapshot()
                    request_connector_admission(
                        snapshot,
                        client_id=str(scoped_context.client_id),
                        trace_id=str(scoped_context.correlation_id),
                        tool=tool_name,
                        identity_assertion=headers.get("x-itworx-identity-assertion", "")
                        .strip()
                        .lower(),
                    )

                with connector.client.request_admission_scope(require_fresh_admission):
                    return await handler(*args, **kwargs)

            return server.tool(name=tool_name, structured_output=True)(guarded_handler)

        return register

    @rombuilder_tool("rombuilder.status.get")
    async def status_get(context: Context[Any, Any]) -> dict[str, Any]:
        return connector.status_get(current(context))

    @rombuilder_tool("rombuilder.authoring.search")
    async def authoring_search(
        domain: Literal[
            "maps",
            "objects",
            "warps",
            "trainers",
            "pokemon",
            "items",
            "encounters",
            "progression",
        ],
        context: Context[Any, Any],
        query: Annotated[StrictStr, Field(max_length=300)] = "",
        limit: Annotated[StrictInt, Field(ge=1, le=50)] = 20,
    ) -> dict[str, Any]:
        return connector.authoring_search(
            current(context),
            domain,
            query,
            limit,
        )

    @rombuilder_tool("rombuilder.draft.plan")
    async def draft_plan(
        draft_id: DraftId,
        context: Context[Any, Any],
    ) -> dict[str, Any]:
        return connector.draft_plan(current(context), draft_id)

    @rombuilder_tool("rombuilder.draft.list")
    async def draft_list(
        context: Context[Any, Any],
        limit: Annotated[StrictInt, Field(ge=1, le=100)] = 50,
    ) -> dict[str, Any]:
        return connector.draft_list(current(context), limit=limit)

    @rombuilder_tool("rombuilder.draft.propose")
    async def draft_propose(change: DraftChange, context: Context[Any, Any]) -> dict[str, Any]:
        return connector.draft_propose(current(context), model_mapping(change))

    @rombuilder_tool("rombuilder.authoring.object.propose")
    async def authoring_object_propose(
        request: ObjectAuthoringRequest,
        context: Context[Any, Any],
    ) -> dict[str, Any]:
        return connector.authoring_object_propose(current(context), model_mapping(request))

    @rombuilder_tool("rombuilder.authoring.warp.propose")
    async def authoring_warp_propose(
        request: WarpAuthoringRequest,
        context: Context[Any, Any],
    ) -> dict[str, Any]:
        return connector.authoring_warp_propose(current(context), model_mapping(request))

    @rombuilder_tool("rombuilder.authoring.trainer.propose")
    async def authoring_trainer_propose(
        request: TrainerAuthoringRequest,
        context: Context[Any, Any],
    ) -> dict[str, Any]:
        return connector.authoring_trainer_propose(current(context), model_mapping(request))

    @rombuilder_tool("rombuilder.authoring.encounter.propose")
    async def authoring_encounter_propose(
        request: EncounterAuthoringRequest,
        context: Context[Any, Any],
    ) -> dict[str, Any]:
        return connector.authoring_encounter_propose(current(context), model_mapping(request))

    @rombuilder_tool("rombuilder.authoring.progression.propose")
    async def authoring_progression_propose(
        request: ProgressionAuthoringRequest,
        context: Context[Any, Any],
    ) -> dict[str, Any]:
        return connector.authoring_progression_propose(current(context), model_mapping(request))

    @rombuilder_tool("rombuilder.draft.review")
    async def draft_review(
        draft_id: DraftId,
        expected_digest: DraftDigest,
        approve: StrictBool,
        context: Context[Any, Any],
    ) -> dict[str, Any]:
        return connector.draft_review(current(context), draft_id, expected_digest, approve)

    @rombuilder_tool("rombuilder.draft.revise")
    async def draft_revise(
        draft_id: DraftId,
        expected_digest: DraftDigest,
        patch: DraftRevisionPatch,
        context: Context[Any, Any],
    ) -> dict[str, Any]:
        return connector.draft_revise(
            current(context),
            draft_id,
            expected_digest,
            model_mapping(patch),
        )

    @rombuilder_tool("rombuilder.draft.discard")
    async def draft_discard(
        draft_id: DraftId,
        expected_digest: DraftDigest,
        context: Context[Any, Any],
    ) -> dict[str, Any]:
        return connector.draft_discard(current(context), draft_id, expected_digest)

    @rombuilder_tool("rombuilder.build.status")
    async def build_status(
        context: Context[Any, Any],
        job_id: JobId | None = None,
    ) -> dict[str, Any]:
        return connector.build_status(current(context), job_id)

    @rombuilder_tool("rombuilder.chimera.build.preflight")
    async def chimera_build_preflight(context: Context[Any, Any]) -> dict[str, Any]:
        return connector.chimera_build_preflight(current(context))

    @rombuilder_tool("rombuilder.chimera.build.start")
    async def chimera_build_start(
        idempotency_key: IdempotencyKey,
        context: Context[Any, Any],
        timeout_seconds: Annotated[StrictInt, Field(ge=60, le=3600)] = 3600,
    ) -> dict[str, Any]:
        return connector.chimera_build_start(
            current(context),
            idempotency_key,
            timeout_seconds,
        )

    @rombuilder_tool("rombuilder.build.cancel")
    async def build_cancel(job_id: JobId, context: Context[Any, Any]) -> dict[str, Any]:
        return connector.build_cancel(current(context), job_id)

    @rombuilder_tool("rombuilder.candidate.get")
    async def candidate_get(context: Context[Any, Any]) -> dict[str, Any]:
        return connector.candidate_get(current(context))

    @rombuilder_tool("rombuilder.playtest.status")
    async def playtest_status(context: Context[Any, Any]) -> dict[str, Any]:
        return connector.playtest_status(current(context))

    # The connector publishes the schemas itself; the catalog adds text and hints.
    publish_catalog_contracts(server, "rombuilder", input_schemas=False)
    return server


def run() -> None:
    run_mcp(build_server())
