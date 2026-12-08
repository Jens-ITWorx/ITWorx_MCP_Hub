"""Governed MCP connector for ROMbuilder automation."""

from __future__ import annotations

import json
import math
import re
from collections.abc import Callable, Mapping
from datetime import UTC, datetime
from typing import Any
from uuid import UUID

from packages.connector_kit import ConnectorContext, ResourcePublication, ToolPublication
from packages.connector_kit.redaction import redact_sensitive_text
from packages.connector_kit.rombuilder import ROMbuilderClient, ROMbuilderError
from packages.connector_kit.rombuilder_schemas import (
    DRAFT_CHANGE_ADAPTER,
    DraftRevisionPatch,
    EncounterAuthoringRequest,
    ObjectAuthoringRequest,
    ProgressionAuthoringRequest,
    TrainerAuthoringRequest,
    WarpAuthoringRequest,
    input_schema,
    model_schema,
)
from packages.hub_policy import Governance, governed_tool

MAX_PUBLIC_OUTPUT_BYTES = 262144
MAX_OUTPUT_DEPTH = 8
MAX_OUTPUT_ITEMS = 100
MAX_OUTPUT_STRING_BYTES = 4096
_SECRET_KEY_PARTS = (
    "accesskey",
    "accesstoken",
    "apikey",
    "authorization",
    "bearer",
    "credential",
    "password",
    "passwd",
    "privatekey",
    "refreshtoken",
    "secret",
    "servicetoken",
    "token",
)
_AUTH_CREDENTIAL_RE = re.compile(r"(?i)\b(?:authorization\s*[:=]\s*)?(?:bearer|basic)\s+[^\s,;]+")


def _sanitize_output(value: Any, *, depth: int = 0) -> tuple[Any, bool]:
    if depth >= MAX_OUTPUT_DEPTH:
        return "<truncated>", True
    if isinstance(value, Mapping):
        output_mapping: dict[str, Any] = {}
        truncated = len(value) > MAX_OUTPUT_ITEMS
        for key, child in list(value.items())[:MAX_OUTPUT_ITEMS]:
            if not isinstance(key, str) or len(key) > 256:
                truncated = True
                continue
            normalized = re.sub(r"[^a-z0-9]", "", key.casefold())
            if any(part in normalized for part in _SECRET_KEY_PARTS):
                continue
            sanitized, child_truncated = _sanitize_output(child, depth=depth + 1)
            output_mapping[key] = sanitized
            truncated = truncated or child_truncated
        return output_mapping, truncated
    if isinstance(value, list | tuple):
        output_list: list[Any] = []
        truncated = len(value) > MAX_OUTPUT_ITEMS
        for child in value[:MAX_OUTPUT_ITEMS]:
            sanitized, child_truncated = _sanitize_output(child, depth=depth + 1)
            output_list.append(sanitized)
            truncated = truncated or child_truncated
        return output_list, truncated
    if isinstance(value, str):
        truncated = len(value.encode("utf-8")) > MAX_OUTPUT_STRING_BYTES
        redacted = _AUTH_CREDENTIAL_RE.sub("Authorization: <redacted>", value)
        return redact_sensitive_text(redacted, max_bytes=MAX_OUTPUT_STRING_BYTES), truncated
    if value is None or isinstance(value, bool | int | float):
        if isinstance(value, float) and not math.isfinite(value):
            return "<omitted>", True
        return value, False
    return "<omitted>", True


class ROMbuilderConnector:
    connector_type = "rombuilder"
    version = "1.3.0"
    READINESS_CLIENT_ID = "itworx-mcp-hub:rombuilder:readiness"

    def __init__(
        self,
        client: ROMbuilderClient,
        governance: Governance | None = None,
        *,
        allowed_client_ids: set[UUID] | frozenset[UUID],
    ) -> None:
        if not allowed_client_ids:
            raise ValueError("at least one enabled ROMbuilder production client is required")
        self.client = client
        self.governance = governance
        self.allowed_client_ids = frozenset(allowed_client_ids)

    def _client_id(self, context: ConnectorContext) -> str:
        if context.project_slug != "rombuilder" or context.environment != "prod":
            raise PermissionError("ROMbuilder invocation scope is denied")
        if context.client_id is None or context.client_id not in self.allowed_client_ids:
            raise PermissionError("ROMbuilder caller is not an enabled production client")
        return f"itworx-mcp-hub:{context.project_slug}:{context.client_id or 'anonymous'}"

    def _envelope(
        self,
        context: ConnectorContext,
        data: Any,
        *,
        source: str = "rombuilder",
        truncated: bool = False,
        warnings: tuple[str, ...] = (),
    ) -> dict[str, Any]:
        safe_data, data_truncated = _sanitize_output(data)
        safe_source, source_truncated = _sanitize_output(source)
        safe_warnings, warnings_truncated = _sanitize_output(warnings)
        result = {
            "data": data,
            "meta": {
                "project": context.project_slug,
                "environment": context.environment,
                "source": safe_source,
                "truncated": truncated or data_truncated or source_truncated or warnings_truncated,
                "nextCursor": None,
                "generatedAt": datetime.now(UTC).isoformat(),
            },
            "warnings": safe_warnings,
        }
        result["data"] = safe_data
        try:
            encoded_size = len(
                json.dumps(result, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
            )
        except (TypeError, ValueError) as exc:
            raise ROMbuilderError(
                "ROMBUILDER_OUTPUT_INVALID", "ROMbuilder output is invalid"
            ) from exc
        if encoded_size > MAX_PUBLIC_OUTPUT_BYTES:
            raise ROMbuilderError(
                "ROMBUILDER_OUTPUT_TOO_LARGE", "ROMbuilder output exceeds its public budget"
            )
        return result

    @governed_tool("rombuilder.status.get")
    def status_get(self, context: ConnectorContext) -> dict[str, Any]:
        payload = self.client.status(
            self._client_id(context), correlation_id=context.correlation_id
        )
        data = {
            "status": payload.get("status"),
            "drafts": payload.get("drafts") or {},
            "builds": payload.get("builds") or {},
            "workspace": payload.get("workspace") or {},
            "candidate": payload.get("candidate") or {},
            "rom": payload.get("rom") or {},
            "playtest": payload.get("playtest") or {},
        }
        return self._envelope(context, data)

    @governed_tool("rombuilder.authoring.search")
    def authoring_search(
        self,
        context: ConnectorContext,
        domain: str,
        query: str = "",
        limit: int = 20,
    ) -> dict[str, Any]:
        payload = self.client.authoring_search(
            self._client_id(context),
            domain,
            query=query,
            limit=limit,
            correlation_id=context.correlation_id,
        )
        items = payload.get("items") if isinstance(payload.get("items"), list) else []
        return self._envelope(
            context,
            {
                "status": payload.get("status"),
                "domain": payload.get("domain"),
                "query": payload.get("query"),
                "suggestedTargetType": payload.get("suggestedTargetType"),
                "count": payload.get("count"),
                "items": items,
                "summary": payload.get("summary") or {},
                "blockers": payload.get("blockers") or [],
                "truncated": payload.get("truncated") is True,
            },
            source=f"rombuilder:authoring:{domain}",
            truncated=payload.get("truncated") is True,
        )

    @governed_tool("rombuilder.draft.plan")
    def draft_plan(
        self,
        context: ConnectorContext,
        draft_id: str,
    ) -> dict[str, Any]:
        payload = self.client.draft_plan(
            self._client_id(context),
            draft_id,
            correlation_id=context.correlation_id,
        )
        return self._envelope(
            context,
            {
                "status": payload.get("status"),
                "plan": payload.get("plan"),
            },
            source=f"rombuilder:draft-plan:{draft_id}",
        )

    @governed_tool("rombuilder.draft.list")
    def draft_list(self, context: ConnectorContext, limit: int = 50) -> dict[str, Any]:
        if not 1 <= limit <= 100:
            raise ValueError("limit must be between 1 and 100")
        payload = self.client.drafts(
            self._client_id(context), correlation_id=context.correlation_id
        )
        raw_changes = payload.get("changes")
        changes: list[Any] = raw_changes if isinstance(raw_changes, list) else []
        data = {
            "status": payload.get("status"),
            "summary": payload.get("summary") or {},
            "changes": changes[:limit],
            "truncated": len(changes) > limit,
        }
        return self._envelope(context, data, truncated=len(changes) > limit)

    @governed_tool("rombuilder.draft.propose")
    def draft_propose(
        self,
        context: ConnectorContext,
        change: Mapping[str, Any],
    ) -> dict[str, Any]:
        payload = self.client.propose_draft(
            self._client_id(context),
            change,
            correlation_id=context.correlation_id,
        )
        return self._envelope(
            context,
            {
                "status": payload.get("status"),
                "change": payload.get("change"),
                "summary": payload.get("summary") or {},
            },
            source="rombuilder:draft",
        )

    def _typed_authoring_propose(
        self,
        context: ConnectorContext,
        target: str,
        request: Mapping[str, Any],
    ) -> dict[str, Any]:
        payload = self.client.propose_typed_authoring(
            self._client_id(context),
            target,
            request,
            correlation_id=context.correlation_id,
        )
        return self._envelope(
            context,
            {
                "status": payload.get("status"),
                "change": payload.get("change"),
                "summary": payload.get("summary") or {},
                "typedAuthoring": payload.get("typedAuthoring") or {},
            },
            source=f"rombuilder:authoring:{target}",
        )

    @governed_tool("rombuilder.authoring.object.propose")
    def authoring_object_propose(
        self,
        context: ConnectorContext,
        request: Mapping[str, Any],
    ) -> dict[str, Any]:
        return self._typed_authoring_propose(context, "object", request)

    @governed_tool("rombuilder.authoring.warp.propose")
    def authoring_warp_propose(
        self,
        context: ConnectorContext,
        request: Mapping[str, Any],
    ) -> dict[str, Any]:
        return self._typed_authoring_propose(context, "warp", request)

    @governed_tool("rombuilder.authoring.trainer.propose")
    def authoring_trainer_propose(
        self,
        context: ConnectorContext,
        request: Mapping[str, Any],
    ) -> dict[str, Any]:
        return self._typed_authoring_propose(context, "trainer", request)

    @governed_tool("rombuilder.authoring.encounter.propose")
    def authoring_encounter_propose(
        self,
        context: ConnectorContext,
        request: Mapping[str, Any],
    ) -> dict[str, Any]:
        return self._typed_authoring_propose(context, "encounter", request)

    @governed_tool("rombuilder.authoring.progression.propose")
    def authoring_progression_propose(
        self,
        context: ConnectorContext,
        request: Mapping[str, Any],
    ) -> dict[str, Any]:
        payload = self.client.propose_progression_authoring(
            self._client_id(context),
            request,
            correlation_id=context.correlation_id,
        )
        return self._envelope(
            context,
            {
                "status": payload.get("status"),
                "change": payload.get("change"),
                "summary": payload.get("summary") or {},
                "typedAuthoring": payload.get("typedAuthoring") or {},
            },
            source="rombuilder:authoring:progression",
        )

    @governed_tool("rombuilder.draft.review")
    def draft_review(
        self,
        context: ConnectorContext,
        draft_id: str,
        expected_digest: str,
        approve: bool,
    ) -> dict[str, Any]:
        payload = self.client.review_draft(
            self._client_id(context),
            draft_id,
            expected_digest,
            approve=approve,
            correlation_id=context.correlation_id,
        )
        return self._envelope(
            context,
            {
                "status": payload.get("status"),
                "change": payload.get("change"),
                "summary": payload.get("summary") or {},
            },
            source=f"rombuilder:draft:{draft_id}",
        )

    @governed_tool("rombuilder.draft.revise")
    def draft_revise(
        self,
        context: ConnectorContext,
        draft_id: str,
        expected_digest: str,
        patch: Mapping[str, Any],
    ) -> dict[str, Any]:
        payload = self.client.revise_draft(
            self._client_id(context),
            draft_id,
            expected_digest,
            patch,
            correlation_id=context.correlation_id,
        )
        return self._envelope(
            context,
            {
                "status": payload.get("status"),
                "change": payload.get("change"),
                "summary": payload.get("summary") or {},
            },
            source=f"rombuilder:draft:{draft_id}",
        )

    @governed_tool("rombuilder.draft.discard")
    def draft_discard(
        self,
        context: ConnectorContext,
        draft_id: str,
        expected_digest: str,
    ) -> dict[str, Any]:
        payload = self.client.discard_draft(
            self._client_id(context),
            draft_id,
            expected_digest,
            correlation_id=context.correlation_id,
        )
        return self._envelope(
            context,
            {
                "status": payload.get("status"),
                "draftId": payload.get("draftId") or draft_id,
                "summary": payload.get("summary") or {},
            },
            source=f"rombuilder:draft:{draft_id}",
        )

    @governed_tool("rombuilder.build.status")
    def build_status(
        self,
        context: ConnectorContext,
        job_id: str | None = None,
    ) -> dict[str, Any]:
        payload = self.client.builds(
            self._client_id(context),
            job_id,
            correlation_id=context.correlation_id,
        )
        if job_id:
            data = {"status": payload.get("status"), "job": payload.get("job")}
        else:
            raw_jobs = payload.get("jobs")
            jobs: list[Any] = raw_jobs if isinstance(raw_jobs, list) else []
            data = {
                "status": payload.get("status"),
                "summary": payload.get("summary") or {},
                "jobs": jobs[:50],
                "truncated": len(jobs) > 50,
            }
        return self._envelope(
            context,
            data,
            source=f"rombuilder:build:{job_id}" if job_id else "rombuilder:builds",
            truncated=bool(data.get("truncated")),
        )

    @governed_tool("rombuilder.chimera.build.preflight")
    def chimera_build_preflight(self, context: ConnectorContext) -> dict[str, Any]:
        payload = self.client.chimera_build_preflight(
            self._client_id(context),
            correlation_id=context.correlation_id,
        )
        return self._envelope(
            context,
            {
                "status": payload.get("status"),
                "queueDigest": payload.get("queueDigest"),
                "summary": payload.get("summary") or {},
                "unapprovedDraftIds": payload.get("unapprovedDraftIds") or [],
                "buildProfile": payload.get("buildProfile"),
                "blockers": payload.get("blockers") or [],
            },
            source="rombuilder:chimera-preflight",
        )

    @governed_tool("rombuilder.chimera.build.start")
    def chimera_build_start(
        self,
        context: ConnectorContext,
        idempotency_key: str,
        timeout_seconds: int = 3600,
    ) -> dict[str, Any]:
        payload = self.client.start_chimera_build(
            self._client_id(context),
            idempotency_key,
            timeout_seconds=timeout_seconds,
            correlation_id=context.correlation_id,
        )
        return self._envelope(
            context,
            {
                "status": payload.get("status"),
                "workspace": payload.get("workspace") or {},
                "job": payload.get("job"),
                "idempotentReplay": payload.get("idempotent_replay") is True,
            },
            source="rombuilder:chimera-build",
        )

    @governed_tool("rombuilder.build.cancel")
    def build_cancel(self, context: ConnectorContext, job_id: str) -> dict[str, Any]:
        payload = self.client.cancel_build(
            self._client_id(context),
            job_id,
            correlation_id=context.correlation_id,
        )
        return self._envelope(
            context,
            {"status": payload.get("status"), "job": payload.get("job")},
            source=f"rombuilder:build:{job_id}",
        )

    @governed_tool("rombuilder.candidate.get")
    def candidate_get(self, context: ConnectorContext) -> dict[str, Any]:
        payload = self.client.candidate(
            self._client_id(context), correlation_id=context.correlation_id
        )
        return self._envelope(
            context,
            {
                "status": payload.get("status"),
                "summary": payload.get("summary") or {},
                "candidate": payload.get("candidate"),
                "blockers": payload.get("blockers") or [],
            },
            source="rombuilder:candidate",
        )

    @governed_tool("rombuilder.playtest.status")
    def playtest_status(self, context: ConnectorContext) -> dict[str, Any]:
        payload = self.client.playtest_status(
            self._client_id(context), correlation_id=context.correlation_id
        )
        return self._envelope(
            context,
            {
                "status": payload.get("status"),
                "summary": payload.get("summary") or {},
                "latestRom": payload.get("latest_rom"),
                "qualification": payload.get("qualification") or {},
                "blockers": payload.get("blockers") or [],
                "warnings": payload.get("warnings") or [],
            },
            source="rombuilder:playtest",
        )

    def tools(self) -> tuple[ToolPublication, ...]:
        return ROMBUILDER_TOOLS

    def resources(self) -> tuple[ResourcePublication, ...]:
        return ()

    def invoke(self, tool: str, context: ConnectorContext, **arguments: Any) -> dict[str, Any]:
        methods: dict[str, Callable[..., dict[str, Any]]] = {
            "rombuilder.status.get": self.status_get,
            "rombuilder.authoring.search": self.authoring_search,
            "rombuilder.draft.list": self.draft_list,
            "rombuilder.draft.plan": self.draft_plan,
            "rombuilder.draft.propose": self.draft_propose,
            "rombuilder.authoring.object.propose": self.authoring_object_propose,
            "rombuilder.authoring.warp.propose": self.authoring_warp_propose,
            "rombuilder.authoring.trainer.propose": self.authoring_trainer_propose,
            "rombuilder.authoring.encounter.propose": self.authoring_encounter_propose,
            "rombuilder.authoring.progression.propose": self.authoring_progression_propose,
            "rombuilder.draft.review": self.draft_review,
            "rombuilder.draft.revise": self.draft_revise,
            "rombuilder.draft.discard": self.draft_discard,
            "rombuilder.build.status": self.build_status,
            "rombuilder.chimera.build.preflight": self.chimera_build_preflight,
            "rombuilder.chimera.build.start": self.chimera_build_start,
            "rombuilder.build.cancel": self.build_cancel,
            "rombuilder.candidate.get": self.candidate_get,
            "rombuilder.playtest.status": self.playtest_status,
        }
        method = methods.get(tool)
        if method is None:
            raise ValueError("unknown ROMbuilder tool")
        return method(context, **arguments)

    def health(self) -> dict[str, Any]:
        return {
            "status": "healthy",
            "component": "rombuilder-connector",
            "readOnly": False,
        }

    def readiness(self) -> dict[str, Any]:
        snapshot = {
            "component": "rombuilder-connector",
            "upstream": "rombuilder",
            "readOnly": False,
        }
        try:
            self.client.readiness_probe(self.READINESS_CLIENT_ID)
        except ROMbuilderError as exc:
            snapshot["status"] = (
                "degraded"
                if exc.code
                in {
                    "ROMBUILDER_ACCESS_DENIED",
                    "ROMBUILDER_INVALID_RESPONSE",
                    "ROMBUILDER_NOT_READY",
                }
                else "unavailable"
            )
            snapshot["reason"] = exc.code
            return snapshot
        except Exception:
            snapshot["status"] = "unavailable"
            snapshot["reason"] = "ROMBUILDER_READINESS_FAILED"
            return snapshot
        snapshot["status"] = "ready"
        return snapshot


_EMPTY = {"type": "object", "additionalProperties": False, "properties": {}}
_OUTPUT = {"type": "object"}
_DRAFT_CHANGE_SCHEMA = DRAFT_CHANGE_ADAPTER.json_schema()
_TYPED_AUTHORING_SCHEMAS = {
    "object": model_schema(ObjectAuthoringRequest),
    "warp": model_schema(WarpAuthoringRequest),
    "trainer": model_schema(TrainerAuthoringRequest),
    "encounter": model_schema(EncounterAuthoringRequest),
}
_PROGRESSION_SCHEMA = model_schema(ProgressionAuthoringRequest)
_DRAFT_PATCH_SCHEMA = model_schema(DraftRevisionPatch)
_DRAFT_PATCH_DEFS = _DRAFT_PATCH_SCHEMA.pop("$defs", {})


_INPUTS: dict[str, dict[str, Any]] = {
    "rombuilder.status.get": _EMPTY,
    "rombuilder.authoring.search": {
        "type": "object",
        "additionalProperties": False,
        "properties": {
            "domain": {
                "type": "string",
                "enum": [
                    "maps",
                    "objects",
                    "warps",
                    "trainers",
                    "pokemon",
                    "items",
                    "encounters",
                    "progression",
                ],
            },
            "query": {"type": "string", "maxLength": 300},
            "limit": {"type": "integer", "minimum": 1, "maximum": 50},
        },
        "required": ["domain"],
    },
    "rombuilder.draft.plan": {
        "type": "object",
        "additionalProperties": False,
        "properties": {"draft_id": {"type": "string", "minLength": 1, "maxLength": 300}},
        "required": ["draft_id"],
    },
    "rombuilder.draft.list": {
        "type": "object",
        "additionalProperties": False,
        "properties": {"limit": {"type": "integer", "minimum": 1, "maximum": 100}},
    },
    "rombuilder.draft.propose": {
        **input_schema("change", _DRAFT_CHANGE_SCHEMA),
    },
    "rombuilder.authoring.object.propose": {
        **input_schema("request", _TYPED_AUTHORING_SCHEMAS["object"]),
    },
    "rombuilder.authoring.warp.propose": {
        **input_schema("request", _TYPED_AUTHORING_SCHEMAS["warp"]),
    },
    "rombuilder.authoring.trainer.propose": {
        **input_schema("request", _TYPED_AUTHORING_SCHEMAS["trainer"]),
    },
    "rombuilder.authoring.encounter.propose": {
        **input_schema("request", _TYPED_AUTHORING_SCHEMAS["encounter"]),
    },
    "rombuilder.authoring.progression.propose": {
        **input_schema("request", _PROGRESSION_SCHEMA),
    },
    "rombuilder.draft.review": {
        "type": "object",
        "additionalProperties": False,
        "properties": {
            "draft_id": {"type": "string", "minLength": 1, "maxLength": 300},
            "expected_digest": {"type": "string", "pattern": "^[0-9a-f]{64}$"},
            "approve": {"type": "boolean"},
        },
        "required": ["draft_id", "expected_digest", "approve"],
    },
    "rombuilder.draft.revise": {
        "type": "object",
        "additionalProperties": False,
        "$defs": _DRAFT_PATCH_DEFS,
        "properties": {
            "draft_id": {"type": "string", "minLength": 1, "maxLength": 300},
            "expected_digest": {"type": "string", "pattern": "^[0-9a-f]{64}$"},
            "patch": _DRAFT_PATCH_SCHEMA,
        },
        "required": ["draft_id", "expected_digest", "patch"],
    },
    "rombuilder.draft.discard": {
        "type": "object",
        "additionalProperties": False,
        "properties": {
            "draft_id": {"type": "string", "minLength": 1, "maxLength": 300},
            "expected_digest": {"type": "string", "pattern": "^[0-9a-f]{64}$"},
        },
        "required": ["draft_id", "expected_digest"],
    },
    "rombuilder.build.status": {
        "type": "object",
        "additionalProperties": False,
        "properties": {
            "job_id": {
                "type": ["string", "null"],
                "pattern": "^build_[0-9]{8}_[0-9]{6}_[0-9a-f]{8}$",
            }
        },
    },
    "rombuilder.chimera.build.preflight": _EMPTY,
    "rombuilder.chimera.build.start": {
        "type": "object",
        "additionalProperties": False,
        "properties": {
            "idempotency_key": {
                "type": "string",
                "pattern": "^[A-Za-z0-9][A-Za-z0-9._:-]{0,199}$",
            },
            "timeout_seconds": {"type": "integer", "minimum": 60, "maximum": 3600},
        },
        "required": ["idempotency_key"],
    },
    "rombuilder.build.cancel": {
        "type": "object",
        "additionalProperties": False,
        "properties": {
            "job_id": {
                "type": "string",
                "pattern": "^build_[0-9]{8}_[0-9]{6}_[0-9a-f]{8}$",
            }
        },
        "required": ["job_id"],
    },
    "rombuilder.candidate.get": _EMPTY,
    "rombuilder.playtest.status": _EMPTY,
}

_READ_ONLY = {
    "rombuilder.status.get",
    "rombuilder.authoring.search",
    "rombuilder.draft.list",
    "rombuilder.draft.plan",
    "rombuilder.build.status",
    "rombuilder.chimera.build.preflight",
    "rombuilder.candidate.get",
    "rombuilder.playtest.status",
}

ROMBUILDER_TOOLS = tuple(
    ToolPublication(
        canonical_name=name,
        version="1.0.0",
        connector_type="rombuilder",
        read_only=name in _READ_ONLY,
        risk_class="R1" if name in _READ_ONLY else "R2",
        input_schema=_INPUTS[name],
        output_schema=_OUTPUT,
        required_scopes=(
            ("project:{project}:read",) if name in _READ_ONLY else ("project:{project}:write",)
        ),
    )
    for name in (
        "rombuilder.status.get",
        "rombuilder.authoring.search",
        "rombuilder.draft.list",
        "rombuilder.draft.plan",
        "rombuilder.draft.propose",
        "rombuilder.authoring.object.propose",
        "rombuilder.authoring.warp.propose",
        "rombuilder.authoring.trainer.propose",
        "rombuilder.authoring.encounter.propose",
        "rombuilder.authoring.progression.propose",
        "rombuilder.draft.review",
        "rombuilder.draft.revise",
        "rombuilder.draft.discard",
        "rombuilder.build.status",
        "rombuilder.chimera.build.preflight",
        "rombuilder.chimera.build.start",
        "rombuilder.build.cancel",
        "rombuilder.candidate.get",
        "rombuilder.playtest.status",
    )
)
