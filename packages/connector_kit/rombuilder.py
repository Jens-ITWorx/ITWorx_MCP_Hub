"""Typed client for the ROMbuilder governed automation API."""

from __future__ import annotations

import ipaddress
import json
import re
from collections.abc import Callable, Iterator, Mapping
from contextlib import contextmanager
from contextvars import ContextVar
from pathlib import Path
from typing import Any, Protocol, cast
from urllib.parse import urlparse

import httpx
from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    ValidationError,
    field_validator,
    model_validator,
)

from .rombuilder_schemas import (
    DRAFT_CHANGE_ADAPTER,
    SOURCE_COLLECTION_TARGETS,
    TARGET_RECORD_MODELS,
    TYPED_AUTHORING_MODELS,
    DraftRevisionPatch,
    model_mapping,
    validate_model_mapping,
)

CORRELATION_ID = re.compile(r"^[A-Za-z0-9._:-]{1,128}$")
JOB_ID = re.compile(r"^build_[0-9]{8}_[0-9]{6}_[0-9a-f]{8}$")
DRAFT_ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:/-]{0,299}$")
IDEMPOTENCY_KEY = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]{0,199}$")
AUTHORING_DOMAINS = {
    "maps",
    "objects",
    "warps",
    "trainers",
    "pokemon",
    "items",
    "encounters",
    "progression",
}
SAFE_UPSTREAM_ERROR_CODES = frozenset(
    {
        "capability_denied",
        "content_length_required",
        "diagnostics_denied",
        "invalid_content_length",
        "invalid_json",
        "invalid_request_body",
        "legacy_get_action_migrated",
        "malformed_json",
        "method_not_allowed",
        "request_body_too_large",
        "route_not_found",
        "validation_failed",
    }
)


def _redact_exact_secret(value: Any, secret: str) -> Any:
    """Remove the exact service token from every upstream JSON string and key."""
    if not secret:
        return value
    pending: list[Any] = [value]
    while pending:
        current = pending.pop()
        if isinstance(current, dict):
            redacted_items: list[tuple[Any, Any]] = []
            for key, child in current.items():
                safe_key = key.replace(secret, "<redacted>") if isinstance(key, str) else key
                if isinstance(child, str):
                    child = child.replace(secret, "<redacted>")
                elif isinstance(child, dict | list):
                    pending.append(child)
                redacted_items.append((safe_key, child))
            current.clear()
            current.update(redacted_items)
        elif isinstance(current, list):
            for index, child in enumerate(current):
                if isinstance(child, str):
                    current[index] = child.replace(secret, "<redacted>")
                elif isinstance(child, dict | list):
                    pending.append(child)
    return value


def _safe_upstream_error_code(payload: Any) -> str:
    if not isinstance(payload, dict):
        return "rejected"
    error = payload.get("error")
    candidate = error.get("code") if isinstance(error, dict) else None
    if candidate is None:
        candidate = payload.get("status")
    if isinstance(candidate, str) and candidate in SAFE_UPSTREAM_ERROR_CODES:
        return candidate
    return "rejected"


class ROMbuilderError(RuntimeError):
    def __init__(self, code: str, message: str) -> None:
        self.code = code
        super().__init__(message)


def _private_http_hostname(hostname: str) -> bool:
    host = str(hostname or "").strip().casefold()
    if not host or host in {"metadata", "metadata.google.internal"}:
        return False
    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        return host.endswith((".internal", ".local", ".lan", ".home.arpa"))
    return bool(address.is_private and not address.is_loopback and not address.is_link_local)


class ROMbuilderSettings(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    base_url: str = Field(min_length=1, max_length=2048)
    token_reference: str = Field(min_length=1, max_length=512)
    timeout_seconds: float = Field(default=20.0, gt=0, le=120)
    status_read_seconds: float | None = Field(default=None, gt=0, le=45)
    max_response_bytes: int = Field(default=262144, ge=1024, le=4 * 1024 * 1024)
    allow_insecure_http: bool = False

    @field_validator("base_url")
    @classmethod
    def validate_base_url(cls, value: str) -> str:
        parsed = urlparse(value.strip().rstrip("/"))
        if parsed.scheme not in {"https", "http"} or not parsed.hostname:
            raise ValueError("ROMbuilder base_url must be an absolute HTTP(S) URL")
        if parsed.username or parsed.password or parsed.query or parsed.fragment:
            raise ValueError("ROMbuilder base_url must not contain credentials or query data")
        if (parsed.hostname or "").casefold() in {
            "localhost",
            "metadata",
            "metadata.google.internal",
        }:
            raise ValueError("ROMbuilder base_url host is not allowed")
        return value.strip().rstrip("/")

    @model_validator(mode="after")
    def validate_transport_and_secret(self) -> ROMbuilderSettings:
        parsed = urlparse(self.base_url)
        if parsed.scheme != "https":
            if not self.allow_insecure_http:
                raise ValueError(
                    "ROMbuilder base_url must use HTTPS unless private-network HTTP "
                    "is explicitly enabled"
                )
            if not _private_http_hostname(parsed.hostname or ""):
                raise ValueError("plain HTTP ROMbuilder targets must be private/internal")
        if not self.token_reference.startswith(("docker-secret://", "/run/secrets/")):
            raise ValueError("token_reference must name a mounted secret")
        return self


class TokenProvider(Protocol):
    def get_token(self, reference: str) -> str: ...


class FileTokenProvider:
    def get_token(self, reference: str) -> str:
        path = (
            Path("/run/secrets") / reference.removeprefix("docker-secret://")
            if reference.startswith("docker-secret://")
            else Path(reference)
        )
        root = Path("/run/secrets").resolve()
        try:
            resolved = path.resolve()
            resolved.relative_to(root)
        except (OSError, ValueError) as exc:
            raise ROMbuilderError(
                "ROMBUILDER_SECRET_REFERENCE_INVALID",
                "ROMbuilder secret reference is outside /run/secrets",
            ) from exc
        try:
            token = resolved.read_text(encoding="utf-8").strip()
        except OSError as exc:
            raise ROMbuilderError(
                "ROMBUILDER_SECRET_UNAVAILABLE",
                "configured ROMbuilder service token is unavailable",
            ) from exc
        if len(token) < 32 or len(token) > 4096 or any(ord(char) < 0x20 for char in token):
            raise ROMbuilderError(
                "ROMBUILDER_SECRET_INVALID",
                "configured ROMbuilder token is invalid",
            )
        return token


class StaticTokenProvider:
    def __init__(self, token: str) -> None:
        self._token = token

    def get_token(self, reference: str) -> str:
        if not reference.startswith(("docker-secret://", "/run/secrets/")):
            raise ROMbuilderError("ROMBUILDER_SECRET_REFERENCE_INVALID", "invalid secret reference")
        return self._token


class ROMbuilderClient:
    def __init__(
        self,
        settings: ROMbuilderSettings,
        token_provider: TokenProvider,
        *,
        transport: httpx.BaseTransport | None = None,
    ) -> None:
        self.settings = settings
        self._token_provider = token_provider
        self._client = httpx.Client(
            base_url=f"{settings.base_url}/api/automation/v1",
            timeout=settings.timeout_seconds,
            follow_redirects=False,
            transport=transport,
        )
        self._request_admission_guard: ContextVar[Callable[[], None] | None] = ContextVar(
            f"rombuilder_request_admission_guard_{id(self)}", default=None
        )

    @contextmanager
    def request_admission_scope(self, guard: Callable[[], None]) -> Iterator[None]:
        """Require a fixed caller-supplied admission check before each HTTP request."""
        if not callable(guard):
            raise TypeError("request admission guard must be callable")
        token = self._request_admission_guard.set(guard)
        try:
            yield
        finally:
            self._request_admission_guard.reset(token)

    def close(self) -> None:
        self._client.close()

    def _request(
        self,
        client_id: str,
        method: str,
        path: str,
        *,
        params: Mapping[str, str] | None = None,
        json_body: Mapping[str, Any] | None = None,
        correlation_id: str | None = None,
        timeout: float | httpx.Timeout | None = None,
    ) -> dict[str, Any]:
        token = self._token_provider.get_token(self.settings.token_reference)
        headers = {
            "X-Service-Token": token,
            "X-Client-Id": client_id,
            "Accept": "application/json",
        }
        if correlation_id is not None:
            if not CORRELATION_ID.fullmatch(correlation_id):
                raise ROMbuilderError(
                    "ROMBUILDER_CORRELATION_ID_INVALID",
                    "correlation id is invalid",
                )
            headers["X-Correlation-Id"] = correlation_id
        admission_guard = self._request_admission_guard.get()
        if admission_guard is not None:
            admission_guard()
        try:
            with self._client.stream(
                method,
                path,
                params=params,
                json=json_body,
                headers=headers,
                timeout=self.settings.timeout_seconds if timeout is None else timeout,
            ) as response:
                status_code = response.status_code
                if 300 <= status_code < 400:
                    raise ROMbuilderError(
                        "ROMBUILDER_REDIRECT_DENIED",
                        "ROMbuilder redirects are not allowed",
                    )
                chunks: list[bytes] = []
                size = 0
                for chunk in response.iter_bytes():
                    size += len(chunk)
                    if size > self.settings.max_response_bytes:
                        raise ROMbuilderError(
                            "ROMBUILDER_RESPONSE_TOO_LARGE",
                            "ROMbuilder response exceeds the connector budget",
                        )
                    chunks.append(chunk)
                content = b"".join(chunks)
        except ROMbuilderError:
            raise
        except (httpx.TimeoutException, httpx.NetworkError) as exc:
            raise ROMbuilderError(
                "ROMBUILDER_UNAVAILABLE",
                "ROMbuilder target is unavailable",
            ) from exc

        if status_code == 404:
            raise ROMbuilderError("ROMBUILDER_NOT_FOUND", "ROMbuilder resource was not found")
        if status_code in {401, 403}:
            raise ROMbuilderError(
                "ROMBUILDER_ACCESS_DENIED",
                "ROMbuilder denied the automation request",
            )
        try:
            payload = json.loads(content.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError, ValueError) as exc:
            if status_code >= 400:
                payload = {}
            else:
                raise ROMbuilderError(
                    "ROMBUILDER_INVALID_RESPONSE",
                    "ROMbuilder returned invalid JSON",
                ) from exc
        payload = _redact_exact_secret(payload, token)
        if status_code in {400, 409, 411, 413, 422, 429}:
            code = _safe_upstream_error_code(payload)
            raise ROMbuilderError(
                f"ROMBUILDER_{code.upper()}",
                "ROMbuilder rejected the automation request",
            )
        if status_code >= 400:
            raise ROMbuilderError(
                "ROMBUILDER_REQUEST_FAILED",
                "ROMbuilder returned an unsuccessful response",
            )
        if not isinstance(payload, dict):
            raise ROMbuilderError(
                "ROMBUILDER_INVALID_RESPONSE",
                "ROMbuilder returned an unexpected response",
            )
        return cast(dict[str, Any], payload)

    def status(self, client_id: str, *, correlation_id: str | None = None) -> dict[str, Any]:
        # Status aggregates several build reports. Only extend the read phase,
        # never connection establishment, mutations or other operations.
        budget = self.settings.status_read_seconds
        timeout = httpx.Timeout(self.settings.timeout_seconds, read=budget) if budget else None
        return self._request(
            client_id, "GET", "/status", correlation_id=correlation_id, timeout=timeout
        )

    def authoring_search(
        self,
        client_id: str,
        domain: str,
        *,
        query: str = "",
        limit: int = 20,
        correlation_id: str | None = None,
    ) -> dict[str, Any]:
        domain_key = str(domain or "").strip().lower()
        if domain_key not in AUTHORING_DOMAINS:
            raise ROMbuilderError(
                "ROMBUILDER_AUTHORING_DOMAIN_INVALID",
                "authoring domain is invalid",
            )
        if not 1 <= limit <= 50:
            raise ROMbuilderError(
                "ROMBUILDER_AUTHORING_LIMIT_INVALID",
                "authoring search limit must be between 1 and 50",
            )
        if len(query) > 300:
            raise ROMbuilderError(
                "ROMBUILDER_AUTHORING_QUERY_INVALID",
                "authoring search query is too long",
            )
        return self._request(
            client_id,
            "GET",
            "/authoring/search",
            params={"domain": domain_key, "q": query, "limit": str(limit)},
            correlation_id=correlation_id,
        )

    def draft_plan(
        self,
        client_id: str,
        draft_id: str,
        *,
        correlation_id: str | None = None,
    ) -> dict[str, Any]:
        if not DRAFT_ID.fullmatch(draft_id):
            raise ROMbuilderError("ROMBUILDER_DRAFT_ID_INVALID", "draft id is invalid")
        return self._request(
            client_id,
            "GET",
            "/drafts/plan",
            params={"draftId": draft_id},
            correlation_id=correlation_id,
        )

    def drafts(self, client_id: str, *, correlation_id: str | None = None) -> dict[str, Any]:
        return self._request(client_id, "GET", "/drafts", correlation_id=correlation_id)

    def propose_draft(
        self,
        client_id: str,
        change: Mapping[str, Any],
        *,
        correlation_id: str | None = None,
    ) -> dict[str, Any]:
        try:
            body = model_mapping(DRAFT_CHANGE_ADAPTER.validate_python(model_mapping(change)))
        except (TypeError, ValueError, ValidationError) as exc:
            raise ROMbuilderError(
                "ROMBUILDER_DRAFT_CHANGE_INVALID",
                "draft change does not match a registered target schema",
            ) from exc
        return self._request(
            client_id,
            "POST",
            "/drafts/propose",
            json_body={"change": body},
            correlation_id=correlation_id,
        )

    def propose_typed_authoring(
        self,
        client_id: str,
        target: str,
        request: Mapping[str, Any],
        *,
        correlation_id: str | None = None,
    ) -> dict[str, Any]:
        endpoints = {
            "object": "/authoring/objects/propose",
            "warp": "/authoring/warps/propose",
            "trainer": "/authoring/trainers/propose",
            "encounter": "/authoring/encounters/propose",
        }
        target_key = str(target or "").strip().lower()
        endpoint = endpoints.get(target_key)
        if endpoint is None:
            raise ROMbuilderError(
                "ROMBUILDER_TYPED_AUTHORING_TARGET_INVALID",
                "typed authoring target is invalid",
            )
        model = TYPED_AUTHORING_MODELS[target_key]
        try:
            body = validate_model_mapping(model, request)
        except (TypeError, ValueError, ValidationError) as exc:
            raise ROMbuilderError(
                "ROMBUILDER_TYPED_AUTHORING_REQUEST_INVALID",
                "typed authoring request does not match its target schema",
            ) from exc
        return self._request(
            client_id,
            "POST",
            endpoint,
            json_body=body,
            correlation_id=correlation_id,
        )

    def propose_progression_authoring(
        self,
        client_id: str,
        request: Mapping[str, Any],
        *,
        correlation_id: str | None = None,
    ) -> dict[str, Any]:
        from .rombuilder_schemas import ProgressionAuthoringRequest

        try:
            body = validate_model_mapping(ProgressionAuthoringRequest, request)
        except (TypeError, ValueError, ValidationError) as exc:
            raise ROMbuilderError(
                "ROMBUILDER_TYPED_AUTHORING_REQUEST_INVALID",
                "progression request does not match its bounded update schema",
            ) from exc
        return self._request(
            client_id,
            "POST",
            "/authoring/progression/propose",
            json_body=body,
            correlation_id=correlation_id,
        )

    def review_draft(
        self,
        client_id: str,
        draft_id: str,
        expected_digest: str,
        *,
        approve: bool,
        correlation_id: str | None = None,
    ) -> dict[str, Any]:
        if not DRAFT_ID.fullmatch(draft_id):
            raise ROMbuilderError("ROMBUILDER_DRAFT_ID_INVALID", "draft id is invalid")
        digest = str(expected_digest or "").strip().lower()
        if re.fullmatch(r"[0-9a-f]{64}", digest) is None:
            raise ROMbuilderError(
                "ROMBUILDER_DRAFT_DIGEST_INVALID",
                "draft review digest is invalid",
            )
        return self._request(
            client_id,
            "POST",
            "/drafts/review",
            json_body={
                "draftId": draft_id,
                "expectedDigest": digest,
                "approve": approve,
            },
            correlation_id=correlation_id,
        )

    def revise_draft(
        self,
        client_id: str,
        draft_id: str,
        expected_digest: str,
        patch: Mapping[str, Any],
        *,
        correlation_id: str | None = None,
    ) -> dict[str, Any]:
        if not DRAFT_ID.fullmatch(draft_id):
            raise ROMbuilderError("ROMBUILDER_DRAFT_ID_INVALID", "draft id is invalid")
        digest = str(expected_digest or "").strip().lower()
        if re.fullmatch(r"[0-9a-f]{64}", digest) is None:
            raise ROMbuilderError(
                "ROMBUILDER_DRAFT_DIGEST_INVALID",
                "draft review digest is invalid",
            )
        try:
            revision = validate_model_mapping(DraftRevisionPatch, patch)
        except (TypeError, ValueError, ValidationError) as exc:
            raise ROMbuilderError(
                "ROMBUILDER_DRAFT_PATCH_INVALID",
                "draft revision patch does not match its allowlist",
            ) from exc
        if "after" in revision:
            target_type = self._revision_target_type(
                client_id,
                draft_id,
                correlation_id=correlation_id,
            )
            try:
                revision["after"] = validate_model_mapping(
                    TARGET_RECORD_MODELS[target_type], revision["after"]
                )
            except (KeyError, TypeError, ValueError, ValidationError) as exc:
                raise ROMbuilderError(
                    "ROMBUILDER_DRAFT_PATCH_INVALID",
                    "draft revision record does not match its registered target schema",
                ) from exc
        return self._request(
            client_id,
            "POST",
            "/drafts/revise",
            json_body={
                "draftId": draft_id,
                "expectedDigest": digest,
                "patch": revision,
            },
            correlation_id=correlation_id,
        )

    def _revision_target_type(
        self,
        client_id: str,
        draft_id: str,
        *,
        correlation_id: str | None,
    ) -> str:
        plan_response = self.draft_plan(
            client_id,
            draft_id,
            correlation_id=correlation_id,
        )
        plan = plan_response.get("plan")
        if isinstance(plan, Mapping):
            candidates = [plan]
            for field in ("change", "draft", "target"):
                nested = plan.get(field)
                if isinstance(nested, Mapping):
                    candidates.append(nested)
            for candidate in candidates:
                for field in ("targetType", "target_type"):
                    value = candidate.get(field)
                    if isinstance(value, str) and value in TARGET_RECORD_MODELS:
                        return value
                collection = candidate.get("sourceCollection") or candidate.get("source_collection")
                if isinstance(collection, str) and collection in SOURCE_COLLECTION_TARGETS:
                    return SOURCE_COLLECTION_TARGETS[collection]

        parts = draft_id.split(".")
        if len(parts) > 2 and parts[0] == "draft" and parts[1] in TARGET_RECORD_MODELS:
            return parts[1]
        raise ROMbuilderError(
            "ROMBUILDER_DRAFT_TARGET_UNRESOLVED",
            "draft target type could not be resolved for a record revision",
        )

    def discard_draft(
        self,
        client_id: str,
        draft_id: str,
        expected_digest: str,
        *,
        correlation_id: str | None = None,
    ) -> dict[str, Any]:
        if not DRAFT_ID.fullmatch(draft_id):
            raise ROMbuilderError("ROMBUILDER_DRAFT_ID_INVALID", "draft id is invalid")
        digest = str(expected_digest or "").strip().lower()
        if re.fullmatch(r"[0-9a-f]{64}", digest) is None:
            raise ROMbuilderError(
                "ROMBUILDER_DRAFT_DIGEST_INVALID",
                "draft review digest is invalid",
            )
        return self._request(
            client_id,
            "POST",
            "/drafts/discard",
            json_body={"draftId": draft_id, "expectedDigest": digest},
            correlation_id=correlation_id,
        )

    def builds(
        self,
        client_id: str,
        job_id: str | None = None,
        *,
        correlation_id: str | None = None,
    ) -> dict[str, Any]:
        if job_id is not None and not JOB_ID.fullmatch(job_id):
            raise ROMbuilderError("ROMBUILDER_JOB_ID_INVALID", "build job id is invalid")
        return self._request(
            client_id,
            "GET",
            "/builds",
            params={"jobId": job_id} if job_id else None,
            correlation_id=correlation_id,
        )

    def chimera_build_preflight(
        self,
        client_id: str,
        *,
        correlation_id: str | None = None,
    ) -> dict[str, Any]:
        return self._request(
            client_id,
            "GET",
            "/chimera/builds/preflight",
            correlation_id=correlation_id,
        )

    def start_chimera_build(
        self,
        client_id: str,
        idempotency_key: str,
        *,
        timeout_seconds: int = 3600,
        correlation_id: str | None = None,
    ) -> dict[str, Any]:
        if not IDEMPOTENCY_KEY.fullmatch(idempotency_key):
            raise ROMbuilderError(
                "ROMBUILDER_IDEMPOTENCY_KEY_INVALID",
                "idempotency key is invalid",
            )
        if not 60 <= timeout_seconds <= 3600:
            raise ROMbuilderError(
                "ROMBUILDER_TIMEOUT_INVALID",
                "timeout must be between 60 and 3600 seconds",
            )
        return self._request(
            client_id,
            "POST",
            "/chimera/builds/start",
            json_body={
                "idempotencyKey": idempotency_key,
                "timeoutSeconds": timeout_seconds,
            },
            correlation_id=correlation_id,
            timeout=min(self.settings.timeout_seconds, 120.0),
        )

    def cancel_build(
        self,
        client_id: str,
        job_id: str,
        *,
        correlation_id: str | None = None,
    ) -> dict[str, Any]:
        if not JOB_ID.fullmatch(job_id):
            raise ROMbuilderError("ROMBUILDER_JOB_ID_INVALID", "build job id is invalid")
        return self._request(
            client_id,
            "POST",
            "/builds/cancel",
            json_body={"jobId": job_id},
            correlation_id=correlation_id,
        )

    def candidate(self, client_id: str, *, correlation_id: str | None = None) -> dict[str, Any]:
        return self._request(client_id, "GET", "/candidate", correlation_id=correlation_id)

    def playtest_status(
        self,
        client_id: str,
        *,
        correlation_id: str | None = None,
    ) -> dict[str, Any]:
        return self._request(client_id, "GET", "/playtest", correlation_id=correlation_id)

    def readiness_probe(self, client_id: str) -> None:
        payload = self.status(client_id)
        if payload.get("status") != "ready":
            raise ROMbuilderError(
                "ROMBUILDER_NOT_READY",
                "ROMbuilder automation status is not ready",
            )
