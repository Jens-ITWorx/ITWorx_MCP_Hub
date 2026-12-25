from __future__ import annotations

import base64
import json
import os
import re
from collections.abc import AsyncIterator, Awaitable, Callable
from contextlib import asynccontextmanager
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from uuid import UUID

import yaml  # type: ignore[import-untyped]
from fastapi import FastAPI, Request, Response
from sqlalchemy import select

from packages.hub_observability import build_telemetry
from packages.hub_policy import (
    CatalogScope,
    Governance,
    PackScope,
    PolicyEngine,
    PolicyRule,
    ProjectScope,
    SlidingWindowRateLimiter,
    ToolAttribution,
    catalog_scope,
)
from packages.hub_policy.attribution import tool_attribution_from_spec
from packages.hub_runtime import read_secret_file
from services.control_api.auth import OIDCProviderClient, OIDCSettings, PrincipalMapper
from services.control_api.auth.errors import (
    InvalidToken,
    ProviderUnavailable,
    UnknownMachinePrincipal,
)
from services.control_api.auth.machine import MachineClientBinding
from services.control_api.contextforge import ContextForgeClient, ContextForgeSettings
from services.control_api.persistence import (
    SqlAlchemyAliasSource,
    create_engine_from_url,
    session_factory,
)
from services.control_api.persistence.demo_client import DEMO_CLIENT_ID
from services.control_api.persistence.models import ClientRow, WorkspaceRow
from services.dataplane_router import (
    AliasRegistry,
    DataplaneProxy,
    InvocationRecorder,
    RouterSettings,
    build_router,
)
from services.dataplane_router.models import InvocationMetadata

from .audit import SqlAlchemyAuditLog
from .common import (
    hub_database_url,
    identity_assertion,
    load_connector_identity_key,
    run_asgi,
)
from .demo_token import TOKEN_PREFIX, DemoTokenAuthenticator, load_demo_token_signing_key
from .oauth_metadata import OAuthMetadataSettings, bearer_challenge
from .rombuilder_activation_runtime import build_rombuilder_activation_guard


class JsonLineInvocationRecorder(InvocationRecorder):
    """Emit bounded response-contract metadata without request data or credentials."""

    def record(self, metadata: InvocationMetadata) -> None:
        print(
            json.dumps(
                {
                    "event": "mcp.response.completed",
                    "traceId": metadata.trace_id,
                    "project": metadata.project_slug,
                    "mcpMethod": metadata.mcp_method,
                    "mcpName": metadata.mcp_name,
                    "protocolRevision": metadata.protocol_revision,
                    "responseStatus": metadata.response_status,
                    "responseBytes": metadata.response_bytes,
                    "responseContentType": metadata.response_content_type,
                    "jsonrpcResponse": metadata.jsonrpc_response,
                    "responseIdMatches": metadata.response_id_matches,
                    "responseShape": metadata.response_shape,
                    "durationMs": metadata.duration_ms,
                },
                separators=(",", ":"),
                sort_keys=True,
            ),
            flush=True,
        )


_LAST_SEEN_WRITE_INTERVAL_SECONDS = 60
_HERMES_ADDON = Path("/etc/itworx/hermes-addon")


def _catalog_documents(directory: Path) -> list[dict[str, Any]]:
    documents: list[dict[str, Any]] = []
    for path in sorted(directory.glob("*.yaml")):
        document = yaml.safe_load(path.read_text(encoding="utf-8"))
        if not isinstance(document, dict):
            raise ValueError(f"catalog document is invalid: {path.name}")
        documents.append(document)
    return documents


def _catalog_scope(catalog_root: Path) -> CatalogScope:
    """Project scopes the read policy checks, including the Hermes add-on's."""
    specs = _tool_specs(catalog_root)
    scope = catalog_scope(
        projects=_catalog_documents(catalog_root / "projects"),
        packs=_catalog_documents(catalog_root / "capability-packs"),
        connectors=_catalog_documents(catalog_root / "connectors"),
        tools=specs,
    )
    # The add-on ships tools and a policy but no project document. Its project
    # reaches exactly the tools it ships, on its own connector.
    addon = [spec for spec in specs if spec.get("connectorType") == "hermes"]
    if not addon or scope.project("hermes", "prod") is not None:
        return scope
    names = tuple(str(spec["canonicalName"]) for spec in addon)
    pack = PackScope(risk_classes=frozenset(str(spec["riskClass"]) for spec in addon), allow=names)
    return scope.with_projects(
        {
            ("hermes", "prod"): ProjectScope(
                tool_patterns=names, connectors=frozenset({"hermes"}), packs=(pack,)
            )
        }
    )


def _policy_engine(catalog_root: Path) -> PolicyEngine:
    policies: list[PolicyRule] = []
    for path in sorted((catalog_root / "policies").glob("*.yaml")) + sorted(
        (_HERMES_ADDON / "policies").glob("045-hermes-tasks.yaml")
    ):
        document = yaml.safe_load(path.read_text(encoding="utf-8"))
        if not isinstance(document, dict):
            raise ValueError("policy catalog document is invalid")
        policies.append(PolicyRule.from_document(document))
    if not policies or not any(policy.slug == "global-deny" for policy in policies):
        raise ValueError("policy catalog must include global-deny")
    return PolicyEngine(policies, scope=_catalog_scope(catalog_root))


def _tool_specs(catalog_root: Path) -> list[dict[str, Any]]:
    specs: list[dict[str, Any]] = []
    for path in sorted((catalog_root / "tools").glob("*.yaml")) + sorted(
        (_HERMES_ADDON / "tools").glob("hermes-task-*.yaml")
    ):
        document = yaml.safe_load(path.read_text(encoding="utf-8"))
        if not isinstance(document, dict):
            raise ValueError("tool catalog document is invalid")
        spec = document.get("spec")
        if not isinstance(spec, dict):
            raise ValueError("tool catalog spec is invalid")
        specs.append(spec)
    return specs


def _exposed_tool_names(spec: dict[str, Any]) -> tuple[str, ...]:
    name = spec.get("canonicalName")
    connector = spec.get("connectorType")
    if not isinstance(name, str) or not name or not isinstance(connector, str) or not connector:
        raise ValueError("tool governance metadata is incomplete")
    published_name = f"itworx-{connector}-{name.replace('.', '-')}"
    configured_names = spec.get("exposedNames", [])
    if not isinstance(configured_names, list) or not all(
        isinstance(item, str) for item in configured_names
    ):
        raise ValueError("tool governance exposed names are invalid")
    return (name, published_name, *configured_names)


def _tool_attribution(catalog_root: Path) -> dict[str, ToolAttribution]:
    attribution: dict[str, ToolAttribution] = {}
    for spec in _tool_specs(catalog_root):
        mapping = tool_attribution_from_spec(spec)
        if mapping is None:
            continue
        for exposed_name in _exposed_tool_names(spec):
            attribution[exposed_name] = mapping
    return attribution


def _tool_governance_metadata(catalog_root: Path) -> dict[str, tuple[str, str, str]]:
    metadata: dict[str, tuple[str, str, str]] = {}
    for spec in _tool_specs(catalog_root):
        name = spec.get("canonicalName")
        connector = spec.get("connectorType")
        risk_class = spec.get("riskClass")
        if not isinstance(name, str) or not name:
            raise ValueError("tool governance metadata is incomplete")
        if not isinstance(connector, str) or not connector:
            raise ValueError("tool governance metadata is incomplete")
        if not isinstance(risk_class, str) or not risk_class:
            raise ValueError("tool governance metadata is incomplete")
        for exposed_name in _exposed_tool_names(spec):
            if exposed_name in metadata:
                raise ValueError(f"duplicate tool governance metadata: {exposed_name}")
            metadata[exposed_name] = (connector, risk_class, name)
    if not metadata:
        raise ValueError("tool governance metadata is empty")
    return metadata


def _non_idempotent_tools(catalog_root: Path) -> frozenset[str]:
    """Every name of a tool that must never be sent twice for one request."""
    return frozenset(
        exposed_name
        for spec in _tool_specs(catalog_root)
        if spec.get("idempotent") is False
        for exposed_name in _exposed_tool_names(spec)
    )


class DatabaseAliasSource:
    def __init__(self, sessions: Any, gateway_url: str) -> None:
        self.sessions = sessions
        self.gateway_url = gateway_url

    def aliases(self) -> tuple[Any, ...]:
        with self.sessions() as session:
            workspace_id = session.scalar(
                select(WorkspaceRow.id).where(WorkspaceRow.slug == "itworx")
            )
            if workspace_id is None:
                return ()
            primary = SqlAlchemyAliasSource(
                session,
                workspace_id=workspace_id,
                gateway_base_url=self.gateway_url,
            ).aliases()
            if any(item.alias == "/mcp/hermes/prod" for item in primary):
                return primary
            if not (_HERMES_ADDON / "policies/045-hermes-tasks.yaml").is_file():
                return primary
            extra_id = session.scalar(
                select(WorkspaceRow.id).where(
                    WorkspaceRow.slug == "itworx-hermes", WorkspaceRow.status == "active"
                )
            )
            if extra_id is None:
                return primary
            secondary = SqlAlchemyAliasSource(
                session, workspace_id=extra_id, gateway_base_url=self.gateway_url
            ).aliases()
            return primary + tuple(
                item
                for item in secondary
                if item.alias == "/mcp/hermes/prod"
                and item.project_slug == "hermes"
                and item.environment == "prod"
            )


def _unverified_issuer(token: str) -> str | None:
    try:
        payload = token.split(".")[1]
        claims = json.loads(base64.urlsafe_b64decode(payload + "=" * (-len(payload) % 4)))
    except (IndexError, ValueError):
        return None
    issuer = claims.get("iss") if isinstance(claims, dict) else None
    return issuer if isinstance(issuer, str) else None


class DatabaseMachineAuthenticator:
    _bearer = re.compile(r"^Bearer ([A-Za-z0-9._~+/=-]{1,65536})$")

    def __init__(
        self,
        providers: OIDCProviderClient | tuple[OIDCProviderClient, ...],
        sessions: Any,
    ) -> None:
        if not isinstance(providers, tuple):
            providers = (providers,)
        if not providers:
            raise ValueError("at least one OIDC provider is required")
        self.providers = providers
        self.sessions = sessions

    def _providers_for(self, token: str) -> tuple[OIDCProviderClient, ...]:
        """The provider that claims to have issued the token, else every provider.

        The unverified issuer only selects who checks the token; that provider
        still verifies signature, issuer and audience.
        """
        issuer = _unverified_issuer(token)
        matching = tuple(
            provider for provider in self.providers if str(provider.settings.issuer) == issuer
        )
        return matching or self.providers

    def __call__(self, authorization_header: str | None) -> Any:
        if authorization_header is None:
            raise InvalidToken()
        match = self._bearer.fullmatch(authorization_header.strip())
        if match is None:
            raise InvalidToken()
        claims = None
        unavailable: ProviderUnavailable | None = None
        for provider in self._providers_for(match.group(1)):
            try:
                claims = provider.validate_token(match.group(1))
                break
            except InvalidToken:
                continue
            except ProviderUnavailable as error:
                # Another provider may still know this token.
                unavailable = error
        if claims is None:
            raise unavailable or InvalidToken()
        with self.sessions() as session:
            client = session.scalar(
                select(ClientRow).where(
                    ClientRow.issuer == claims.issuer,
                    ClientRow.subject == claims.subject,
                    ClientRow.status == "active",
                )
            )
            if client is None:
                raise UnknownMachinePrincipal()
            # last_seen_at is display-only; the active-status check above still runs
            # on every request. Writing it at most once a minute saves an UPDATE and
            # a WAL flush per call.
            now = datetime.now(UTC)
            seen = client.last_seen_at
            if seen is not None and seen.tzinfo is None:
                seen = seen.replace(tzinfo=UTC)
            if seen is None or (now - seen).total_seconds() >= _LAST_SEEN_WRITE_INTERVAL_SECONDS:
                client.last_seen_at = now
                session.commit()
            binding = MachineClientBinding(
                subject=client.subject,
                client_id=UUID(str(client.id)),
                enabled=True,
            )
        return PrincipalMapper(machine_subjects={binding.subject: binding}).map_claims(claims)


class CompositeAuthenticator:
    """Routes demo-token-shaped bearer credentials to the demo path, else OIDC."""

    def __init__(
        self, demo: Callable[[str | None], Any], oidc: Callable[[str | None], Any]
    ) -> None:
        self.demo = demo
        self.oidc = oidc

    def __call__(self, authorization_header: str | None) -> Any:
        if authorization_header is not None and authorization_header.startswith(
            f"Bearer {TOKEN_PREFIX}"
        ):
            return self.demo(authorization_header)
        return self.oidc(authorization_header)


class DemoAwareRateLimiter(SlidingWindowRateLimiter):
    """Applies a stricter shared ceiling to the one fixed demo client identity.

    Every other client_id behaves exactly as the base SlidingWindowRateLimiter
    it subclasses â€” this only special-cases the demo client so Governance's
    `rate_limiter: SlidingWindowRateLimiter | None` type still holds.
    """

    def __init__(
        self,
        *,
        default_limit: int,
        demo_limit: int,
        demo_client_id: UUID,
        window_seconds: float = 60.0,
    ) -> None:
        super().__init__(limit=default_limit, window_seconds=window_seconds)
        self._demo_limiter = SlidingWindowRateLimiter(
            limit=demo_limit, window_seconds=window_seconds
        )
        self._demo_client_id = demo_client_id

    def allow(self, *, client_id: UUID | str, project: str, tool: str) -> bool:
        if str(client_id) == str(self._demo_client_id):
            return self._demo_limiter.allow(client_id=client_id, project=project, tool=tool)
        return super().allow(client_id=client_id, project=project, tool=tool)


def _oidc_providers() -> tuple[OIDCProviderClient, ...]:
    providers = [OIDCProviderClient(OIDCSettings.from_env())]
    additional = {
        "issuer": os.environ.get("HUB_MCP_ADDITIONAL_OIDC_ISSUER", "").strip(),
        "audience": os.environ.get("HUB_MCP_ADDITIONAL_OIDC_AUDIENCE", "").strip(),
        "client_id": os.environ.get("HUB_MCP_ADDITIONAL_OIDC_CLIENT_ID", "").strip(),
        "redirect_uri": os.environ.get("HUB_MCP_ADDITIONAL_OIDC_REDIRECT_URI", "").strip(),
    }
    configured = [bool(value) for value in additional.values()]
    if any(configured) and not all(configured):
        raise ValueError("additional MCP OIDC provider configuration is incomplete")
    if all(configured):
        settings = OIDCSettings.from_env(
            {
                "HUB_OIDC_ISSUER": additional["issuer"],
                "HUB_OIDC_AUDIENCE": additional["audience"],
                "HUB_OIDC_CLIENT_ID": additional["client_id"],
                "HUB_OIDC_REDIRECT_URI": additional["redirect_uri"],
                "HUB_OIDC_ALLOWED_ALGORITHMS": os.environ.get(
                    "HUB_OIDC_ALLOWED_ALGORITHMS", "RS256"
                ),
            }
        )
        providers.append(OIDCProviderClient(settings))
    return tuple(providers)


def _static_skills() -> Any:
    # Imported here, not at module level: the control API imports this module for
    # _policy_engine and must not load the MCP SDK that the skills extension needs.
    from .mcp_skills import StaticSkills

    return StaticSkills(serve_public_widgets=True)


def build_app() -> FastAPI:
    oauth_metadata = OAuthMetadataSettings.from_environment()
    engine = create_engine_from_url(hub_database_url())
    sessions = session_factory(engine)
    oidc_providers = _oidc_providers()
    oidc_provider = oidc_providers[0]
    contextforge = ContextForgeClient(ContextForgeSettings.from_env())
    catalog_root = Path(os.environ.get("HUB_CATALOG_ROOT", "/opt/hub/catalog")).resolve()
    rate_limit = int(os.environ.get("HUB_RATE_LIMIT_PER_MINUTE", "600"))
    if not 1 <= rate_limit <= 10_000:
        raise ValueError("HUB_RATE_LIMIT_PER_MINUTE must be between 1 and 10000")
    demo_rate_limit = int(os.environ.get("DEMO_TOKEN_RATE_LIMIT_PER_MINUTE", "10"))
    if not 1 <= demo_rate_limit <= rate_limit:
        raise ValueError(
            "DEMO_TOKEN_RATE_LIMIT_PER_MINUTE must be between 1 and HUB_RATE_LIMIT_PER_MINUTE"
        )
    governance = Governance(
        _policy_engine(catalog_root),
        SqlAlchemyAuditLog(sessions, issuer=str(oidc_provider.settings.issuer)),
        rate_limiter=DemoAwareRateLimiter(
            default_limit=rate_limit, demo_limit=demo_rate_limit, demo_client_id=DEMO_CLIENT_ID
        ),
    )
    connector_identity_key = load_connector_identity_key()
    intake_key_path = os.environ.get("KNOWLEDGE_HUB_INGESTION_IDENTITY_KEY_FILE")
    intake_identity_key: bytes | None = None
    if intake_key_path:
        intake_identity_key = read_secret_file(Path(intake_key_path)).encode("utf-8")
        if len(intake_identity_key) < 32:
            raise ValueError("knowledge intake identity key must contain at least 32 bytes")
    if (
        os.environ.get("INGESTION_CONNECTOR_ENABLED", "false").lower() == "true"
        and not intake_identity_key
    ):
        raise ValueError("knowledge intake identity key is required when intake is enabled")
    alias_cache_ttl = int(os.environ.get("HUB_ALIAS_CACHE_TTL_SECONDS", "5"))
    if not 1 <= alias_cache_ttl <= 60:
        raise ValueError("HUB_ALIAS_CACHE_TTL_SECONDS must be between 1 and 60")
    router_settings = RouterSettings(
        alias_cache_ttl_seconds=alias_cache_ttl,
        max_upstream_concurrency=int(os.environ.get("HUB_UPSTREAM_MAX_CONCURRENCY", "24")),
        upstream_queue_timeout_seconds=float(
            os.environ.get("HUB_UPSTREAM_QUEUE_TIMEOUT_SECONDS", "5")
        ),
    )
    # Use ContextForge's unique control-network alias.  The generic alias is
    # present on several Docker networks and can resolve outside the service
    # token's source-IP allowlist, causing intermittent 403 responses.
    source = DatabaseAliasSource(sessions, "http://contextforge-control:4444/mcp")
    registry = AliasRegistry(source, settings=router_settings)
    demo_revocations_path = Path(
        os.environ.get("DEMO_TOKEN_REVOCATIONS_FILE", "/etc/itworx/demo-token-revocations.json")
    )
    authenticator = CompositeAuthenticator(
        demo=DemoTokenAuthenticator(
            None, demo_revocations_path, key_loader=load_demo_token_signing_key
        ),
        oidc=DatabaseMachineAuthenticator(oidc_providers, sessions),
    )
    proxy = DataplaneProxy(
        registry,
        authenticator,
        recorder=JsonLineInvocationRecorder(),
        settings=router_settings,
        governance=governance,
        tool_metadata=_tool_governance_metadata(catalog_root),
        non_idempotent_tools=_non_idempotent_tools(catalog_root),
        tool_attribution=_tool_attribution(catalog_root),
        telemetry=build_telemetry("dataplane-router"),
        upstream_authorization=contextforge.authorization_header,
        identity_assertion=lambda project, environment, client_id, trace_id: identity_assertion(
            (intake_identity_key or b"") if project == "knowledge-hub" else connector_identity_key,
            project=project,
            environment=environment,
            client_id=client_id,
            trace_id=trace_id,
        ),
        mcp_extension=_static_skills(),
        rombuilder_activation_guard=build_rombuilder_activation_guard(sessions),
    )

    @asynccontextmanager
    async def lifespan(_: FastAPI) -> AsyncIterator[None]:
        try:
            yield
        finally:
            await proxy.close()
            for provider in oidc_providers:
                provider.close()
            contextforge.close()
            engine.dispose()

    app = FastAPI(
        title="ITWorx MCP Hub dataplane",
        docs_url=None,
        redoc_url=None,
        openapi_url=None,
        lifespan=lifespan,
    )

    @app.middleware("http")
    async def advertise_chatgpt_oauth(
        request: Request, call_next: Callable[[Request], Awaitable[Response]]
    ) -> Response:
        response = await call_next(request)
        path_parts = request.url.path.removeprefix("/mcp/").split("/")
        if (
            len(path_parts) == 2
            and all(part.replace("-", "").isalnum() for part in path_parts)
            and response.status_code == 401
        ):
            resource_path = "/".join(path_parts)
            response.headers["WWW-Authenticate"] = bearer_challenge(resource_path, oauth_metadata)
        return response

    app.include_router(build_router(proxy))
    return app


def run() -> None:
    run_asgi(build_app())
