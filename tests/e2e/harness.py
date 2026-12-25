"""WP-230D real-process E2E harness.

Starts the actual production topology entirely offline so Playwright can
drive a real browser through the real PKCE/BFF login flow, real per-role
authorization, and the real policy engine -- not a mocked frontend:

    browser -> web reverse-proxy (services.runtime.web, real HTTPS)
             -> control-api (services.runtime.control_api, real routes/RBAC)
             -> fake OIDC provider (real HTTPS, for the /authorize redirect
                the browser itself must navigate)
             -> fake ContextForge (in-process MockTransport; nothing the
                browser talks to directly, so no real HTTP needed here)

The worker readiness dependency is an explicit offline fixture; worker reconciliation
is validated by separate integration tests. Each subcommand below blocks running
one of these processes; Playwright's
`webServer` config (apps/web/playwright.config.ts) starts all four and
waits for each to answer its readiness probe before running any test.

Persona switching: `OIDCSettings`/the real `/auth/login` route were left
untouched (no test-only hint parameter was added to production auth code).
Instead the fake OIDC provider's real /authorize endpoint reads an
optional ?persona= query param (see fake_provider.py) to choose which
group claim to issue; Playwright supplies it by rewriting the outbound
request in the browser context (page.route), never by modifying the
server the app under test talks to.
"""

from __future__ import annotations

import argparse
import json
import os
import secrets
import sys
from copy import deepcopy
from functools import partial
from pathlib import Path
from typing import Any
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import httpx  # noqa: E402
import uvicorn  # noqa: E402
from fastapi import FastAPI  # noqa: E402

from tests.e2e.tls import generate_local_tls_material  # noqa: E402

STATE_DIR = ROOT / ".wp230e2e"
CATALOG_ROOT = ROOT / "catalog"

ROLE_GROUPS = {
    "viewer": "hub-viewer",
    "auditor": "hub-auditor",
    "operator": "hub-operator",
    "admin": "hub-admin",
}


def enrollment_connector_fixture(signing_key: bytes) -> httpx.MockTransport:
    """Fake only the AppOps dependency; exercise the real management invocation path."""

    from services.runtime.common import connector_context

    def respond(request: httpx.Request) -> httpx.Response:
        context = connector_context(dict(request.headers), {"server-ops"}, signing_key=signing_key)
        assert context.environment == "prod"
        document = json.loads(request.content)
        assert document["method"] == "tools/call"
        assert document["jsonrpc"] == "2.0"
        name = document["params"]["name"]
        arguments = document["params"]["arguments"]
        if name == "server.deployment.capabilities":
            assert arguments == {}
            data: dict[str, Any] = {
                "apiVersion": "itworx.enrollment-capabilities/v1",
                **{
                    key: {"status": "ready", "blockerCode": ""}
                    for key in (
                        "trust",
                        "targetEnrollment",
                        "secretBootstrap",
                        "runtimeDeployment",
                        "reverseProxyProvisioning",
                        "tlsProvisioning",
                        "oidcProvisioning",
                        "policyProvisioning",
                        "rollback",
                        "verification",
                    )
                },
            }
        elif name == "server.deployment.enrollment.preflight":
            assert set(arguments) == {"plan"}
            plan = arguments["plan"]
            assert plan["application_id"] == "onboarding-probe"
            assert plan["profile"] == "internal-service"
            assert plan["revision"] == "a" * 40
            assert plan["target"]["compose_file"] == ".itworx/deployment.yml"
            assert plan["storage"]["runtime_uid"] == 10001
            assert plan["network"]["host_publish"] is False
            assert plan["secrets"]["additional_secret_refs"] == []
            data = {
                "status": "ready",
                "blockers": [],
                "warnings": [],
                "checks": [
                    {"code": code, "status": "passed", "detail": "private-preflight-canary"}
                    for code in (
                        "enrollment_trust",
                        "controller_identity",
                        "network",
                        "autonomous_profile",
                        "deployment_profile",
                        "application_identity",
                        "container_identity",
                        "secret_store",
                        "controller_bootstrap_secret",
                        "controller_target",
                    )
                ],
            }
        else:
            raise AssertionError("Only the two read-only enrollment tools belong to this fixture")
        return httpx.Response(
            200,
            json={
                "jsonrpc": "2.0",
                "id": document["id"],
                "result": {"structuredContent": data, "isError": False},
            },
        )

    return httpx.MockTransport(respond)


def _origin(port: int) -> str:
    return f"https://127.0.0.1:{port}"


def run_oidc(port: int) -> None:
    from services.control_api.auth.fake_provider import FakeOIDCProvider

    tls = generate_local_tls_material(STATE_DIR / "tls-oidc")
    provider = FakeOIDCProvider(
        issuer=_origin(port),
        user_groups=(ROLE_GROUPS["viewer"],),
        persona_groups={group: (group,) for group in ROLE_GROUPS.values()},
    )
    uvicorn.run(
        provider.asgi_app(),
        host="127.0.0.1",
        port=port,
        log_level="warning",
        ssl_certfile=str(tls.cert_path),
        ssl_keyfile=str(tls.key_path),
    )


def run_control_api(port: int, oidc_port: int, web_port: int) -> None:
    # The other three fixture servers run independently and never need the
    # control plane's database, catalog or connector modules.
    from packages.hub_runtime import read_secret_file
    from services.control_api.auth.config import OIDCSettings
    from services.control_api.auth.models import ManagementRole
    from services.control_api.catalog import CatalogLoader
    from services.control_api.contextforge import ContextForgeClient
    from services.control_api.contextforge.fake import FakeContextForge
    from services.control_api.contextforge.models import ContextForgeSettings
    from services.control_api.persistence import Base, create_engine_from_url, session_factory
    from services.runtime import control_api as control_runtime
    from services.runtime.state_sync import reconcile_runtime_state

    os.environ["WP230E2E_CONTEXTFORGE_TOKEN"] = "fake-token"  # noqa: S105
    os.environ.setdefault("MCP_CLIENT_BINDINGS_JSON", "[]")
    STATE_DIR.mkdir(parents=True, exist_ok=True)
    # This generated key exists only in the offline browser-test state directory.
    # Both sides use the production identity assertion implementation unchanged.
    fixture_key = secrets.token_hex(32)
    fixture_key_path = STATE_DIR / "connector-identity.key"
    fixture_key_path.write_text(fixture_key, encoding="utf-8")
    fixture_key_path.chmod(0o600)
    os.environ["CONNECTOR_IDENTITY_KEY_FILE"] = str(fixture_key_path)
    db_path = STATE_DIR / "control-api.db"
    db_path.unlink(missing_ok=True)
    engine = create_engine_from_url(f"sqlite:///{db_path}")
    Base.metadata.create_all(engine)
    sessions = session_factory(engine)
    issuer = _origin(oidc_port)
    contextforge_settings = ContextForgeSettings(
        base_url="https://contextforge.e2e.test",
        auth_token_env="WP230E2E_CONTEXTFORGE_TOKEN",  # noqa: S106
    )
    fake_contextforge = FakeContextForge()
    bootstrap = ContextForgeClient(contextforge_settings, transport=fake_contextforge.transport())
    try:
        reconcile_runtime_state(bootstrap, sessions, CATALOG_ROOT, issuer)
    finally:
        bootstrap.close()
    # The connector double otherwise omits most schemas. Supply the actual
    # catalog contracts so strict preview checks inspect complete fixture evidence.
    report = CatalogLoader(CATALOG_ROOT).load()
    assert report.valid
    schemas = {
        item.payload["spec"].get(
            "connectorToolName", item.payload["spec"]["canonicalName"]
        ): item.payload["spec"]["inputSchema"]
        for item in report.documents
        if item.kind == "ToolManifest"
    }
    for gateway_tools in fake_contextforge.tools.values():
        for tool in gateway_tools:
            tool["inputSchema"] = deepcopy(schemas[tool["name"]])

    oidc_tls = STATE_DIR / "tls-oidc"
    provider_transport = httpx.HTTPTransport(verify=str(oidc_tls / "ca.pem"))

    oidc = OIDCSettings(
        issuer=issuer,
        audience="itworx-mcp-hub",
        client_id="hub-bff",
        redirect_uri=f"{_origin(web_port)}/auth/callback",
        secure_cookie=True,
        same_site="lax",
        role_group_map={group: ManagementRole(role) for role, group in ROLE_GROUPS.items()},
    )
    app = control_runtime.build_app(
        oidc=oidc,
        provider_transport=provider_transport,
        contextforge_settings=contextforge_settings,
        contextforge_transport=fake_contextforge.transport(),
        # There is no MCP router here, and the worker fixture starts later.
        component_transport=httpx.MockTransport(
            lambda _: httpx.Response(200, json={"status": "ready"})
        ),
        engine=engine,
        catalog_root=CATALOG_ROOT,
    )
    original_invoke = control_runtime.invoke_read_only_tool

    def invoke_with_fixture(*args: Any, **kwargs: Any) -> dict[str, Any]:
        request = args[4] if len(args) > 4 else kwargs["request"]
        if request.tool in {
            "server.deployment.capabilities",
            "server.deployment.enrollment.preflight",
        }:
            kwargs["transport"] = enrollment_connector_fixture(fixture_key.encode("utf-8"))
        return original_invoke(*args, **kwargs)

    with (
        patch.object(control_runtime, "invoke_read_only_tool", invoke_with_fixture),
        # Equivalent to the production secret mount inside this offline topology;
        # retain the real reader's containment, mode, size and content checks.
        patch(
            "services.runtime.common.read_secret_file", partial(read_secret_file, root=STATE_DIR)
        ),
    ):
        uvicorn.run(app, host="127.0.0.1", port=port, log_level="warning")


def worker_readiness_fixture() -> FastAPI:
    """Offline readiness dependency; worker reconciliation has separate integration tests."""
    app = FastAPI()

    @app.get("/health/ready")
    def ready() -> dict[str, str]:
        return {"status": "ready", "component": "e2e-worker-fixture"}

    return app


def run_worker(port: int) -> None:
    uvicorn.run(worker_readiness_fixture(), host="127.0.0.1", port=port, log_level="warning")


def run_web(port: int, control_port: int, worker_port: int, dist_root: Path) -> None:
    from services.runtime import web as web_runtime

    if not (dist_root / "index.html").is_file():
        raise SystemExit(
            f"{dist_root} has no built frontend; "
            "run `pnpm --filter @itworx-mcp-hub/web build` first"
        )
    os.environ["HUB_CONTROL_URL"] = f"http://127.0.0.1:{control_port}"
    os.environ["HUB_WORKER_URL"] = f"http://127.0.0.1:{worker_port}"
    os.environ["HUB_WEB_ROOT"] = str(dist_root)
    tls = generate_local_tls_material(STATE_DIR / "tls-web")
    uvicorn.run(
        web_runtime.build_app(),
        host="127.0.0.1",
        port=port,
        log_level="warning",
        ssl_certfile=str(tls.cert_path),
        ssl_keyfile=str(tls.key_path),
    )


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)

    oidc_parser = sub.add_parser("oidc")
    oidc_parser.add_argument("--port", type=int, required=True)

    control_parser = sub.add_parser("control-api")
    control_parser.add_argument("--port", type=int, required=True)
    control_parser.add_argument("--oidc-port", type=int, required=True)
    control_parser.add_argument("--web-port", type=int, required=True)

    web_parser = sub.add_parser("web")
    web_parser.add_argument("--port", type=int, required=True)
    web_parser.add_argument("--control-port", type=int, required=True)
    web_parser.add_argument("--worker-port", type=int, required=True)
    web_parser.add_argument("--dist", type=Path, required=True)

    worker_parser = sub.add_parser("worker")
    worker_parser.add_argument("--port", type=int, required=True)

    args = parser.parse_args()
    if args.command == "oidc":
        run_oidc(args.port)
    elif args.command == "control-api":
        run_control_api(args.port, args.oidc_port, args.web_port)
    elif args.command == "web":
        run_web(args.port, args.control_port, args.worker_port, args.dist)
    elif args.command == "worker":
        run_worker(args.port)


if __name__ == "__main__":
    main()
