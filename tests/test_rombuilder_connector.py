"""Contract and adversarial tests for the governed ROMbuilder connector."""

from __future__ import annotations

import asyncio
import json
import unittest
from types import SimpleNamespace
from unittest.mock import patch
from uuid import UUID, uuid4

import httpx

from connectors.rombuilder import ROMbuilderConnector
from packages.connector_kit import (
    ConnectorContext,
    ROMbuilderClient,
    ROMbuilderError,
    ROMbuilderSettings,
    ROMbuilderStaticTokenProvider,
)

PROJECT_ID = UUID("22222222-2222-2222-2222-222222222222")
CLIENT_ID = UUID("33333333-3333-3333-3333-333333333333")
TRACE_ID = "rombuilder-trace-001"
TEST_SERVICE_TOKEN = "fixture-rombuilder-token"  # noqa: S105 - non-secret fixture
TEST_TOKEN_REFERENCE = "docker-secret://rombuilder_mcp_service_token"  # noqa: S105


def context() -> ConnectorContext:
    return ConnectorContext(
        workspace_id=uuid4(),
        project_id=PROJECT_ID,
        project_slug="rombuilder",
        environment="prod",
        client_id=CLIENT_ID,
        correlation_id=TRACE_ID,
    )


class FakeROMbuilder:
    def __init__(
        self,
        *,
        unauthorized: bool = False,
        redirect: bool = False,
        unreachable: bool = False,
    ) -> None:
        self.unauthorized = unauthorized
        self.redirect = redirect
        self.unreachable = unreachable
        self.requests: list[dict] = []

    def transport(self) -> httpx.MockTransport:
        def handler(request: httpx.Request) -> httpx.Response:
            if self.unreachable:
                raise httpx.ConnectError("offline", request=request)
            body = json.loads(request.content.decode("utf-8")) if request.content else None
            self.requests.append(
                {
                    "method": request.method,
                    "path": request.url.path,
                    "query": (
                        request.url.query.decode()
                        if isinstance(request.url.query, bytes)
                        else str(request.url.query)
                    ),
                    "body": body,
                    "token": request.headers.get("x-service-token"),
                    "client": request.headers.get("x-client-id"),
                    "correlation": request.headers.get("x-correlation-id"),
                }
            )
            if self.redirect:
                return httpx.Response(
                    302,
                    headers={"location": "http://169.254.169.254/latest"},
                    request=request,
                )
            if self.unauthorized:
                return httpx.Response(401, json={"status": "denied"}, request=request)

            path = request.url.path
            if path.endswith("/status"):
                payload = {
                    "status": "ready",
                    "drafts": {"total": 2},
                    "builds": {"active": 1},
                    "workspace": {"status": "ready"},
                    "candidate": {"status": "ready"},
                    "rom": {"status": "ready", "sha256": "a" * 64},
                    "playtest": {"status": "ready"},
                }
            elif path.endswith("/authoring/search"):
                payload = {
                    "status": "ready",
                    "domain": "maps",
                    "query": "bark",
                    "suggestedTargetType": "map",
                    "count": 1,
                    "truncated": False,
                    "items": [
                        {
                            "canonicalId": "map:johto:new_bark_town",
                            "kind": "map",
                            "label": "New Bark Town",
                            "regionId": "johto",
                            "mapId": "NEW_BARK_TOWN",
                        }
                    ],
                    "summary": {"map": 42},
                }
            elif path.endswith("/drafts/plan"):
                payload = {
                    "status": "ready",
                    "plan": {
                        "draft_id": "draft.object.TEST.NPC.1",
                        "risk": "review",
                        "candidateFiles": ["data/maps/TEST/map.json"],
                        "sourceCollection": "object_events",
                    },
                }
            elif path.endswith("/drafts/propose"):
                payload = {
                    "status": "draft_added",
                    "change": {
                        "id": "draft.object.TEST.NPC.1",
                        "status": "draft",
                        "validationStatus": "pending",
                        "title": body["change"]["title"],
                    },
                    "summary": {"total": 3},
                }
            elif path.endswith(
                (
                    "/authoring/objects/propose",
                    "/authoring/warps/propose",
                    "/authoring/trainers/propose",
                    "/authoring/encounters/propose",
                )
            ):
                payload = {
                    "status": "draft_added",
                    "change": {
                        "id": "draft.typed.TEST.1",
                        "status": "draft",
                        "validationStatus": "pending",
                        "title": body["title"],
                    },
                    "summary": {"total": 3},
                    "typedAuthoring": {"schemaVersion": "typed-v1"},
                }
            elif path.endswith("/authoring/progression/propose"):
                payload = {
                    "status": "draft_added",
                    "change": {
                        "id": "draft.progression.TEST.1",
                        "status": "draft",
                        "validationStatus": "pending",
                        "title": body["title"],
                    },
                    "summary": {"total": 3},
                    "typedAuthoring": {
                        "schemaVersion": "typed-v1",
                        "targetType": "progression_story",
                        "sourceBinding": "server_resolved",
                    },
                }
            elif path.endswith("/drafts/review"):
                payload = {
                    "status": "approved" if body["approve"] else "approval_revoked",
                    "change": {
                        "id": body["draftId"],
                        "reviewDigest": "b" * 64,
                        "status": "ready" if body["approve"] else "draft",
                        "validationStatus": "approved" if body["approve"] else "pending",
                    },
                    "summary": {"total": 3},
                }
            elif path.endswith("/drafts/revise"):
                payload = {
                    "status": "revised",
                    "change": {
                        "id": body["draftId"],
                        "reviewDigest": "c" * 64,
                        "status": "draft",
                        "validationStatus": "pending",
                        **body["patch"],
                    },
                    "summary": {"total": 3},
                }
            elif path.endswith("/drafts/discard"):
                payload = {
                    "status": "discarded",
                    "draftId": body["draftId"],
                    "summary": {"total": 2},
                }
            elif path.endswith("/drafts"):
                payload = {
                    "status": "ready",
                    "summary": {"total": 2},
                    "changes": [
                        {"id": "draft-1", "title": "One"},
                        {"id": "draft-2", "title": "Two"},
                    ],
                }
            elif path.endswith("/chimera/builds/preflight"):
                payload = {
                    "status": "ready",
                    "queueDigest": "d" * 64,
                    "summary": {
                        "activeDrafts": 2,
                        "unapprovedDrafts": 0,
                        "primaryProfileReady": True,
                    },
                    "unapprovedDraftIds": [],
                    "buildProfile": {"id": "pokemon_hns_generated", "ready": True},
                    "blockers": [],
                }
            elif path.endswith("/chimera/builds/start"):
                payload = {
                    "status": "build_started",
                    "workspace": {"generated_root": "tools/workbench_data/generated_builds/mcp_x"},
                    "job": {"id": "build_20260927_200000_deadbeef", "status": "queued"},
                }
            elif path.endswith("/builds/cancel"):
                payload = {
                    "status": "requested",
                    "job": {"id": body["jobId"], "status": "cancelling"},
                }
            elif path.endswith("/builds"):
                payload = (
                    {
                        "status": "found",
                        "job": {
                            "id": "build_20260927_200000_deadbeef",
                            "status": "running",
                        },
                    }
                    if "jobId=" in str(request.url)
                    else {
                        "status": "ready",
                        "summary": {"jobs": 1},
                        "jobs": [{"id": "build_20260927_200000_deadbeef"}],
                    }
                )
            elif path.endswith("/candidate"):
                payload = {
                    "status": "ready",
                    "summary": {"selected_build_id": "mcp_x"},
                    "candidate": {"rom_path": "generated.gba", "rom": {"sha256": "b" * 64}},
                    "blockers": [],
                }
            elif path.endswith("/playtest"):
                payload = {
                    "status": "ready",
                    "summary": {"blockers": 0},
                    "latest_rom": {"path": "managed.gba", "sha256": "c" * 64},
                    "qualification": {
                        "status": "qualification_incomplete",
                        "candidate": {"romSha256": "c" * 64},
                        "campaign": {"id": "pokemon_legacy_main"},
                        "summary": {
                            "checks": 21,
                            "passed": 1,
                            "notRun": 20,
                            "releaseReady": False,
                        },
                        "checks": [
                            {
                                "id": "boot_new_game",
                                "state": "passed",
                                "artifactRefs": ["reports/boot.json"],
                            }
                        ],
                        "blockers": ["20 campaign qualification check(s) are not run."],
                    },
                    "blockers": [],
                    "warnings": [],
                }
            else:
                return httpx.Response(404, json={"status": "not_found"}, request=request)
            return httpx.Response(200, json=payload, request=request)

        return httpx.MockTransport(handler)


def connector(fake: FakeROMbuilder | None = None) -> tuple[ROMbuilderConnector, FakeROMbuilder]:
    fixture = fake or FakeROMbuilder()
    settings = ROMbuilderSettings(
        base_url="http://rombuilder.internal",
        token_reference=TEST_TOKEN_REFERENCE,
        allow_insecure_http=True,
    )
    client = ROMbuilderClient(
        settings,
        ROMbuilderStaticTokenProvider(TEST_SERVICE_TOKEN),
        transport=fixture.transport(),
    )
    return ROMbuilderConnector(client, allowed_client_ids={CLIENT_ID}), fixture


class ROMbuilderConnectorTests(unittest.TestCase):
    def test_mcp_runtime_publishes_exact_tools_and_invokes_authenticated_reads(self) -> None:
        from services.runtime.common import identity_assertion
        from services.runtime.connector_rombuilder import build_server

        instance, fixture = connector()
        signing_key = b"fixture-rombuilder-runtime-identity-key"
        headers = {
            "x-itworx-project": "rombuilder",
            "x-itworx-environment": "prod",
            "x-itworx-client-id": str(CLIENT_ID),
            "x-itworx-trace-id": TRACE_ID,
            "x-itworx-identity-assertion": identity_assertion(
                signing_key,
                project="rombuilder",
                environment="prod",
                client_id=str(CLIENT_ID),
                trace_id=TRACE_ID,
            ),
        }
        runtime_context = SimpleNamespace(
            request_context=SimpleNamespace(request=SimpleNamespace(headers=headers))
        )
        admission_calls: list[dict[str, object]] = []

        def allow_test_admission(_snapshot: object, **kwargs: object) -> None:
            admission_calls.append(kwargs)

        managed_source_patch = patch(
            "services.runtime.connector_rombuilder.FixedManagedActivationSourceV2",
            return_value=SimpleNamespace(load_snapshot=lambda: object()),
        )
        admission_patch = patch(
            "services.runtime.connector_rombuilder.request_connector_admission",
            side_effect=allow_test_admission,
        )
        managed_source_patch.start()
        admission_patch.start()
        try:
            with (
                patch(
                    "services.runtime.connector_rombuilder.build_connector",
                    return_value=(instance, {"rombuilder"}),
                ),
                patch(
                    "services.runtime.connector_rombuilder.load_connector_identity_key",
                    return_value=signing_key,
                ),
            ):
                server = build_server()
            tools = asyncio.run(server.list_tools())
            publications = {tool.canonical_name: tool for tool in instance.tools()}
            self.assertEqual(
                {tool.name for tool in tools}, {tool.canonical_name for tool in instance.tools()}
            )
            self.assertEqual(len(tools), 19)
            for tool in tools:
                publication = publications[tool.name]
                self.assertEqual(tool.input_schema, publication.input_schema, tool.name)
                self.assertEqual(tool.output_schema, publication.output_schema, tool.name)
                self.assertIsNotNone(tool.annotations, tool.name)
                self.assertEqual(
                    tool.annotations.read_only_hint,
                    publication.read_only,
                    tool.name,
                )
                wire_tool = tool.model_dump(by_alias=True)
                self.assertEqual(wire_tool["inputSchema"], publication.input_schema, tool.name)
                self.assertEqual(wire_tool["outputSchema"], publication.output_schema, tool.name)
                self.assertEqual(
                    wire_tool["annotations"]["readOnlyHint"],
                    publication.read_only,
                    tool.name,
                )
            self.assertEqual(asyncio.run(server.list_resources()), [])
            status = asyncio.run(server.call_tool("rombuilder.status.get", {}, runtime_context))
            search = asyncio.run(
                server.call_tool(
                    "rombuilder.authoring.search",
                    {"domain": "maps", "query": "bark", "limit": 1},
                    runtime_context,
                )
            )
            status_wire = status.model_dump(by_alias=True)
            search_wire = search.model_dump(by_alias=True)
            self.assertFalse(status_wire["isError"])
            self.assertFalse(search_wire["isError"])
            self.assertEqual(status_wire["structuredContent"]["data"]["status"], "ready")
            self.assertEqual(
                search_wire["structuredContent"]["data"]["items"][0]["canonicalId"],
                "map:johto:new_bark_town",
            )
            self.assertNotIn(TEST_SERVICE_TOKEN, repr((status, search)))
            self.assertEqual(
                [request["path"] for request in fixture.requests],
                ["/api/automation/v1/status", "/api/automation/v1/authoring/search"],
            )
            self.assertEqual(
                [call["tool"] for call in admission_calls],
                ["rombuilder.status.get", "rombuilder.authoring.search"],
            )
            self.assertTrue(all(call["client_id"] == str(CLIENT_ID) for call in admission_calls))

            invalid_arguments = (
                ("rombuilder.status.get", {"unexpected": True}),
                (
                    "rombuilder.authoring.trainer.propose",
                    {
                        "request": {
                            "changeType": "add",
                            "title": "Test trainer",
                            "regionId": "johto",
                            "mapId": "test",
                            "targetId": "trainer-1",
                            "updates": {
                                "party": [{"species": "Pikachu", "level": 12, "sourceFile": "x"}]
                            },
                        }
                    },
                ),
                (
                    "rombuilder.authoring.trainer.propose",
                    {
                        "request": {
                            "changeType": "add",
                            "title": "Test trainer",
                            "regionId": "johto",
                            "mapId": "test",
                            "targetId": "trainer-1",
                            "updates": {"party": [{"species": "Pikachu", "level": "12"}]},
                        }
                    },
                ),
                ("rombuilder.authoring.search", {"domain": 7}),
            )
            from mcp.server.mcpserver.exceptions import ToolError

            for tool_name, arguments in invalid_arguments:
                with self.subTest(tool=tool_name):
                    with self.assertRaises(ToolError) as rejected:
                        asyncio.run(server.call_tool(tool_name, arguments, runtime_context))
                    self.assertEqual(str(rejected.exception), "Invalid ROMbuilder tool arguments")
                    self.assertNotIn(TEST_SERVICE_TOKEN, str(rejected.exception))
            self.assertEqual(len(admission_calls), 2)
            self.assertEqual(
                [request["path"] for request in fixture.requests],
                ["/api/automation/v1/status", "/api/automation/v1/authoring/search"],
            )
        finally:
            admission_patch.stop()
            managed_source_patch.stop()
            instance.client.close()

    def test_mcp_runtime_rejects_unbound_or_unsigned_identity_before_upstream(self) -> None:
        from mcp.server.mcpserver.exceptions import ToolError

        from services.runtime.common import identity_assertion
        from services.runtime.connector_rombuilder import build_server

        signing_key = b"fixture-rombuilder-runtime-identity-key"
        for project, environment, client_id, signed in (
            ("another-project", "prod", str(CLIENT_ID), True),
            ("rombuilder", "dev", str(CLIENT_ID), True),
            ("rombuilder", "prod", str(uuid4()), True),
            ("rombuilder", "prod", str(CLIENT_ID), False),
        ):
            with self.subTest(project=project, environment=environment, signed=signed):
                instance, fixture = connector()
                headers = {
                    "x-itworx-project": project,
                    "x-itworx-environment": environment,
                    "x-itworx-client-id": client_id,
                    "x-itworx-trace-id": TRACE_ID,
                }
                if signed:
                    headers["x-itworx-identity-assertion"] = identity_assertion(
                        signing_key,
                        project=project,
                        environment=environment,
                        client_id=client_id,
                        trace_id=TRACE_ID,
                    )
                runtime_context = SimpleNamespace(
                    request_context=SimpleNamespace(request=SimpleNamespace(headers=headers))
                )
                try:
                    with (
                        patch(
                            "services.runtime.connector_rombuilder.build_connector",
                            return_value=(instance, {"rombuilder"}),
                        ),
                        patch(
                            "services.runtime.connector_rombuilder.load_connector_identity_key",
                            return_value=signing_key,
                        ),
                    ):
                        server = build_server()
                    with self.assertRaises(ToolError) as rejected:
                        asyncio.run(server.call_tool("rombuilder.status.get", {}, runtime_context))
                    self.assertNotIn(TEST_SERVICE_TOKEN, str(rejected.exception))
                    self.assertEqual(fixture.requests, [])
                finally:
                    instance.client.close()

    def test_mcp_runtime_rechecks_admission_before_each_compound_upstream_request(self) -> None:
        from mcp.server.mcpserver.exceptions import ToolError

        from services.runtime.common import identity_assertion
        from services.runtime.connector_rombuilder import build_server

        instance, fixture = connector()
        signing_key = b"fixture-rombuilder-runtime-identity-key"
        headers = {
            "x-itworx-project": "rombuilder",
            "x-itworx-environment": "prod",
            "x-itworx-client-id": str(CLIENT_ID),
            "x-itworx-trace-id": TRACE_ID,
            "x-itworx-identity-assertion": identity_assertion(
                signing_key,
                project="rombuilder",
                environment="prod",
                client_id=str(CLIENT_ID),
                trace_id=TRACE_ID,
            ),
        }
        runtime_context = SimpleNamespace(
            request_context=SimpleNamespace(request=SimpleNamespace(headers=headers))
        )
        admission_calls: list[str] = []

        def revoke_after_plan(_snapshot: object, **kwargs: object) -> None:
            admission_calls.append(str(kwargs["tool"]))
            if len(admission_calls) == 2:
                raise PermissionError("activation was revoked after the plan read")

        managed_source_patch = patch(
            "services.runtime.connector_rombuilder.FixedManagedActivationSourceV2",
            return_value=SimpleNamespace(load_snapshot=lambda: object()),
        )
        admission_patch = patch(
            "services.runtime.connector_rombuilder.request_connector_admission",
            side_effect=revoke_after_plan,
        )
        managed_source_patch.start()
        admission_patch.start()
        try:
            with (
                patch(
                    "services.runtime.connector_rombuilder.build_connector",
                    return_value=(instance, {"rombuilder"}),
                ),
                patch(
                    "services.runtime.connector_rombuilder.load_connector_identity_key",
                    return_value=signing_key,
                ),
            ):
                server = build_server()
            with self.assertRaises(ToolError):
                asyncio.run(
                    server.call_tool(
                        "rombuilder.draft.revise",
                        {
                            "draft_id": "draft.object.TEST.NPC.1",
                            "expected_digest": "a" * 64,
                            "patch": {"after": {"x": 3}},
                        },
                        runtime_context,
                    )
                )
            self.assertEqual(
                admission_calls,
                ["rombuilder.draft.revise", "rombuilder.draft.revise"],
            )
            self.assertEqual(
                [request["path"] for request in fixture.requests],
                ["/api/automation/v1/drafts/plan"],
            )
        finally:
            admission_patch.stop()
            managed_source_patch.stop()
            instance.client.close()

    def test_all_runtime_tools_deny_before_upstream_when_admission_fails(self) -> None:
        from mcp.server.mcpserver.exceptions import ToolError

        from services.runtime.common import identity_assertion
        from services.runtime.connector_rombuilder import build_server

        instance, fixture = connector()
        signing_key = b"fixture-rombuilder-runtime-identity-key"
        headers = {
            "x-itworx-project": "rombuilder",
            "x-itworx-environment": "prod",
            "x-itworx-client-id": str(CLIENT_ID),
            "x-itworx-trace-id": TRACE_ID,
            "x-itworx-identity-assertion": identity_assertion(
                signing_key,
                project="rombuilder",
                environment="prod",
                client_id=str(CLIENT_ID),
                trace_id=TRACE_ID,
            ),
        }
        runtime_context = SimpleNamespace(
            request_context=SimpleNamespace(request=SimpleNamespace(headers=headers))
        )
        calls: list[str] = []

        def deny_test_admission(_snapshot: object, **kwargs: object) -> None:
            calls.append(str(kwargs["tool"]))
            raise PermissionError("explicit test admission denial")

        tool_arguments: dict[str, dict[str, object]] = {
            "rombuilder.status.get": {},
            "rombuilder.authoring.search": {"domain": "maps"},
            "rombuilder.draft.plan": {"draft_id": "draft-1"},
            "rombuilder.draft.list": {},
            "rombuilder.draft.propose": {
                "change": {
                    "targetType": "object",
                    "type": "add",
                    "title": "test",
                    "targetId": "obj-1",
                    "regionId": "region-1",
                    "mapId": "map-1",
                    "after": {"id": "obj-1"},
                }
            },
            "rombuilder.authoring.object.propose": {
                "request": {
                    "changeType": "add",
                    "title": "test",
                    "regionId": "region-1",
                    "mapId": "map-1",
                    "targetId": "obj-1",
                }
            },
            "rombuilder.authoring.warp.propose": {
                "request": {
                    "changeType": "add",
                    "title": "test",
                    "regionId": "region-1",
                    "mapId": "map-1",
                    "targetId": "warp-1",
                }
            },
            "rombuilder.authoring.trainer.propose": {
                "request": {
                    "changeType": "add",
                    "title": "test",
                    "regionId": "region-1",
                    "mapId": "map-1",
                    "targetId": "trainer-1",
                }
            },
            "rombuilder.authoring.encounter.propose": {
                "request": {
                    "changeType": "add",
                    "title": "test",
                    "regionId": "region-1",
                    "mapId": "map-1",
                    "targetId": "encounter-1",
                }
            },
            "rombuilder.authoring.progression.propose": {
                "request": {
                    "changeType": "update",
                    "title": "test",
                    "targetId": "progression-1",
                    "updates": {"flag": "FLAG_TEST"},
                }
            },
            "rombuilder.draft.review": {
                "draft_id": "draft-1",
                "expected_digest": "a" * 64,
                "approve": False,
            },
            "rombuilder.draft.revise": {
                "draft_id": "draft-1",
                "expected_digest": "a" * 64,
                "patch": {"title": "revised"},
            },
            "rombuilder.draft.discard": {
                "draft_id": "draft-1",
                "expected_digest": "a" * 64,
            },
            "rombuilder.build.status": {},
            "rombuilder.chimera.build.preflight": {},
            "rombuilder.chimera.build.start": {"idempotency_key": "test-attempt-1"},
            "rombuilder.build.cancel": {"job_id": "build_20261016_123456_abcdef01"},
            "rombuilder.candidate.get": {},
            "rombuilder.playtest.status": {},
        }
        managed_source_patch = patch(
            "services.runtime.connector_rombuilder.FixedManagedActivationSourceV2",
            return_value=SimpleNamespace(load_snapshot=lambda: object()),
        )
        admission_patch = patch(
            "services.runtime.connector_rombuilder.request_connector_admission",
            side_effect=deny_test_admission,
        )
        managed_source_patch.start()
        admission_patch.start()
        try:
            with (
                patch(
                    "services.runtime.connector_rombuilder.build_connector",
                    return_value=(instance, {"rombuilder"}),
                ),
                patch(
                    "services.runtime.connector_rombuilder.load_connector_identity_key",
                    return_value=signing_key,
                ),
            ):
                server = build_server()
            for tool_name, arguments in tool_arguments.items():
                try:
                    result = asyncio.run(server.call_tool(tool_name, arguments, runtime_context))
                except ToolError as error:
                    self.assertNotIn(TEST_SERVICE_TOKEN, str(error), tool_name)
                else:
                    self.assertTrue(result.isError, tool_name)
            self.assertEqual(calls, list(tool_arguments))
            self.assertEqual(fixture.requests, [])
        finally:
            admission_patch.stop()
            managed_source_patch.stop()
            instance.client.close()

    def test_client_redacts_exact_token_from_nested_unlabelled_status_fields(self) -> None:
        def handler(request: httpx.Request) -> httpx.Response:
            return httpx.Response(
                200,
                json={
                    "status": "ready",
                    "health": {"status": TEST_SERVICE_TOKEN},
                    "details": [{"message": f"upstream echoed {TEST_SERVICE_TOKEN}"}],
                    "metadata": {f"event-{TEST_SERVICE_TOKEN}": "received"},
                },
                request=request,
            )

        settings = ROMbuilderSettings(
            base_url="http://rombuilder.internal",
            token_reference=TEST_TOKEN_REFERENCE,
            allow_insecure_http=True,
        )
        client = ROMbuilderClient(
            settings,
            ROMbuilderStaticTokenProvider(TEST_SERVICE_TOKEN),
            transport=httpx.MockTransport(handler),
        )
        try:
            output = client.status(str(CLIENT_ID))
            self.assertEqual(output["status"], "ready")
            self.assertEqual(output["health"]["status"], "<redacted>")
            self.assertEqual(output["details"][0]["message"], "upstream echoed <redacted>")
            self.assertEqual(output["metadata"], {"event-<redacted>": "received"})
            self.assertNotIn(TEST_SERVICE_TOKEN, json.dumps(output))
        finally:
            client.close()

    def test_readiness_uses_safe_fallback_for_upstream_error_code_echo(self) -> None:
        def handler(request: httpx.Request) -> httpx.Response:
            return httpx.Response(
                422,
                json={"status": "rejected", "error": {"code": TEST_SERVICE_TOKEN}},
                request=request,
            )

        settings = ROMbuilderSettings(
            base_url="http://rombuilder.internal",
            token_reference=TEST_TOKEN_REFERENCE,
            allow_insecure_http=True,
        )
        client = ROMbuilderClient(
            settings,
            ROMbuilderStaticTokenProvider(TEST_SERVICE_TOKEN),
            transport=httpx.MockTransport(handler),
        )
        instance = ROMbuilderConnector(client, allowed_client_ids={CLIENT_ID})
        try:
            output = instance.readiness()
            self.assertEqual(output["status"], "unavailable")
            self.assertEqual(output["reason"], "ROMBUILDER_REJECTED")
            self.assertNotIn(TEST_SERVICE_TOKEN, repr(output))
        finally:
            client.close()

    def test_client_preserves_only_allowlisted_upstream_error_codes(self) -> None:
        def handler(request: httpx.Request) -> httpx.Response:
            return httpx.Response(
                422,
                json={"error": {"code": "validation_failed"}},
                request=request,
            )

        settings = ROMbuilderSettings(
            base_url="http://rombuilder.internal",
            token_reference=TEST_TOKEN_REFERENCE,
            allow_insecure_http=True,
        )
        client = ROMbuilderClient(
            settings,
            ROMbuilderStaticTokenProvider(TEST_SERVICE_TOKEN),
            transport=httpx.MockTransport(handler),
        )
        try:
            with self.assertRaises(ROMbuilderError) as raised:
                client.status(str(CLIENT_ID))
            self.assertEqual(raised.exception.code, "ROMBUILDER_VALIDATION_FAILED")
            self.assertEqual(str(raised.exception), "ROMbuilder rejected the automation request")
        finally:
            client.close()

    def test_status_maps_bounded_summary(self) -> None:
        instance, fixture = connector()
        try:
            result = instance.status_get(context())
            self.assertEqual(result["data"]["status"], "ready")
            self.assertEqual(result["data"]["drafts"]["total"], 2)
            self.assertEqual(result["data"]["candidate"]["status"], "ready")
            self.assertEqual(fixture.requests[0]["method"], "GET")
        finally:
            instance.client.close()

    def test_authoring_search_is_domain_bounded(self) -> None:
        instance, fixture = connector()
        try:
            result = instance.authoring_search(context(), "maps", "bark", 10)
            self.assertEqual(result["data"]["suggestedTargetType"], "map")
            self.assertEqual(result["data"]["items"][0]["canonicalId"], "map:johto:new_bark_town")
            request = fixture.requests[-1]
            self.assertEqual(request["method"], "GET")
            self.assertIn("domain=maps", request["query"])
            with self.assertRaises(ROMbuilderError):
                instance.authoring_search(context(), "filesystem", "", 10)
        finally:
            instance.client.close()

    def test_draft_plan_is_read_only_and_identifier_bounded(self) -> None:
        instance, fixture = connector()
        try:
            result = instance.draft_plan(context(), "draft.object.TEST.NPC.1")
            self.assertEqual(result["data"]["plan"]["sourceCollection"], "object_events")
            self.assertEqual(fixture.requests[-1]["method"], "GET")
            with self.assertRaises(ROMbuilderError):
                instance.draft_plan(context(), "../../draft")
        finally:
            instance.client.close()

    def test_draft_proposal_is_forwarded_without_source_control_fields(self) -> None:
        instance, fixture = connector()
        try:
            change = {
                "type": "update",
                "title": "Move NPC",
                "targetType": "object",
                "targetId": "NPC",
                "regionId": "johto",
                "mapId": "TEST",
                "before": {"x": 1},
                "after": {"x": 2},
            }
            result = instance.draft_propose(context(), change)
            self.assertEqual(result["data"]["status"], "draft_added")
            request = fixture.requests[-1]
            self.assertEqual(request["path"], "/api/automation/v1/drafts/propose")
            self.assertEqual(request["body"], {"change": change})
            self.assertNotIn("sourcePatch", request["body"]["change"])
        finally:
            instance.client.close()

    def test_typed_authoring_forwards_only_semantic_request_fields(self) -> None:
        instance, fixture = connector()
        request = {
            "changeType": "update",
            "title": "Move NPC",
            "summary": "Semantic move",
            "regionId": "johto",
            "mapId": "TEST",
            "targetId": "NPC",
            "before": {"id": "NPC", "x": 1, "y": 2},
            "updates": {"x": 3},
        }
        try:
            result = instance.authoring_object_propose(context(), request)
            self.assertEqual(result["data"]["status"], "draft_added")
            sent = fixture.requests[-1]
            self.assertEqual(
                sent["path"],
                "/api/automation/v1/authoring/objects/propose",
            )
            self.assertEqual(sent["body"], request)
            with self.assertRaises(ROMbuilderError):
                instance.authoring_object_propose(
                    context(),
                    {
                        **request,
                        "updates": {
                            "x": 4,
                            "sourcePath": "../../private",
                        },
                    },
                )
            with self.assertRaises(ROMbuilderError):
                instance.authoring_object_propose(
                    context(),
                    {**request, "force": True},
                )
        finally:
            instance.client.close()

    def test_progression_authoring_is_bounded_to_record_and_semantic_update(self) -> None:
        instance, fixture = connector()
        request = {
            "changeType": "update",
            "title": "Update story flag",
            "summary": "Server-bound progression change",
            "targetId": "TestMap:10",
            "updates": {"flag": "FLAG_STORY_NEW"},
        }
        try:
            result = instance.authoring_progression_propose(context(), request)
            self.assertEqual(result["data"]["status"], "draft_added")
            sent = fixture.requests[-1]
            self.assertEqual(
                sent["path"],
                "/api/automation/v1/authoring/progression/propose",
            )
            self.assertEqual(sent["body"], request)
            with self.assertRaises(ROMbuilderError):
                instance.authoring_progression_propose(
                    context(),
                    {**request, "changeType": "delete"},
                )
            with self.assertRaises(ROMbuilderError):
                instance.authoring_progression_propose(
                    context(),
                    {**request, "sourceFile": "../../private"},
                )
            with self.assertRaises(ROMbuilderError):
                instance.authoring_progression_propose(
                    context(),
                    {**request, "updates": {"sourcePath": "../../private"}},
                )
            with self.assertRaises(ROMbuilderError):
                instance.authoring_progression_propose(
                    context(),
                    {**request, "updates": {"flag": "FLAG_X", "value": 3}},
                )
            with self.assertRaises(ROMbuilderError):
                instance.authoring_progression_propose(
                    context(),
                    {**request, "updates": {"value": 10000}},
                )
        finally:
            instance.client.close()

    def test_draft_review_is_bound_to_exact_review_digest(self) -> None:
        instance, fixture = connector()
        try:
            result = instance.draft_review(
                context(),
                "draft.object.TEST.NPC.1",
                "a" * 64,
                True,
            )
            self.assertEqual(result["data"]["status"], "approved")
            request = fixture.requests[-1]
            self.assertEqual(
                request["body"],
                {
                    "draftId": "draft.object.TEST.NPC.1",
                    "expectedDigest": "a" * 64,
                    "approve": True,
                },
            )
            with self.assertRaises(ROMbuilderError):
                instance.draft_review(
                    context(),
                    "draft.object.TEST.NPC.1",
                    "not-a-digest",
                    True,
                )
        finally:
            instance.client.close()

    def test_draft_revise_is_digest_bound_and_patch_limited(self) -> None:
        instance, fixture = connector()
        try:
            result = instance.draft_revise(
                context(),
                "draft.object.TEST.NPC.1",
                "a" * 64,
                {"title": "Adjusted", "summary": "Review correction", "after": {"x": 3}},
            )
            self.assertEqual(result["data"]["status"], "revised")
            request = fixture.requests[-1]
            self.assertEqual(request["path"], "/api/automation/v1/drafts/revise")
            self.assertEqual(
                request["body"],
                {
                    "draftId": "draft.object.TEST.NPC.1",
                    "expectedDigest": "a" * 64,
                    "patch": {
                        "title": "Adjusted",
                        "summary": "Review correction",
                        "after": {"x": 3},
                    },
                },
            )
            with self.assertRaises(ROMbuilderError):
                instance.draft_revise(
                    context(),
                    "draft.object.TEST.NPC.1",
                    "a" * 64,
                    {"sourcePatch": {"path": "forbidden"}},
                )
        finally:
            instance.client.close()

    def test_draft_discard_is_digest_bound_without_force_surface(self) -> None:
        instance, fixture = connector()
        try:
            result = instance.draft_discard(
                context(),
                "draft.object.TEST.NPC.1",
                "a" * 64,
            )
            self.assertEqual(result["data"]["status"], "discarded")
            request = fixture.requests[-1]
            self.assertEqual(request["path"], "/api/automation/v1/drafts/discard")
            self.assertEqual(
                request["body"],
                {
                    "draftId": "draft.object.TEST.NPC.1",
                    "expectedDigest": "a" * 64,
                },
            )
            self.assertNotIn("force", request["body"])
        finally:
            instance.client.close()

    def test_draft_proposal_publication_excludes_source_and_command_controls(self) -> None:
        from jsonschema import Draft202012Validator, ValidationError

        instance, _ = connector()
        try:
            publication = {tool.canonical_name: tool for tool in instance.tools()}[
                "rombuilder.draft.propose"
            ]
            schema = publication.input_schema
            change = schema["properties"]["change"]
            target_types = {
                definition["properties"]["targetType"]["const"]
                for name, definition in schema["$defs"].items()
                if name.endswith("DraftChange")
            }
            self.assertEqual(
                target_types,
                {"object", "warp", "trainer", "encounter"},
            )
            self.assertEqual(len(change["oneOf"]), 4)
            Draft202012Validator.check_schema(schema)
            validator = Draft202012Validator(schema)
            validator.validate(
                {
                    "change": {
                        "type": "update",
                        "title": "Move NPC",
                        "targetType": "object",
                        "targetId": "NPC",
                        "regionId": "johto",
                        "mapId": "TEST",
                        "after": {"x": 3, "y": 4},
                    }
                }
            )
            with self.assertRaises(ValidationError):
                validator.validate(
                    {
                        "change": {
                            "type": "update",
                            "title": "Move NPC",
                            "targetType": "object",
                            "targetId": "NPC",
                            "regionId": "johto",
                            "mapId": "TEST",
                            "after": {"x": 3, "sourcePath": "../../private"},
                        }
                    }
                )
            for name, definition in schema["$defs"].items():
                if name.endswith("DraftChange"):
                    properties = definition["properties"]
                    self.assertNotIn("sourcePatch", properties)
                    self.assertNotIn("patchIntent", properties)
                    self.assertNotIn("editorMeta", properties)
                    self.assertNotIn("customCommand", properties)
                    self.assertNotIn("customBuildRoot", properties)
        finally:
            instance.client.close()

    def test_nested_target_schemas_are_recursive_and_bounded(self) -> None:
        from jsonschema import Draft202012Validator

        instance, fixture = connector()
        publications = {tool.canonical_name: tool for tool in instance.tools()}
        trainer_schema = publications["rombuilder.authoring.trainer.propose"].input_schema
        Draft202012Validator.check_schema(trainer_schema)
        request = {
            "changeType": "update",
            "title": "Tune trainer party",
            "regionId": "johto",
            "mapId": "TEST",
            "targetId": "TRAINER_1",
            "updates": {
                "party": [
                    {
                        "species": "Pikachu",
                        "level": 12,
                        "moves": ["Thunderbolt", "Quick Attack", "Tail Whip", "Growl"],
                    }
                ]
            },
        }
        try:
            Draft202012Validator(trainer_schema).validate({"request": request})
            result = instance.authoring_trainer_propose(context(), request)
            self.assertEqual(result["data"]["status"], "draft_added")
            self.assertEqual(
                fixture.requests[-1]["body"]["updates"]["party"][0]["moves"][-1], "Growl"
            )
            request["updates"]["party"][0]["sourcePath"] = "../../private"
            with self.assertRaises(ROMbuilderError):
                instance.authoring_trainer_propose(context(), request)
            self.assertEqual(len(fixture.requests), 1)

            oversized_party = {
                **request,
                "updates": {"party": [{"species": "Pikachu", "level": 12} for _ in range(7)]},
            }
            with self.assertRaises(ROMbuilderError):
                instance.authoring_trainer_propose(context(), oversized_party)
            oversized_moves = {
                **request,
                "updates": {
                    "party": [
                        {
                            "species": "Pikachu",
                            "level": 12,
                            "moves": ["A", "B", "C", "D", "E"],
                        }
                    ]
                },
            }
            with self.assertRaises(ROMbuilderError):
                instance.authoring_trainer_propose(context(), oversized_moves)
            self.assertEqual(len(fixture.requests), 1)
        finally:
            instance.client.close()

    def test_each_typed_target_recursively_rejects_unregistered_record_fields(self) -> None:
        from jsonschema import Draft202012Validator, ValidationError

        instance, fixture = connector()
        publications = {tool.canonical_name: tool for tool in instance.tools()}
        cases = (
            (
                "object",
                "rombuilder.authoring.object.propose",
                instance.authoring_object_propose,
                {"x": 2},
                {"x": 2, "sourcePath": "../../private"},
            ),
            (
                "warp",
                "rombuilder.authoring.warp.propose",
                instance.authoring_warp_propose,
                {"targetMap": "VIRIDIAN_CITY", "targetWarp": 1},
                {"targetMap": "VIRIDIAN_CITY", "customCommand": "rm -rf /"},
            ),
            (
                "trainer",
                "rombuilder.authoring.trainer.propose",
                instance.authoring_trainer_propose,
                {"party": [{"species": "Pikachu", "level": 12}]},
                {"party": [{"species": "Pikachu", "level": 12, "sourceFile": "../../x"}]},
            ),
            (
                "encounter",
                "rombuilder.authoring.encounter.propose",
                instance.authoring_encounter_propose,
                {"species": "Pikachu", "level": 12},
                {"species": "Pikachu", "level": 12, "shell": "true"},
            ),
        )
        try:
            for target, tool_name, invoke, valid_record, invalid_record in cases:
                with self.subTest(target=target):
                    schema = publications[tool_name].input_schema
                    Draft202012Validator.check_schema(schema)
                    validator = Draft202012Validator(schema)
                    base = {
                        "changeType": "update",
                        "title": f"Update {target}",
                        "regionId": "johto",
                        "mapId": "TEST",
                        "targetId": f"{target}-1",
                    }
                    validator.validate({"request": {**base, "updates": valid_record}})
                    invoke(context(), {**base, "updates": valid_record})
                    with self.assertRaises(ValidationError):
                        validator.validate({"request": {**base, "updates": invalid_record}})
                    with self.assertRaises(ROMbuilderError):
                        invoke(context(), {**base, "updates": invalid_record})
            self.assertEqual(len(fixture.requests), 4)
        finally:
            instance.client.close()

    def test_connector_authorization_is_exact_and_checked_before_upstream_call(self) -> None:
        instance, fixture = connector()
        original = context()
        denied_contexts = (
            original.model_copy(update={"project_slug": "other-project"}),
            original.model_copy(update={"environment": "dev"}),
            original.model_copy(update={"client_id": UUID("44444444-4444-4444-4444-444444444444")}),
            original.model_copy(update={"client_id": None}),
        )
        try:
            for denied in denied_contexts:
                with self.subTest(denied=denied):
                    with self.assertRaises(PermissionError):
                        instance.status_get(denied)
            self.assertEqual(fixture.requests, [])
            self.assertEqual(instance.status_get(context())["data"]["status"], "ready")
            self.assertEqual(len(fixture.requests), 1)
        finally:
            instance.client.close()

    def test_output_redacts_secrets_and_enforces_nested_budgets(self) -> None:
        instance, _ = connector()
        try:
            result = instance._envelope(
                context(),
                {
                    "access_token": "fixture-secret-value",
                    "nested": {
                        "apiKey": "nested-fixture-secret",
                        "message": "Authorization: Bearer abcdefghijklmnop",
                    },
                    "long": "x" * 5000,
                    "items": list(range(125)),
                    "notFinite": float("nan"),
                    "deep": [[[[[[[[[["too deep"]]]]]]]]]],
                },
            )
            rendered = json.dumps(result)
            self.assertNotIn("fixture-secret-value", rendered)
            self.assertNotIn("nested-fixture-secret", rendered)
            self.assertNotIn("abcdefghijklmnop", rendered)
            self.assertIn("<redacted>", rendered)
            self.assertEqual(result["data"]["notFinite"], "<omitted>")
            self.assertEqual(len(result["data"]["long"].encode("utf-8")), 4096)
            self.assertEqual(len(result["data"]["items"]), 100)
            self.assertTrue(result["meta"]["truncated"])
            with self.assertRaisesRegex(ROMbuilderError, "public budget"):
                instance._envelope(context(), {"items": ["x" * 4096 for _ in range(100)]})
        finally:
            instance.client.close()

    def test_chimera_build_preflight_is_read_only(self) -> None:
        instance, fixture = connector()
        try:
            result = instance.chimera_build_preflight(context())
            self.assertEqual(result["data"]["status"], "ready")
            self.assertEqual(result["data"]["summary"]["unapprovedDrafts"], 0)
            self.assertEqual(fixture.requests[-1]["method"], "GET")
            self.assertEqual(
                fixture.requests[-1]["path"],
                "/api/automation/v1/chimera/builds/preflight",
            )
        finally:
            instance.client.close()

    def test_chimera_build_sends_only_idempotency_and_timeout(self) -> None:
        instance, fixture = connector()
        try:
            result = instance.chimera_build_start(context(), "chatgpt-call-001", 1800)
            self.assertEqual(result["data"]["status"], "build_started")
            request = fixture.requests[-1]
            self.assertEqual(
                request["body"],
                {"idempotencyKey": "chatgpt-call-001", "timeoutSeconds": 1800},
            )
            self.assertNotIn("customCommand", repr(request["body"]))
            self.assertNotIn("customBuildRoot", repr(request["body"]))
        finally:
            instance.client.close()

    def test_build_job_identifier_is_strict(self) -> None:
        instance, _ = connector()
        try:
            with self.assertRaises(ROMbuilderError):
                instance.build_status(context(), "../../job")
            with self.assertRaises(ROMbuilderError):
                instance.build_cancel(context(), "build_unsafe")
        finally:
            instance.client.close()

    def test_token_client_and_correlation_are_forwarded_but_never_returned(self) -> None:
        instance, fixture = connector()
        try:
            output = repr(instance.status_get(context()))
            request = fixture.requests[-1]
            self.assertEqual(request["token"], TEST_SERVICE_TOKEN)
            self.assertEqual(
                request["client"],
                f"itworx-mcp-hub:rombuilder:{CLIENT_ID}",
            )
            self.assertEqual(request["correlation"], TRACE_ID)
            self.assertNotIn(TEST_SERVICE_TOKEN, output)
        finally:
            instance.client.close()

    def test_access_denial_is_a_stable_connector_error(self) -> None:
        instance, _ = connector(FakeROMbuilder(unauthorized=True))
        try:
            with self.assertRaisesRegex(ROMbuilderError, "denied"):
                instance.status_get(context())
        finally:
            instance.client.close()

    def test_redirect_is_denied(self) -> None:
        instance, _ = connector(FakeROMbuilder(redirect=True))
        try:
            with self.assertRaisesRegex(ROMbuilderError, "redirect"):
                instance.status_get(context())
        finally:
            instance.client.close()

    def test_unreachable_target_is_stable_error(self) -> None:
        instance, _ = connector(FakeROMbuilder(unreachable=True))
        try:
            with self.assertRaisesRegex(ROMbuilderError, "unavailable"):
                instance.status_get(context())
        finally:
            instance.client.close()

    def test_playtest_status_preserves_campaign_qualification(self) -> None:
        instance, fixture = connector()
        try:
            result = instance.playtest_status(context())
            qualification = result["data"]["qualification"]
            self.assertEqual(
                qualification["status"],
                "qualification_incomplete",
            )
            self.assertEqual(
                qualification["candidate"]["romSha256"],
                "c" * 64,
            )
            self.assertEqual(
                qualification["summary"]["checks"],
                21,
            )
            self.assertFalse(
                qualification["summary"]["releaseReady"],
            )
            self.assertEqual(
                qualification["checks"][0]["id"],
                "boot_new_game",
            )
            self.assertEqual(
                fixture.requests[-1]["path"],
                "/api/automation/v1/playtest",
            )
        finally:
            instance.client.close()

    def test_tool_publication_is_exact_and_write_tools_are_r2(self) -> None:
        instance, _ = connector()
        try:
            publications = {tool.canonical_name: tool for tool in instance.tools()}
            self.assertEqual(instance.resources(), ())
            self.assertEqual(
                set(publications),
                {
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
                },
            )
            for name, publication in publications.items():
                if name in {
                    "rombuilder.draft.propose",
                    "rombuilder.authoring.object.propose",
                    "rombuilder.authoring.warp.propose",
                    "rombuilder.authoring.trainer.propose",
                    "rombuilder.authoring.encounter.propose",
                    "rombuilder.authoring.progression.propose",
                    "rombuilder.draft.review",
                    "rombuilder.draft.revise",
                    "rombuilder.draft.discard",
                    "rombuilder.chimera.build.start",
                    "rombuilder.build.cancel",
                }:
                    self.assertFalse(publication.read_only)
                    self.assertEqual(publication.risk_class, "R2")
                    self.assertEqual(publication.required_scopes, ("project:{project}:write",))
                else:
                    self.assertTrue(publication.read_only)
                    self.assertEqual(publication.risk_class, "R1")
                    self.assertEqual(publication.required_scopes, ("project:{project}:read",))
        finally:
            instance.client.close()

    def test_draft_revise_after_record_is_bound_to_planned_target(self) -> None:
        from jsonschema import Draft202012Validator, ValidationError

        instance, fixture = connector()
        try:
            revise_schema = {tool.canonical_name: tool.input_schema for tool in instance.tools()}[
                "rombuilder.draft.revise"
            ]
            Draft202012Validator.check_schema(revise_schema)
            validator = Draft202012Validator(revise_schema)
            validator.validate(
                {
                    "draft_id": "draft.object.TEST.NPC.1",
                    "expected_digest": "a" * 64,
                    "patch": {"after": {"x": 3}},
                }
            )
            with self.assertRaises(ValidationError):
                validator.validate(
                    {
                        "draft_id": "draft.object.TEST.NPC.1",
                        "expected_digest": "a" * 64,
                        "patch": {"after": {"x": 3, "sourcePath": "../../private"}},
                    }
                )
            with self.assertRaises(ROMbuilderError):
                instance.draft_revise(
                    context(),
                    "draft.object.TEST.NPC.1",
                    "a" * 64,
                    {"after": {"x": 3, "sourcePath": "../../private"}},
                )
            self.assertEqual(
                [request["path"] for request in fixture.requests],
                [],
            )
            with self.assertRaises(ROMbuilderError):
                instance.draft_revise(
                    context(),
                    "draft.object.TEST.NPC.1",
                    "a" * 64,
                    {"after": {"targetMap": "VIRIDIAN_CITY"}},
                )
            self.assertEqual(
                [request["path"] for request in fixture.requests],
                [
                    "/api/automation/v1/drafts/plan",
                ],
            )
        finally:
            instance.client.close()

    def test_only_status_gets_longer_read_timeout(self) -> None:
        budgets = []

        def handler(request: httpx.Request) -> httpx.Response:
            budgets.append(request.extensions["timeout"])
            return httpx.Response(200, json={"status": "ready"})

        client = ROMbuilderClient(
            ROMbuilderSettings(
                base_url="http://rombuilder.internal",
                token_reference=TEST_TOKEN_REFERENCE,
                allow_insecure_http=True,
                status_read_seconds=40.0,
            ),
            ROMbuilderStaticTokenProvider(TEST_SERVICE_TOKEN),
            transport=httpx.MockTransport(handler),
        )
        try:
            client.readiness_probe(str(CLIENT_ID))
            client.playtest_status(str(CLIENT_ID))
            self.assertEqual(budgets[0], {**budgets[1], "read": 40.0})
            self.assertEqual(budgets[1]["read"], 20.0)
        finally:
            client.close()

    def test_readiness_requires_authenticated_rombuilder_status(self) -> None:
        instance, fixture = connector()
        try:
            self.assertEqual(instance.readiness()["status"], "ready")
            self.assertEqual(fixture.requests[-1]["path"], "/api/automation/v1/status")
        finally:
            instance.client.close()

    def test_request_admission_scope_cleans_up_after_denial(self) -> None:
        instance, fixture = connector()
        guard_calls: list[str] = []

        def deny_request() -> None:
            guard_calls.append("checked")
            raise PermissionError("admission expired")

        try:
            with self.assertRaises(PermissionError):
                with instance.client.request_admission_scope(deny_request):
                    instance.client.status(str(CLIENT_ID))

            result = instance.client.status(str(CLIENT_ID))
            self.assertEqual(result["status"], "ready")
            self.assertEqual(guard_calls, ["checked"])
            self.assertEqual(
                [request["path"] for request in fixture.requests],
                ["/api/automation/v1/status"],
            )
        finally:
            instance.client.close()

    def test_readiness_never_exposes_token_or_raw_exception(self) -> None:
        for fixture in (
            FakeROMbuilder(unauthorized=True),
            FakeROMbuilder(unreachable=True),
        ):
            with self.subTest(fixture=fixture):
                instance, _ = connector(fixture)
                try:
                    output = repr(instance.readiness())
                    self.assertNotIn(TEST_SERVICE_TOKEN, output)
                    self.assertNotIn("Traceback", output)
                    self.assertIn(instance.readiness()["status"], {"degraded", "unavailable"})
                finally:
                    instance.client.close()

    def test_settings_require_tls_unless_private_http_is_explicit(self) -> None:
        default_settings = ROMbuilderSettings(
            base_url="https://rombuilder.internal",
            token_reference=TEST_TOKEN_REFERENCE,
        )
        self.assertEqual(default_settings.max_response_bytes, 262144)
        with self.assertRaises(ValueError):
            ROMbuilderSettings(
                base_url="http://rombuilder.internal",
                token_reference=TEST_TOKEN_REFERENCE,
            )
        settings = ROMbuilderSettings(
            base_url="http://198.19.0.10:1217",
            token_reference=TEST_TOKEN_REFERENCE,
            allow_insecure_http=True,
        )
        self.assertTrue(settings.allow_insecure_http)
        with self.assertRaisesRegex(ValueError, "private/internal"):
            ROMbuilderSettings(
                base_url="http://example.com",
                token_reference=TEST_TOKEN_REFERENCE,
                allow_insecure_http=True,
            )
        internal_dns = ROMbuilderSettings(
            base_url="http://rombuilder.internal:1217",
            token_reference=TEST_TOKEN_REFERENCE,
            allow_insecure_http=True,
        )
        self.assertEqual(internal_dns.base_url, "http://rombuilder.internal:1217")

    def test_private_http_does_not_trust_arbitrary_dotless_hostname(self) -> None:
        with self.assertRaisesRegex(ValueError, "private/internal"):
            ROMbuilderSettings(
                base_url="http://rombuilder:1217",
                token_reference=TEST_TOKEN_REFERENCE,
                allow_insecure_http=True,
            )

    def test_response_budget_is_enforced_while_streaming(self) -> None:
        def handler(request: httpx.Request) -> httpx.Response:
            return httpx.Response(200, content=b"x" * 2048, request=request)

        settings = ROMbuilderSettings(
            base_url="http://rombuilder.internal",
            token_reference=TEST_TOKEN_REFERENCE,
            allow_insecure_http=True,
            max_response_bytes=1024,
        )
        client = ROMbuilderClient(
            settings,
            ROMbuilderStaticTokenProvider(TEST_SERVICE_TOKEN),
            transport=httpx.MockTransport(handler),
        )
        try:
            with self.assertRaises(ROMbuilderError) as raised:
                client.status("itworx-mcp-hub:rombuilder:test")
            self.assertEqual(raised.exception.code, "ROMBUILDER_RESPONSE_TOO_LARGE")
        finally:
            client.close()

    def test_runtime_workflow_prompt_requires_preflight_before_build(self) -> None:
        from services.runtime.mcp_server import WORKFLOW_PROMPTS

        prompts = WORKFLOW_PROMPTS["rombuilder"]
        self.assertEqual(len(prompts), 1)
        message = prompts[0][2]
        preflight = message.index("chimera.build.preflight")
        build = message.index("start a server-owned Chimera")
        self.assertLess(preflight, build)
        self.assertIn("do not build while blockers or unapproved drafts remain", message)
        self.assertIn("reviewDigest", message)


if __name__ == "__main__":
    unittest.main()
