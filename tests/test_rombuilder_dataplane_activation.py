"""Production ROM leases fence cached aliases, local replies, queues and retries."""

from __future__ import annotations

import asyncio
import threading
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
from typing import Any, cast
from uuid import uuid4

import httpx
import pytest
from fastapi import FastAPI
from pydantic import AnyHttpUrl, TypeAdapter

from packages.hub_runtime.rombuilder_activation import (
    ActivationCheckpoint,
    ActivationReceiptError,
    VerifiedActivation,
)
from packages.hub_runtime.rombuilder_activation_guard import ActivationReceiptGuardV2
from services.dataplane_router import (
    AliasRecord,
    AliasRegistry,
    ClientBinding,
    DataplaneProxy,
    RouterSettings,
    StaticAliasSource,
    build_router,
)


class Lease:
    def __init__(self) -> None:
        self.denied = False
        self.calls = 0
        self.observed = threading.Event()

    def require_active(self) -> VerifiedActivation:
        self.calls += 1
        self.observed.set()
        if self.denied:
            raise ActivationReceiptError("fixture-private-receipt-data-must-not-escape")
        return VerifiedActivation(
            ActivationCheckpoint(1, "a" * 32, "b" * 64),
            "active",
            datetime.now(UTC) + timedelta(minutes=1),
        )


class LocalExtension:
    def __init__(self) -> None:
        self.calls = 0

    def handle_public_method(
        self, project: str, method: str, params: dict[str, Any]
    ) -> dict[str, Any]:
        self.calls += 1
        return {"resources": []}

    def augment_initialize(self, project: str, content: bytes, content_type: str) -> bytes:
        return content


class Harness:
    def __init__(
        self,
        *,
        project: str = "rombuilder",
        guard: Lease | None = None,
        extension: LocalExtension | None = None,
        authenticated: bool = True,
    ) -> None:
        client_id = uuid4()
        principal = SimpleNamespace(
            client_id=client_id,
            kind="machine_client",
            issuer="https://issuer.test",
            subject="fixture-machine",
            expires_at=datetime.now(UTC) + timedelta(minutes=5),
        )
        alias = AliasRecord(
            project_slug=project,
            environment="prod",
            alias=f"/mcp/{project}/prod",
            upstream_url=TypeAdapter(AnyHttpUrl).validate_python("https://gateway.invalid/mcp"),
            enabled=True,
            bindings=(
                ClientBinding(
                    client_id=client_id,
                    issuer=principal.issuer,
                    subject=principal.subject,
                    enabled=True,
                ),
            ),
        )
        self.sent = 0
        self.revoke_on_first_send = False
        self.guard = guard

        async def upstream(request: httpx.Request) -> httpx.Response:
            self.sent += 1
            if self.revoke_on_first_send:
                assert guard is not None
                guard.denied = True
                return httpx.Response(503, request=request)
            return httpx.Response(
                200, json={"jsonrpc": "2.0", "id": 1, "result": {}}, request=request
            )

        def authenticate(header: str | None) -> Any:
            if not authenticated:
                raise ValueError("fixture denied")
            return principal

        self.registry = AliasRegistry(StaticAliasSource((alias,)))
        self.proxy = DataplaneProxy(
            self.registry,
            authenticate,
            transport=httpx.MockTransport(upstream),
            rombuilder_activation_guard=cast(ActivationReceiptGuardV2 | None, guard),
            identity_assertion=lambda *args: "fixture-internal-identity",
            mcp_extension=extension,
            settings=RouterSettings(max_upstream_concurrency=1),
        )
        app = FastAPI()
        app.include_router(build_router(self.proxy))
        self.http = httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app), base_url="http://test"
        )
        self.path = f"/mcp/{project}/prod"

    async def call(self, method: str = "tools/list") -> httpx.Response:
        return await self.http.post(
            self.path,
            headers={"Authorization": "Bearer fixture-opaque"},
            json={"jsonrpc": "2.0", "id": 1, "method": method},
        )

    async def close(self) -> None:
        await self.http.aclose()
        await self.proxy.close()


@pytest.mark.parametrize("missing", [True, False])
def test_missing_or_revoked_lease_denies_before_local_reply_and_clears_alias(missing: bool) -> None:
    async def scenario() -> None:
        guard = None if missing else Lease()
        if guard:
            guard.denied = True
        extension = LocalExtension()
        h = Harness(guard=guard, extension=extension)
        try:
            response = await h.call("resources/list")
            assert response.status_code == 403
            assert h.sent == 0 and extension.calls == 0
            assert h.registry.health()["cached_aliases"] == 0
            assert "fixture-private" not in response.text
        finally:
            await h.close()

    asyncio.run(scenario())


def test_each_rom_request_and_local_response_requires_fresh_lease() -> None:
    async def scenario() -> None:
        guard, extension = Lease(), LocalExtension()
        h = Harness(guard=guard, extension=extension)
        try:
            assert (await h.call("resources/list")).status_code == 200
            assert guard.calls == 1 and extension.calls == 1 and h.sent == 0
            guard.denied = True
            assert (await h.call("resources/list")).status_code == 403
            assert guard.calls == 2 and extension.calls == 1 and h.sent == 0
        finally:
            await h.close()

    asyncio.run(scenario())


def test_lease_revocation_during_queue_prevents_first_upstream_send() -> None:
    async def scenario() -> None:
        guard = Lease()
        h = Harness(guard=guard)
        try:
            await h.proxy._upstream_slots.acquire()
            pending = asyncio.create_task(h.call())
            assert await asyncio.to_thread(guard.observed.wait, 2)
            guard.denied = True
            h.proxy._upstream_slots.release()
            assert (await asyncio.wait_for(pending, 3)).status_code == 403
            assert guard.calls == 2 and h.sent == 0
            assert not h.proxy._upstream_slots.locked()
        finally:
            await h.close()

    asyncio.run(scenario())


def test_revocation_after_retryable_response_prevents_second_send() -> None:
    async def scenario() -> None:
        guard = Lease()
        h = Harness(guard=guard)
        h.revoke_on_first_send = True
        try:
            response = await h.call()
            assert response.status_code == 403
            assert h.sent == 1 and guard.calls == 3
            assert "fixture-private" not in response.text
            assert not h.proxy._upstream_slots.locked()
        finally:
            await h.close()

    asyncio.run(scenario())


def test_healthy_rom_checks_before_send_and_denial_does_not_affect_other_projects() -> None:
    async def scenario() -> None:
        guard = Lease()
        rom = Harness(guard=guard)
        other = Harness(project="gitea-all", guard=guard)
        try:
            assert (await rom.call()).status_code == 200
            assert guard.calls == 2 and rom.sent == 1
            guard.denied = True
            assert (await other.call()).status_code == 200
            assert guard.calls == 2 and other.sent == 1
        finally:
            await rom.close()
            await other.close()

    asyncio.run(scenario())


def test_authentication_failure_does_not_consume_or_disclose_managed_admission() -> None:
    async def scenario() -> None:
        guard = Lease()
        h = Harness(guard=guard, authenticated=False)
        try:
            assert (await h.call()).status_code == 401
            assert guard.calls == 0 and h.sent == 0
        finally:
            await h.close()

    asyncio.run(scenario())
