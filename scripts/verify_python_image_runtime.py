"""Fixed, network-free application-image ABI and authorization smoke gate."""

from __future__ import annotations

import importlib
import importlib.util
import json
import os
import platform
import sqlite3
import sys
from uuid import UUID


def verify_dependencies() -> None:
    # Import native modules and exercise their entry points, rather than trusting
    # that a wheel resolver accepted this platform.
    import psycopg
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from dulwich.objects import Blob
    from mcp import types

    if (
        psycopg.pq.__impl__ != "binary"
        or psycopg.pq.version() <= 0
        or Blob.from_string(b"abi-probe").data != b"abi-probe"
    ):
        raise ValueError("native_dependency_probe_failed")
    key = Ed25519PrivateKey.generate()
    signature = key.sign(b"image-runtime-probe")
    key.public_key().verify(signature, b"image-runtime-probe")
    try:
        key.public_key().verify(signature, b"different-message")
    except InvalidSignature:
        pass
    else:
        raise ValueError("invalid_signature_accepted")
    if types.JSONRPCRequest(jsonrpc="2.0", id=1, method="initialize").method != "initialize":
        raise ValueError("mcp_protocol_import_failed")
    with sqlite3.connect(":memory:") as database:
        if database.execute("SELECT 1").fetchone() != (1,):
            raise ValueError("sqlite_runtime_failed")


def verify_gitea_contract() -> None:
    from connectors.gitea import FakeGiteaServer, GiteaConnector
    from packages.connector_kit import (
        ConnectorContext,
        GiteaClient,
        GiteaError,
        GiteaRepositoryRegistry,
        GiteaSettings,
        RegisteredRepository,
        StaticTokenProvider,
    )

    project = UUID("11111111-1111-1111-1111-111111111111")
    denied_project = UUID("22222222-2222-2222-2222-222222222222")
    fixture = FakeGiteaServer(gitea_version="28.1.0")
    client = GiteaClient(
        GiteaSettings(
            base_url="http://gitea.test",
            token_reference="docker-secret://gitea_mcp_token",  # noqa: S106
            allow_insecure_http_for_tests=True,
        ),
        StaticTokenProvider("fixture-token-must-not-leak"),
        transport=fixture.transport(),
    )
    registry = GiteaRepositoryRegistry(
        (
            RegisteredRepository(
                repository_ref="image-probe",
                project_id=project,
                owner="acme",
                name="hub",
                source_uri="itworx-git://hub/image-probe",
                private=True,
            ),
        )
    )
    connector = GiteaConnector(client, registry, write_client=client)
    context = ConnectorContext(
        workspace_id=project, project_id=project, project_slug="hub", environment="test"
    )
    try:
        capability = connector.capabilities_get(context)["data"]
        repository = connector.repository_get(context, "image-probe")["data"]
        if (
            capability["upstreamGitea"]["compatibility"] != "SUPPORTED"
            or capability["toolCount"] != capability["registeredHandlerCount"]
            or repository["fullName"] != "acme/hub"
            or "fixture-token-must-not-leak" in json.dumps([capability, repository])
        ):
            raise ValueError("gitea_image_contract_failed")
        before = len(fixture.recorded_paths)
        try:
            connector.repository_get(
                context.model_copy(update={"project_id": denied_project}), "image-probe"
            )
        except GiteaError as error:
            if error.code != "GITEA_REPOSITORY_NOT_REGISTERED":
                raise ValueError("gitea_negative_authorization_failed") from None
        else:
            raise ValueError("gitea_negative_authorization_failed")
        if len(fixture.recorded_paths) != before:
            raise ValueError("gitea_denied_request_reached_upstream")
    finally:
        client.close()


def verify_installer_removal() -> None:
    if any(importlib.util.find_spec(name) is not None for name in ("pip", "uv", "ensurepip")):
        raise ValueError("runtime_installer_present")


def main() -> int:
    try:
        uid = getattr(os, "getuid", lambda: -1)()
        if sys.argv[1:] or platform.system() != "Linux" or uid != 10001:
            raise ValueError("image_runtime_context_invalid")
        verify_installer_removal()
        verify_dependencies()
        verify_gitea_contract()
    except Exception:
        # Never print credentials, upstream payloads, or interpreter tracebacks.
        print('{"status":"FAIL","check":"python-image-runtime"}')
        return 1
    print('{"status":"PASS","check":"python-image-runtime"}')
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
