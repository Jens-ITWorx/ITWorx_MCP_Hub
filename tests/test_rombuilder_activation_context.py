"""The Root metadata boundary returns hashes and never grants activation."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import traceback
from datetime import timedelta
from pathlib import Path
from uuid import uuid4

import pytest
from fastapi.testclient import TestClient

from services.control_api.auth.models import ManagementRole
from services.control_api.catalog import CatalogLoader
from services.runtime import rombuilder_activation_admission as a
from tests.test_rombuilder_activation_receipt_v2 import NOW
from tests.test_wp230_rbac import _build_role_app

ROOT = Path(__file__).resolve().parents[1]
KEY = b"context-fixture-only-key-material-000000"


@pytest.fixture
def prepared(monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setattr(a, "_CONTEXT_NONCES", {})
    monkeypatch.setattr(a, "_now", lambda: NOW)
    monkeypatch.setattr(a, "load_admission_key", lambda: KEY)
    for key, value in {
        "SERVICE_NAME": "control-api",
        "APP_ENV": "production",
        "ROMBUILDER_CONNECTOR_ENABLED": "false",
        "ROMBUILDER_RECIPIENT_INSTANCE_ID": "c" * 32,
        "HUB_SOURCE_REVISION": "d" * 40,
        "HUB_PUBLIC_MCP_URL": "https://mcp.example.com",
        "MCP_CLIENT_BINDINGS_JSON": "[]",
    }.items():
        monkeypatch.setenv(key, value)
    return {
        "schema": "itworx.rombuilder-context-request/v1",
        "nonce": uuid4().hex,
        "issuedAt": a._utc_text(NOW),
        "expiresAt": a._utc_text(NOW + timedelta(seconds=10)),
    }


def request(value, key=KEY):
    raw = a.canonical_json(value)
    return (
        base64.b64encode(raw).decode(),
        hmac.new(key, a._CONTEXT_REQUEST_DOMAIN + raw, hashlib.sha256).hexdigest(),
    )


def invoke(value, key=KEY):
    header, mac = request(value, key)
    return a.activation_context(header, mac, catalog_root=ROOT / "catalog")


def test_actual_catalog_and_configuration_hashes_with_nonce_response_mac(prepared):
    response = invoke(prepared)
    assert set(response) == {"payload", "hmacSha256"}
    payload = response["payload"]
    assert set(payload) == {
        "schema",
        "nonce",
        "requestSha256",
        "observedAt",
        "expiresAt",
        "recipientInstanceId",
        "catalogRevision",
        "catalogSha256",
        "configurationSha256",
    }
    assert payload["nonce"] == prepared["nonce"]
    assert payload["catalogSha256"] == CatalogLoader(ROOT / "catalog").load().desired_hash
    projection = {
        "schema": "itworx.rombuilder-activation-runtime-configuration/v1",
        "service": "control-api",
        "mode": "production",
        "publicMcpUrl": "https://mcp.example.com",
        "sourceRevision": "d" * 40,
        "recipientInstanceId": "c" * 32,
        "rombuilderFlagEnabled": False,
        "clientBindingsSha256": hashlib.sha256(a.canonical_json([])).hexdigest(),
    }
    assert (
        payload["configurationSha256"] == hashlib.sha256(a.canonical_json(projection)).hexdigest()
    )
    assert (
        response["hmacSha256"]
        == hmac.new(
            KEY, a._CONTEXT_RESPONSE_DOMAIN + a.canonical_json(payload), hashlib.sha256
        ).hexdigest()
    )
    assert KEY.decode() not in json.dumps(response)
    assert "publicMcpUrl" not in payload and "clientBindings" not in payload


def test_reused_nonce_denied(prepared):
    invoke(prepared)
    with pytest.raises(a.ActivationAdmissionError, match="activation_context_denied"):
        invoke(prepared)


@pytest.mark.parametrize(
    "case", ["wrong_key", "old", "future", "too_long", "unknown", "bad_nonce", "schema"]
)
def test_bad_authentication_time_or_contract_denies_before_catalog(prepared, monkeypatch, case):
    monkeypatch.setattr(
        CatalogLoader, "load", lambda *_: pytest.fail("unauthenticated catalog read")
    )
    if case == "old":
        prepared["issuedAt"] = a._utc_text(NOW - timedelta(seconds=11))
        prepared["expiresAt"] = a._utc_text(NOW - timedelta(seconds=1))
    elif case == "future":
        prepared["issuedAt"] = a._utc_text(NOW + timedelta(seconds=1))
    elif case == "too_long":
        prepared["expiresAt"] = a._utc_text(NOW + timedelta(seconds=11))
    elif case == "unknown":
        prepared["path"] = "/private-sentinel"
    elif case == "bad_nonce":
        prepared["nonce"] = "not-a-nonce"
    elif case == "schema":
        prepared["schema"] = "other"
    with pytest.raises(a.ActivationAdmissionError, match="activation_context_denied"):
        invoke(prepared, b"wrong-fixture-key" if case == "wrong_key" else KEY)


@pytest.mark.parametrize(
    "key",
    [
        "SERVICE_NAME",
        "APP_ENV",
        "ROMBUILDER_CONNECTOR_ENABLED",
        "ROMBUILDER_RECIPIENT_INSTANCE_ID",
        "HUB_SOURCE_REVISION",
        "HUB_PUBLIC_MCP_URL",
        "MCP_CLIENT_BINDINGS_JSON",
    ],
)
def test_incomplete_runtime_configuration_denies(prepared, monkeypatch, key):
    monkeypatch.delenv(key)
    with pytest.raises(a.ActivationAdmissionError, match="activation_context_denied"):
        invoke(prepared)


def test_catalog_error_and_key_loader_secret_are_redacted(prepared, monkeypatch):
    sentinel = "private-context-error-sentinel"

    def fail():
        raise RuntimeError(sentinel)

    monkeypatch.setattr(a, "load_admission_key", fail)
    with pytest.raises(a.ActivationAdmissionError) as error:
        invoke(prepared)
    assert sentinel not in "".join(traceback.format_exception(error.value))


def test_nonce_cache_is_bounded_and_expiry_does_not_accept_expired_intent(prepared):
    a._CONTEXT_NONCES.update({f"{i:032x}": NOW + timedelta(seconds=5) for i in range(256)})
    with pytest.raises(a.ActivationAdmissionError):
        invoke(prepared)


@pytest.mark.parametrize(
    "header,mac", [("A" * 2049, "a" * 64), ("a!", "a" * 64), ("e30=", "a" * 64)]
)
def test_malformed_or_oversized_header_denies_without_echo(prepared, header, mac):
    with pytest.raises(a.ActivationAdmissionError, match="activation_context_denied"):
        a.activation_context(header, mac, catalog_root=ROOT / "catalog")


def test_actual_get_route_authentication_replay_and_contract(prepared, tmp_path, monkeypatch):
    # Real ASGI route; no OIDC login or management-role grant substitutes for MAC.
    monkeypatch.setenv("WP230_FAKE_CONTEXTFORGE_TOKEN", "fake-token")
    app, _ = _build_role_app(tmp_path / "context.db", ManagementRole.VIEWER)
    intent, mac = request(prepared)
    headers = {"x-itworx-rombuilder-context-intent": intent, "x-itworx-rombuilder-context-mac": mac}
    with TestClient(app) as client:
        assert client.get(a.CONTEXT_ROUTE).status_code == 403
        bad = dict(headers, **{"x-itworx-rombuilder-context-mac": "0" * 64})
        assert client.get(a.CONTEXT_ROUTE, headers=bad).status_code == 403
        response = client.get(a.CONTEXT_ROUTE, headers=headers)
        assert response.status_code == 200
        assert response.json()["payload"]["nonce"] == prepared["nonce"]
        assert KEY.decode() not in response.text
        assert client.get(a.CONTEXT_ROUTE, headers=headers).status_code == 403
        duplicate = [
            ("x-itworx-rombuilder-context-intent", intent),
            ("x-itworx-rombuilder-context-intent", intent),
            ("x-itworx-rombuilder-context-mac", mac),
        ]
        assert client.get(a.CONTEXT_ROUTE, headers=duplicate).status_code == 403
        assert client.get(a.CONTEXT_ROUTE + "?path=/other", headers=headers).status_code == 400
        assert (
            client.request("GET", a.CONTEXT_ROUTE, headers=headers, content=b"{}").status_code
            == 400
        )
        assert client.post(a.CONTEXT_ROUTE, headers=headers).status_code == 405
