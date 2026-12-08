"""Focused tests for fixed ROMbuilder bootstrap and per-call admission."""

from __future__ import annotations

import ast
import base64
import copy
import hashlib
import os
import struct
import sys
import tempfile
import traceback
from contextlib import contextmanager
from datetime import timedelta
from pathlib import Path
from types import SimpleNamespace
from uuid import uuid4

import httpx
import pytest
from sqlalchemy import func, select

from packages.hub_policy import Decision, PolicyEngine, PolicyRule
from packages.hub_runtime.rombuilder_activation import ActivationReceiptError, PublicationBindingV2
from services.control_api.auth.models import AuthenticatedPrincipal, ManagementRole, PrincipalKind
from services.control_api.persistence.db import Base, create_engine_from_url, session_factory
from services.control_api.persistence.models import (
    AuditEventRow,
    ClientBindingRow,
    ClientRow,
    EnvironmentRow,
    ProjectRow,
    RomBuilderActivationCheckpointRow,
    VirtualServerRow,
    WorkspaceRow,
)
from services.runtime import audit as runtime_audit
from services.runtime import common as runtime_common
from services.runtime import control_api
from services.runtime import rombuilder_activation_admission as admission
from services.runtime import rombuilder_activation_runtime as runtime_activation
from services.runtime.common import identity_assertion
from tests.test_rombuilder_activation_receipt_v2 import (
    KEY,
    NETWORKS,
    NOW,
    signed,
    verify,
)
from tests.test_rombuilder_activation_receipt_v2 import (
    payload as receipt_payload,
)

ROOT = Path(__file__).resolve().parents[1]
ADMISSION_KEY = b"admission-key-material-that-is-not-a-secret-fixture"
IDENTITY_KEY = b"identity-signing-material-that-is-a-test-only-value"


@pytest.mark.parametrize(
    ("service", "uid", "gid"),
    [("control-api", 99, 100), ("connector-rombuilder", 10001, 10001)],
)
def test_admission_key_owner_binds_exact_production_recipient(
    service: str, uid: int, gid: int
) -> None:
    assert admission._admission_key_owner(service, uid, gid) == (uid, gid)


@pytest.mark.parametrize(
    ("service", "uid", "gid"),
    [
        ("control-api", 10001, 10001),
        ("connector-rombuilder", 99, 100),
        ("control-api", 0, 0),
        ("connector-rombuilder", 0, 0),
        ("worker", 99, 100),
        ("dataplane-router", 99, 100),
        ("", 10001, 10001),
        ("connector-rombuilder", 10001, 100),
        ("control-api", 99, 10001),
    ],
)
def test_admission_key_owner_denies_other_role_or_process_identity(
    service: str, uid: int, gid: int
) -> None:
    with pytest.raises(admission.ActivationAdmissionError, match="activation_key_unavailable"):
        admission._admission_key_owner(service, uid, gid)


@pytest.mark.skipif(
    not (
        sys.platform == "linux"
        and getattr(os, "geteuid", lambda: -1)() == 0
        and os.environ.get("ITWORX_ROM_NATIVE_FS_TESTS") == "1"
    ),
    reason="requires explicit isolated Linux root metadata fixture",
)
@pytest.mark.parametrize(
    "service,uid,gid", [("control-api", 99, 100), ("connector-rombuilder", 10001, 10001)]
)
@pytest.mark.parametrize("failure", [None, "owner", "group", "mode", "symlink", "hardlink", "acl"])
def test_native_admission_key_process_identity(
    monkeypatch: pytest.MonkeyPatch, service: str, uid: int, gid: int, failure: str | None
) -> None:
    # Isolated fixture only. Forked readers really drop to each production UID;
    # no production /run/secrets leaf is created, opened or modified.
    with tempfile.TemporaryDirectory(prefix="itworx-rom-admission-", dir="/run") as temporary:
        directory = Path(temporary)
        directory.chmod(0o755)
        monkeypatch.setattr(admission, "_ADMISSION_DIRECTORY", directory.parts[1:])
        monkeypatch.setenv("SERVICE_NAME", service)
        leaf = directory / "rombuilder_activation_admission_key"
        leaf.write_bytes(ADMISSION_KEY)
        os.chown(leaf, uid, gid)
        leaf.chmod(0o400)
        if failure == "owner":
            os.chown(leaf, 10001 if uid == 99 else 99, gid)
        elif failure == "group":
            os.chown(leaf, uid, 10001 if gid == 100 else 100)
        elif failure == "mode":
            leaf.chmod(0o444)
        elif failure == "symlink":
            leaf.rename(directory / "saved")
            leaf.symlink_to(directory / "saved")
        elif failure == "hardlink":
            os.link(leaf, directory / "extra")
        elif failure == "acl":
            acl = struct.pack("<I", 2) + b"".join(
                struct.pack("<HHI", tag, permissions, owner)
                for tag, permissions, owner in [
                    (1, 4, 0xFFFFFFFF),
                    (2, 0, 12345),
                    (4, 0, 0xFFFFFFFF),
                    (16, 0, 0xFFFFFFFF),
                    (32, 0, 0xFFFFFFFF),
                ]
            )
            os.setxattr(leaf, "system.posix_acl_access", acl)
            assert leaf.stat().st_mode & 0o777 == 0o400
            assert "system.posix_acl_access" in os.listxattr(leaf)
        read_fd, write_fd = os.pipe()
        child = os.fork()
        if child == 0:
            os.close(read_fd)
            try:
                os.setgroups([])
                os.setgid(gid)
                os.setuid(uid)
                try:
                    result = (
                        b"pass" if admission.load_admission_key() == ADMISSION_KEY else b"wrong"
                    )
                except admission.ActivationAdmissionError:
                    result = b"denied"
                os.write(write_fd, result)
            except BaseException:
                os.write(write_fd, b"fixture_error")
            finally:
                os.close(write_fd)
                os._exit(0)
        os.close(write_fd)
        result = os.read(read_fd, 64)
        os.close(read_fd)
        _, status = os.waitpid(child, 0)
        assert status == 0
        assert result == (b"pass" if failure is None else b"denied")


def _snapshot(value: dict[str, object] | None = None) -> SimpleNamespace:
    receipt_value = copy.deepcopy(value if value is not None else receipt_payload())
    receipt = signed(receipt_value)  # type: ignore[arg-type]
    inputs = SimpleNamespace(
        receipt=receipt,
        trusted_key=KEY.public_key(),
        trusted_key_id=str(receipt_value["keyId"]),
        publication=PublicationBindingV2.model_validate(receipt_value["publication"]),
        network_ids=NETWORKS,
    )
    return SimpleNamespace(
        inputs=inputs,
        inputs_sha256=hashlib.sha256(b"managed-inputs-fixture").hexdigest(),
        trust_sha256=hashlib.sha256(b"trust-anchor-fixture").hexdigest(),
        checked_at=NOW,
        observed_at=NOW,
        expires_at=NOW + timedelta(minutes=15),
    )


class _Source:
    def __init__(self, snapshot: SimpleNamespace) -> None:
        self.snapshot = snapshot

    def load_snapshot(self) -> SimpleNamespace:
        return self.snapshot


def _install_snapshot(monkeypatch: pytest.MonkeyPatch, snapshot: SimpleNamespace) -> None:
    monkeypatch.setattr(admission, "FixedManagedActivationSourceV2", lambda: _Source(snapshot))


def _intent(snapshot: SimpleNamespace, **changes: object) -> bytes:
    body: dict[str, object] = {
        "schema": "itworx.rombuilder-bootstrap-intent/v1",
        "requestId": "a" * 32,
        "recipientInstanceId": snapshot.inputs.publication.recipient_instance_id,
        "receiptSha256": hashlib.sha256(snapshot.inputs.receipt).hexdigest(),
        "issuedAt": "2026-10-16T10:00:00Z",
        "expiresAt": "2026-10-16T10:01:00Z",
        "keyId": snapshot.inputs.trusted_key_id,
        **changes,
    }
    signature = (
        base64.urlsafe_b64encode(
            KEY.sign(admission._BOOTSTRAP_DOMAIN + admission.canonical_json(body))
        )
        .decode("ascii")
        .rstrip("=")
    )
    return admission.canonical_json({"payload": body, "signature": signature})


@pytest.fixture
def checkpoint_db(tmp_path: Path):
    engine = create_engine_from_url(f"sqlite:///{tmp_path / 'activation.db'}")
    Base.metadata.tables["rombuilder_activation_checkpoint"].create(engine)
    sessions = session_factory(engine)
    try:
        yield sessions
    finally:
        engine.dispose()


def test_bootstrap_inserts_once_and_exact_repeat_is_a_committed_noop(
    monkeypatch: pytest.MonkeyPatch, checkpoint_db
) -> None:
    snapshot = _snapshot()
    _install_snapshot(monkeypatch, snapshot)
    raw = _intent(snapshot)

    assert admission.bootstrap_activation(raw, checkpoint_db, now=NOW) == {"status": "bootstrapped"}
    assert admission.bootstrap_activation(raw, checkpoint_db, now=NOW) == {"status": "bootstrapped"}
    with checkpoint_db() as session:
        rows = session.scalars(select(RomBuilderActivationCheckpointRow)).all()
    assert len(rows) == 1
    assert rows[0].generation == 1
    assert rows[0].activation_id == "c" * 32
    assert rows[0].receipt_sha256 == hashlib.sha256(snapshot.inputs.receipt).hexdigest()
    assert rows[0].rollback_receipt_sha256 is None


@pytest.mark.parametrize("case", ["signature", "recipient", "expired", "revoked", "lineage"])
def test_bootstrap_denials_never_create_the_singleton(
    case: str, monkeypatch: pytest.MonkeyPatch, checkpoint_db
) -> None:
    value = copy.deepcopy(receipt_payload())
    if case == "revoked":
        value["state"] = "revoked"
    if case == "lineage":
        value["rollback"]["previousActivationReceiptSha256"] = "a" * 64
        value["rollback"]["previousImageId"] = "sha256:" + "b" * 64
    snapshot = _snapshot(value)
    _install_snapshot(monkeypatch, snapshot)
    if case == "signature":
        raw = admission.canonical_json(
            {"payload": admission._bootstrap_payload(_intent(snapshot))[0], "signature": "A" * 86}
        )
    elif case == "recipient":
        raw = _intent(snapshot, recipientInstanceId="e" * 32)
    elif case == "expired":
        raw = _intent(
            snapshot,
            issuedAt="2026-10-16T09:58:59Z",
            expiresAt="2026-10-16T09:59:59Z",
        )
    else:
        raw = _intent(snapshot)

    with pytest.raises(admission.ActivationAdmissionError):
        admission.bootstrap_activation(raw, checkpoint_db, now=NOW)
    with checkpoint_db() as session:
        assert session.get(RomBuilderActivationCheckpointRow, 1) is None


def test_bootstrap_conflict_and_commit_ack_loss_fail_closed(
    monkeypatch: pytest.MonkeyPatch, checkpoint_db
) -> None:
    snapshot = _snapshot()
    _install_snapshot(monkeypatch, snapshot)
    with checkpoint_db() as session, session.begin():
        session.add(
            RomBuilderActivationCheckpointRow(
                id=1,
                generation=1,
                activation_id="f" * 32,
                receipt_sha256="e" * 64,
                rollback_receipt_sha256=None,
            )
        )
    with pytest.raises(admission.ActivationAdmissionError):
        admission.bootstrap_activation(_intent(snapshot), checkpoint_db, now=NOW)
    with checkpoint_db() as session:
        existing = session.get(RomBuilderActivationCheckpointRow, 1)
        assert existing is not None and existing.activation_id == "f" * 32

    fresh_engine = create_engine_from_url("sqlite://")
    Base.metadata.tables["rombuilder_activation_checkpoint"].create(fresh_engine)
    fresh_sessions = session_factory(fresh_engine)

    def lost_ack_factory():
        return _lost_ack_context(fresh_sessions)

    with pytest.raises(admission.ActivationAdmissionError):
        admission.bootstrap_activation(_intent(snapshot), lost_ack_factory, now=NOW)
    with fresh_sessions() as session:
        assert session.get(RomBuilderActivationCheckpointRow, 1) is not None
    fresh_engine.dispose()


@contextmanager
def _lost_ack_context(factory):
    session = factory()
    try:
        yield session
        session.close()
        raise RuntimeError("commit acknowledgement unavailable")
    except BaseException:
        session.close()
        raise


def _seed_admission_database(engine) -> tuple[object, str]:
    sessions = session_factory(engine)
    workspace_id, project_id, environment_id, server_id, client_id = (uuid4() for _ in range(5))
    with sessions() as session, session.begin():
        session.add(WorkspaceRow(id=workspace_id, slug="itworx", name="ITWorx", status="active"))
        session.flush()
        session.add(
            ProjectRow(
                id=project_id,
                workspace_id=workspace_id,
                slug="rombuilder",
                name="ROMbuilder",
                status="active",
                classification="internal",
            )
        )
        session.flush()
        session.add(
            EnvironmentRow(
                id=environment_id,
                workspace_id=workspace_id,
                project_id=project_id,
                name="prod",
                classification="production",
                status="active",
            )
        )
        session.flush()
        session.add(
            VirtualServerRow(
                id=server_id,
                workspace_id=workspace_id,
                project_id=project_id,
                environment_id=environment_id,
                slug="rombuilder-prod",
                desired_hash="a" * 64,
                enabled=True,
            )
        )
        session.flush()
        session.add(
            ClientRow(
                id=client_id,
                workspace_id=workspace_id,
                subject="fixture-client",
                issuer="https://issuer.invalid",
                client_type="mcp",
                status="active",
            )
        )
        session.flush()
        session.add(
            ClientBindingRow(
                id=uuid4(),
                workspace_id=workspace_id,
                project_id=project_id,
                client_id=client_id,
                virtual_server_id=server_id,
                capability_pack="rombuilder-operator",
                enabled=True,
            )
        )
    return sessions, str(client_id)


def _admission_request(client_id: str, *, tool: str = "rombuilder.draft.propose") -> dict[str, str]:
    assertion = identity_assertion(
        IDENTITY_KEY,
        project="rombuilder",
        environment="prod",
        client_id=client_id,
        trace_id="fixture-trace-1",
        now=int(NOW.timestamp()),
    )
    return {
        "schema": "itworx.rombuilder-admission-request/v1",
        "nonce": uuid4().hex,
        "issuedAt": admission._utc_text(NOW),
        "recipientInstanceId": "d" * 32,
        "project": "rombuilder",
        "environment": "prod",
        "clientId": client_id,
        "traceId": "fixture-trace-1",
        "tool": tool,
        "identityAssertion": assertion,
    }


def test_admission_authenticates_db_binding_policy_and_fresh_guard(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    engine = create_engine_from_url(f"sqlite:///{tmp_path / 'admission.db'}")
    Base.metadata.create_all(engine)
    sessions, client_id = _seed_admission_database(engine)
    snapshot = _snapshot()
    verified = verify(snapshot.inputs.receipt)
    calls: list[str] = []
    _install_snapshot(monkeypatch, snapshot)
    monkeypatch.setattr(admission, "load_admission_key", lambda: ADMISSION_KEY)
    monkeypatch.setattr(runtime_common, "load_connector_identity_key", lambda: IDENTITY_KEY)

    class _Guard:
        def require_active(self):
            calls.append("guard")
            return verified

    monkeypatch.setattr(runtime_activation, "build_rombuilder_activation_guard", lambda _: _Guard())
    request = _admission_request(client_id)
    raw = admission.canonical_json(request)
    envelope = admission.admit_activation(
        raw,
        mac_header=f"v1:{admission.admission_request_mac(ADMISSION_KEY, request)}",
        sessions=sessions,
        catalog_root=ROOT / "catalog",
        now=NOW,
    )

    assert calls == ["guard"]
    response = admission.verify_admission_response(
        admission.canonical_json(envelope),
        key=ADMISSION_KEY,
        request_payload=request,
        now=NOW,
        facts_expires_at=snapshot.expires_at,
        receipt_expires_at=admission._utc(receipt_payload()["expiresAt"]),
        receipt_sha256=hashlib.sha256(snapshot.inputs.receipt).hexdigest(),
    )
    assert response["nonce"] == request["nonce"]
    assert response["activationId"] == "c" * 32
    with sessions() as session:
        assert session.scalar(select(func.count()).select_from(AuditEventRow)) == 1
    engine.dispose()


@pytest.mark.parametrize(
    "case",
    [
        "bad-mac",
        "unknown-tool",
        "wrong-scope",
        "bad-assertion",
        "client-mismatch",
        "wrong-recipient",
        "stale",
        "future",
    ],
)
def test_admission_invalid_auth_or_freshness_never_reaches_guard(
    case: str, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    engine = create_engine_from_url(f"sqlite:///{tmp_path / f'{case}.db'}")
    Base.metadata.create_all(engine)
    sessions, client_id = _seed_admission_database(engine)
    snapshot = _snapshot()
    _install_snapshot(monkeypatch, snapshot)
    monkeypatch.setattr(admission, "load_admission_key", lambda: ADMISSION_KEY)
    monkeypatch.setattr(runtime_common, "load_connector_identity_key", lambda: IDENTITY_KEY)
    calls: list[str] = []
    monkeypatch.setattr(
        runtime_activation,
        "build_rombuilder_activation_guard",
        lambda _: calls.append("guard"),
    )
    request = _admission_request(client_id)
    now = NOW
    if case == "unknown-tool":
        request["tool"] = "rombuilder.shell.execute"
    elif case == "wrong-scope":
        request["project"] = "other-project"
    elif case == "bad-assertion":
        request["identityAssertion"] = f"v1:{int(NOW.timestamp())}:" + "0" * 64
    elif case == "client-mismatch":
        mismatched_client_id = str(uuid4())
        request["clientId"] = mismatched_client_id
        request["identityAssertion"] = identity_assertion(
            IDENTITY_KEY,
            project="rombuilder",
            environment="prod",
            client_id=mismatched_client_id,
            trace_id=request["traceId"],
        )
    elif case == "wrong-recipient":
        request["recipientInstanceId"] = "e" * 32
    elif case == "stale":
        request["issuedAt"] = admission._utc_text(NOW - timedelta(seconds=11))
        request["identityAssertion"] = identity_assertion(
            IDENTITY_KEY,
            project="rombuilder",
            environment="prod",
            client_id=client_id,
            trace_id=request["traceId"],
            now=int((NOW - timedelta(seconds=11)).timestamp()),
        )
    elif case == "future":
        request["issuedAt"] = admission._utc_text(NOW + timedelta(seconds=1))
    signature = admission.admission_request_mac(ADMISSION_KEY, request)
    if case == "bad-mac":
        signature = "0" * 64

    with pytest.raises(admission.ActivationAdmissionError):
        admission.admit_activation(
            admission.canonical_json(request),
            mac_header=f"v1:{signature}",
            sessions=sessions,
            catalog_root=ROOT / "catalog",
            now=now,
        )
    assert calls == []
    engine.dispose()


def test_admission_traceback_suppresses_sensitive_key_loader_failure(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    sentinel = "admission-key-loader-secret-sentinel"

    def fail_loading_key() -> bytes:
        raise RuntimeError(sentinel)

    monkeypatch.setattr(admission, "load_admission_key", fail_loading_key)
    request = _admission_request("12345678-1234-4234-8234-123456789abc")

    with pytest.raises(admission.ActivationAdmissionError) as error:
        admission.admit_activation(
            admission.canonical_json(request),
            mac_header="v1:" + "0" * 64,
            sessions=lambda: None,  # type: ignore[arg-type]
            catalog_root=ROOT / "catalog",
            now=NOW,
        )

    formatted = "".join(traceback.format_exception(error.value))
    assert sentinel not in formatted
    assert str(error.value) == "activation_admission_denied"


def test_bootstrap_traceback_suppresses_managed_source_failure(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    sentinel = "managed-source-secret-sentinel"

    class BrokenSource:
        def load_snapshot(self) -> SimpleNamespace:
            raise RuntimeError(sentinel)

    monkeypatch.setattr(admission, "FixedManagedActivationSourceV2", BrokenSource)

    with pytest.raises(admission.ActivationAdmissionError) as error:
        admission.bootstrap_activation(b"{}", lambda: None, now=NOW)  # type: ignore[arg-type]

    formatted = "".join(traceback.format_exception(error.value))
    assert sentinel not in formatted
    assert str(error.value) == "activation_bootstrap_denied"


def _response_for(
    request: dict[str, str], *, case: str = "valid", snapshot: SimpleNamespace | None = None
) -> bytes:
    snapshot = snapshot or _snapshot()
    payload = {
        "schema": "itworx.rombuilder-admission-response/v1",
        "requestSha256": hashlib.sha256(admission.canonical_json(request)).hexdigest(),
        "nonce": request["nonce"],
        "activationId": "c" * 32,
        "generation": 1,
        "receiptSha256": hashlib.sha256(snapshot.inputs.receipt).hexdigest(),
        "issuedAt": admission._utc_text(NOW),
        "expiresAt": admission._utc_text(NOW + timedelta(seconds=5)),
    }
    if case == "wrong-nonce":
        payload["nonce"] = "f" * 32
    elif case == "expired":
        payload["expiresAt"] = admission._utc_text(NOW)
    elif case == "too-long":
        payload["expiresAt"] = admission._utc_text(NOW + timedelta(seconds=6))
    elif case == "long-lease":
        payload["issuedAt"] = admission._utc_text(NOW - timedelta(seconds=4))
        payload["expiresAt"] = admission._utc_text(NOW + timedelta(seconds=4))
    elif case == "future-issued":
        payload["issuedAt"] = admission._utc_text(NOW + timedelta(seconds=1))
        payload["expiresAt"] = admission._utc_text(NOW + timedelta(seconds=5))
    elif case == "past-receipt":
        payload["expiresAt"] = admission._utc_text(NOW + timedelta(seconds=3))
    elif case == "bad-receipt":
        payload["receiptSha256"] = "f" * 64
    return admission.canonical_json(
        {
            "payload": payload,
            "mac": admission.admission_response_mac(ADMISSION_KEY, payload),
        }
    )


def test_connector_admission_uses_fixed_url_canonical_body_and_signed_response(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    snapshot = _snapshot()
    monkeypatch.setattr(admission, "load_admission_key", lambda: ADMISSION_KEY)
    monkeypatch.setattr(admission, "_now", lambda: NOW)
    requests: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        requests.append(request)
        payload = admission._parse_object(request.content, 8192, canonical=True)
        assert request.url == admission.ADMISSION_URL
        assert request.headers["x-itworx-rombuilder-admission"] == (
            f"v1:{admission.admission_request_mac(ADMISSION_KEY, payload)}"
        )
        return httpx.Response(200, content=_response_for(payload))

    admission.request_connector_admission(
        snapshot,
        client_id="12345678-1234-4234-8234-123456789abc",
        trace_id="fixture-trace-1",
        tool="rombuilder.status.get",
        identity_assertion="v1:1792144800:" + "a" * 64,
        transport=httpx.MockTransport(handler),
    )
    assert len(requests) == 1
    assert requests[0].method == "POST"


@pytest.mark.parametrize(
    "case",
    [
        "wrong-nonce",
        "expired",
        "too-long",
        "long-lease",
        "future-issued",
        "past-receipt",
        "bad-receipt",
    ],
)
def test_connector_rejects_invalid_signed_admission_responses(
    case: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    receipt = copy.deepcopy(receipt_payload())
    if case == "past-receipt":
        receipt["expiresAt"] = admission._utc_text(NOW + timedelta(seconds=2))
    snapshot = _snapshot(receipt)
    monkeypatch.setattr(admission, "load_admission_key", lambda: ADMISSION_KEY)
    monkeypatch.setattr(admission, "_now", lambda: NOW)

    def handler(request: httpx.Request) -> httpx.Response:
        payload = admission._parse_object(request.content, 8192, canonical=True)
        return httpx.Response(200, content=_response_for(payload, case=case, snapshot=snapshot))

    with pytest.raises(admission.ActivationAdmissionError):
        admission.request_connector_admission(
            snapshot,
            client_id="12345678-1234-4234-8234-123456789abc",
            trace_id="fixture-trace-1",
            tool="rombuilder.status.get",
            identity_assertion="v1:1792144800:" + "a" * 64,
            transport=httpx.MockTransport(handler),
        )


def test_connector_admission_does_not_follow_redirects_or_echo_response_body(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    snapshot = _snapshot()
    monkeypatch.setattr(admission, "load_admission_key", lambda: ADMISSION_KEY)
    monkeypatch.setattr(admission, "_now", lambda: NOW)
    calls: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        calls.append(request)
        return httpx.Response(302, headers={"Location": "http://other.invalid/"}, content=b"token")

    with pytest.raises(admission.ActivationAdmissionError) as error:
        admission.request_connector_admission(
            snapshot,
            client_id="12345678-1234-4234-8234-123456789abc",
            trace_id="fixture-trace-1",
            tool="rombuilder.status.get",
            identity_assertion="v1:1792144800:" + "a" * 64,
            transport=httpx.MockTransport(handler),
        )
    assert str(error.value) == "activation_admission_denied"
    assert len(calls) == 1


def test_connector_admission_traceback_suppresses_transport_exception_context(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    snapshot = _snapshot()
    monkeypatch.setattr(admission, "load_admission_key", lambda: ADMISSION_KEY)
    monkeypatch.setattr(admission, "_now", lambda: NOW)
    sentinel = "transport-secret-sentinel"

    def handler(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError(sentinel, request=request)

    with pytest.raises(admission.ActivationAdmissionError) as error:
        admission.request_connector_admission(
            snapshot,
            client_id="12345678-1234-4234-8234-123456789abc",
            trace_id="fixture-trace-1",
            tool="rombuilder.status.get",
            identity_assertion="v1:1792144800:" + "a" * 64,
            transport=httpx.MockTransport(handler),
        )

    formatted = "".join(traceback.format_exception(error.value))
    assert sentinel not in formatted
    assert str(error.value) == "activation_admission_denied"


def test_rombuilder_connector_routes_all_registered_tools_through_admission() -> None:
    source = (ROOT / "services/runtime/connector_rombuilder.py").read_text(encoding="utf-8")
    tree = ast.parse(source)
    registrations: dict[str, ast.FunctionDef | ast.AsyncFunctionDef] = {}
    for node in ast.walk(tree):
        if not isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef):
            continue
        for decorator in node.decorator_list:
            if not isinstance(decorator, ast.Call):
                continue
            if not isinstance(decorator.func, ast.Name) or decorator.func.id != "rombuilder_tool":
                continue
            name = (
                decorator.args[0].value
                if decorator.args
                and isinstance(decorator.args[0], ast.Constant)
                and isinstance(decorator.args[0].value, str)
                else None
            )
            assert name is not None
            registrations[name] = node

    assert set(registrations) == admission.ROMBUILDER_TOOLS
    assert len(registrations) == 19
    for name, handler in registrations.items():
        connector_calls = [
            call
            for call in ast.walk(handler)
            if isinstance(call, ast.Call)
            and isinstance(call.func, ast.Attribute)
            and isinstance(call.func.value, ast.Name)
            and call.func.value.id == "connector"
        ]
        assert connector_calls, name
        assert any(
            isinstance(argument, ast.Call)
            and isinstance(argument.func, ast.Name)
            and argument.func.id == "current"
            for call in connector_calls
            for argument in call.args
        ), name


def test_management_console_rombuilder_read_is_denied_before_connector_send(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    sends: list[httpx.Request] = []

    class _Audit:
        def append(self, _event: object) -> None:
            return

    class _DeniedGuard:
        def require_active(self) -> None:
            raise ActivationReceiptError("activation_receipt_revoked")

    monkeypatch.setattr(control_api, "evaluate_tool_readiness", lambda *_a, **_kw: {"ready": True})
    monkeypatch.setattr(
        control_api,
        "_documents",
        lambda *_a, **_kw: [
            {
                "spec": {
                    "canonicalName": "rombuilder.status.get",
                    "connectorType": "rombuilder",
                    "riskClass": "R1",
                    "readOnly": True,
                    "limits": {"timeoutMs": 1000, "maxOutputBytes": 4096},
                    "outputSchema": {"type": "object"},
                }
            }
        ],
    )
    monkeypatch.setattr(
        control_api,
        "_policy_engine",
        lambda _root: PolicyEngine(
            [
                PolicyRule(
                    slug="test-rombuilder-read",
                    workspace="itworx",
                    project="rombuilder",
                    priority=1,
                    description="focused test permission",
                    match={"tool": "rombuilder.status.get", "connector": "rombuilder"},
                    decision=Decision.ALLOW,
                )
            ]
        ),
    )
    monkeypatch.setattr(runtime_audit, "SqlAlchemyAuditLog", lambda *_a, **_kw: _Audit())

    monkeypatch.setattr(
        runtime_activation,
        "build_rombuilder_activation_guard",
        lambda _sessions: _DeniedGuard(),
    )
    principal = AuthenticatedPrincipal(
        subject="operator@example.test",
        issuer="https://issuer.invalid",
        audience=("itworx-mcp-hub",),
        kind=PrincipalKind.MANAGEMENT_USER,
        expires_at=NOW + timedelta(hours=1),
        issued_at=NOW,
        roles=frozenset({ManagementRole.OPERATOR}),
    )

    with pytest.raises(control_api.HTTPException) as denied:
        control_api.invoke_read_only_tool(
            ROOT / "catalog",
            object(),  # type: ignore[arg-type]
            object(),  # type: ignore[arg-type]
            object(),  # type: ignore[arg-type]
            control_api.ToolInvokeRequest(
                project="rombuilder",
                environment="prod",
                tool="rombuilder.status.get",
                arguments={},
            ),
            principal,
            IDENTITY_KEY,
            transport=httpx.MockTransport(lambda request: sends.append(request)),
        )

    assert denied.value.status_code == 409
    assert sends == []


def test_admission_signatures_are_domain_separated_and_json_is_closed() -> None:
    payload = {"schema": "itworx.rombuilder-admission-request/v1"}
    assert admission.admission_request_mac(ADMISSION_KEY, payload) != (
        admission.admission_response_mac(ADMISSION_KEY, payload)
    )
    for raw in (
        b'{"x":1,"x":2}',
        b'{"x":NaN}',
        b'{"x":1 }',
    ):
        with pytest.raises(admission.ActivationAdmissionError):
            admission._parse_object(raw, 100, canonical=True)
