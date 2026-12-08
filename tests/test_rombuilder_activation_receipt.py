"""Adversarial contract tests for the disconnected activation-receipt verifier."""

from __future__ import annotations

import base64
import copy
import json
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime, timedelta
from threading import Barrier, Lock
from typing import Any

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from packages.hub_runtime.rombuilder_activation import (
    ActivationCheckpoint,
    ActivationReceiptError,
    PublicationBinding,
    verify_activation_receipt,
)
from packages.hub_runtime.rombuilder_activation_guard import (
    ActivationReceiptGuard,
    TrustedActivationInputs,
)

NOW = datetime(2026, 10, 15, 15, 0, tzinfo=UTC)
KEY = Ed25519PrivateKey.from_private_bytes(bytes(range(32)))
NETWORKS = ("1" * 64, "2" * 64, "3" * 64)
REVISION = "a" * 40
IMAGE_ID = "sha256:" + "b" * 64


def payload() -> dict[str, Any]:
    return {
        "schema": "itworx.mcp-hub-optional-activation-receipt/v1",
        "issuer": "itworx-appops",
        "keyId": "fixture-activation-v1",
        "activationId": "c" * 32,
        "generation": 1,
        "state": "active",
        "issuedAt": "2026-10-15T15:00:00Z",
        "expiresAt": "2026-10-15T15:15:00Z",
        "target": {
            "repository": "Jens/ITWorx_MCP_Hub",
            "environment": "production",
            "componentId": "connector-rombuilder",
            "projectId": "tower/itworx-mcp-hub-rombuilder",
        },
        "controller": {"revision": "d" * 40, "tree": "e" * 40, "artifactSha256": "f" * 64},
        "artifact": {
            "sourceRevision": REVISION,
            "sourceTree": "1" * 40,
            "workflowPath": ".gitea/workflows/managed-validation.yml",
            "runId": 23376,
            "runAttempt": 1,
            "artifactId": 3205,
            "artifactZipSha256": "2" * 64,
            "manifestSha256": "3" * 64,
            "importReceiptSha256": "4" * 64,
        },
        "image": {
            "imageRef": "gitea.example.com/jens/itworx-mcp-hub/connector-rombuilder:"
            f"{REVISION}-run-23376-attempt-1@sha256:" + "5" * 64,
            "imageId": IMAGE_ID,
        },
        "publication": {
            "controlApiImageId": "sha256:" + "6" * 64,
            "workerImageId": "sha256:" + "7" * 64,
            "catalogRevision": REVISION,
            "catalogSha256": "8" * 64,
            "configurationSha256": "9" * 64,
            "recipientInstanceId": "d" * 32,
        },
        "runtime": {
            "composeProject": "itworx-rombuilder-mcp",
            "service": "connector-rombuilder",
            "containerId": "a" * 64,
            "imageId": IMAGE_ID,
            "networkIds": list(NETWORKS),
            "attestationSha256": "b" * 64,
        },
        "rollback": {
            "previousActivationReceiptSha256": None,
            "previousImageId": None,
            "rollbackReceiptSha256": None,
        },
    }


def canonical(value: Any) -> bytes:
    return json.dumps(
        value, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False
    ).encode()


def signed(value: dict[str, Any], signer: Ed25519PrivateKey = KEY) -> bytes:
    signature = base64.urlsafe_b64encode(signer.sign(canonical(value))).decode().rstrip("=")
    return canonical({"payload": value, "signature": signature})


def verify(receipt: bytes, **kwargs: Any) -> Any:
    return verify_activation_receipt(
        receipt,
        trusted_key=KEY.public_key(),
        trusted_key_id="fixture-activation-v1",
        expected_publication=PublicationBinding.model_validate(payload()["publication"]),
        expected_network_ids=NETWORKS,
        checkpoint=kwargs.pop("checkpoint", None),
        now=kwargs.pop("now", NOW),
        **kwargs,
    )


def test_valid_receipt_is_idempotent_and_json_order_independent() -> None:
    receipt = signed(payload())
    first = verify(receipt)
    first.require_active()
    assert first.checkpoint.generation == 1
    assert first.expires_at == NOW + timedelta(minutes=15)
    reordered = json.dumps(json.loads(receipt), indent=2).encode()
    assert verify(reordered, checkpoint=first.checkpoint) == first


@pytest.mark.parametrize(
    "path",
    [
        (),
        ("target",),
        ("controller",),
        ("artifact",),
        ("image",),
        ("publication",),
        ("runtime",),
        ("rollback",),
    ],
)
def test_every_nested_object_rejects_extra_and_missing_keys(path: tuple[str, ...]) -> None:
    for extra in (True, False):
        value = payload()
        node = value
        for part in path:
            node = node[part]
        if extra:
            node["unregistered"] = "fixture-secret-must-not-echo"
        else:
            node.pop(next(iter(node)))
        with pytest.raises(ActivationReceiptError, match="^activation_receipt_invalid$"):
            verify(signed(value))


@pytest.mark.parametrize(
    ("path", "replacement"),
    [
        (("schema",), "other/v1"),
        (("issuer",), "attacker"),
        (("keyId",), "attacker-key"),
        (("activationId",), "not-a-uuid"),
        (("generation",), True),
        (("generation",), 0),
        (("generation",), 2**63),
        (("state",), "prepared"),
        (("target", "repository"), "Jens/ROMbuilder"),
        (("target", "environment"), "development"),
        (("target", "componentId"), "control-api"),
        (("target", "projectId"), "tower/*"),
        (("artifact", "workflowPath"), ".gitea/workflows/untrusted.yml"),
        (("artifact", "runAttempt"), True),
        (("artifact", "artifactId"), "3205"),
        (("artifact", "sourceRevision"), "b" * 40),
        (("artifact", "manifestSha256"), "F" * 64),
        (("image", "imageRef"), "attacker.invalid/image@sha256:" + "5" * 64),
        (
            ("image", "imageRef"),
            f"gitea.example.com/jens/itworx-mcp-hub/connector-rombuilder:{REVISION}-run-23376-attempt-2@sha256:"
            + "5" * 64,
        ),
        (("runtime", "imageId"), "sha256:" + "f" * 64),
        (("runtime", "service"), "control-api"),
        (("runtime", "composeProject"), "itworx-mcp-hub"),
        (("runtime", "containerId"), "short"),
        (("runtime", "networkIds"), list(reversed(NETWORKS))),
        (("runtime", "networkIds"), [NETWORKS[0]] * 3),
        (("runtime", "networkIds"), ["4" * 64, "5" * 64, "6" * 64]),
        (("runtime", "networkIds"), list(NETWORKS[:2])),
        (("rollback", "previousImageId"), IMAGE_ID),
    ],
)
def test_signed_foreign_or_malformed_claims_are_denied(
    path: tuple[str, ...], replacement: Any
) -> None:
    value = payload()
    node = value
    for part in path[:-1]:
        node = node[part]
    node[path[-1]] = replacement
    with pytest.raises(ActivationReceiptError, match="^activation_receipt_invalid$"):
        verify(signed(value))


@pytest.mark.parametrize("field", tuple(payload()["publication"]))
def test_each_own_publication_binding_rejects_drift(field: str) -> None:
    value = payload()
    original = value["publication"][field]
    value["publication"][field] = original.replace(original[-1], "0")
    with pytest.raises(ActivationReceiptError):
        verify(signed(value))


@pytest.mark.parametrize(
    ("issued", "expires", "reference"),
    [
        ("2026-10-15T15:00:00Z", "2026-10-15T15:15:01Z", NOW),
        ("2026-10-15T15:00:00Z", "2026-10-15T15:00:00Z", NOW),
        ("2026-10-15T15:01:01Z", "2026-10-15T15:15:00Z", NOW),
        ("2026-10-15T15:00:00Z", "2026-10-15T15:15:00Z", NOW + timedelta(minutes=15)),
        ("2026-10-15T15:00:00+00:00", "2026-10-15T15:15:00Z", NOW),
        ("2026-02-30T15:00:00Z", "2026-10-15T15:15:00Z", NOW),
        ("2026-10-15T15:00:00Z", "2026-10-15T15:15:00Z", NOW.replace(tzinfo=None)),
    ],
)
def test_lease_boundaries_fail_closed(issued: str, expires: str, reference: datetime) -> None:
    value = payload()
    value.update(issuedAt=issued, expiresAt=expires)
    with pytest.raises(ActivationReceiptError):
        verify(signed(value), now=reference)


def test_exact_future_clock_skew_limit_is_accepted() -> None:
    value = payload()
    value["issuedAt"] = "2026-10-15T15:01:00Z"
    verify(signed(value)).require_active()


def test_signature_cannot_supply_its_own_trust_or_be_modified() -> None:
    value = payload()
    other_key = Ed25519PrivateKey.from_private_bytes(bytes(reversed(range(32))))
    foreign = signed(value, other_key)
    altered = json.loads(signed(value))
    altered["payload"]["state"] = "revoked"
    padded = json.loads(signed(value))
    padded["signature"] += "=="
    embedded_key = json.loads(signed(value))
    embedded_key["publicKey"] = "attacker-key"
    for receipt in (foreign, canonical(altered), canonical(padded), canonical(embedded_key)):
        with pytest.raises(ActivationReceiptError, match="^activation_receipt_invalid$"):
            verify(receipt)


@pytest.mark.parametrize(
    "receipt",
    [
        b"",
        b"{}",
        b"[]",
        b"null",
        b"x" * 32769,
        b"\xff",
        b'{"payload":1,"payload":2,"signature":"a"}',
    ],
    ids=["empty", "empty-object", "array", "null", "oversized", "invalid-utf8", "duplicate"],
)
def test_invalid_json_size_and_duplicate_keys_are_denied(receipt: bytes) -> None:
    with pytest.raises(ActivationReceiptError, match="^activation_receipt_invalid$"):
        verify(receipt)


def test_revocation_and_higher_generation_rollback_do_not_allow_old_replay() -> None:
    first = verify(signed(payload()))
    revoked = copy.deepcopy(payload())
    revoked.update(generation=2, state="revoked", activationId="e" * 32)
    revoked["rollback"].update(
        previousActivationReceiptSha256=first.checkpoint.receipt_sha256, previousImageId=IMAGE_ID
    )
    second = verify(signed(revoked), checkpoint=first.checkpoint)
    with pytest.raises(ActivationReceiptError, match="^activation_receipt_revoked$"):
        second.require_active()
    with pytest.raises(ActivationReceiptError):
        verify(signed(payload()), checkpoint=second.checkpoint)
    rollback = copy.deepcopy(revoked)
    rollback.update(generation=3, state="active", activationId="f" * 32)
    rollback["rollback"].update(
        previousActivationReceiptSha256=second.checkpoint.receipt_sha256,
        rollbackReceiptSha256="c" * 64,
    )
    third = verify(signed(rollback), checkpoint=second.checkpoint)
    third.require_active()
    assert third.checkpoint.generation == 3
    with pytest.raises(ActivationReceiptError):
        verify(signed(revoked), checkpoint=third.checkpoint)


def test_equal_generation_conflicts_and_missing_previous_identity_are_denied() -> None:
    first = verify(signed(payload()))
    for field, replacement in (
        ("activationId", "e" * 32),
        ("state", "revoked"),
        ("expiresAt", "2026-10-15T15:14:00Z"),
    ):
        value = payload()
        value[field] = replacement
        with pytest.raises(ActivationReceiptError):
            verify(signed(value), checkpoint=first.checkpoint)
    value = payload()
    value["generation"] = 2
    with pytest.raises(ActivationReceiptError):
        verify(signed(value), checkpoint=first.checkpoint)
    wrong_identity = ActivationCheckpoint(1, "e" * 32, first.checkpoint.receipt_sha256)
    with pytest.raises(ActivationReceiptError):
        verify(signed(payload()), checkpoint=wrong_identity)


def test_renewal_requires_higher_generation_and_new_rollback_requires_new_activation_id() -> None:
    first = verify(signed(payload()))
    renewal = payload()
    renewal["generation"] = 2
    renewal["rollback"].update(
        previousActivationReceiptSha256=first.checkpoint.receipt_sha256,
        previousImageId=IMAGE_ID,
    )
    second = verify(signed(renewal), checkpoint=first.checkpoint)
    assert second.checkpoint.activation_id == first.checkpoint.activation_id
    rollback = copy.deepcopy(renewal)
    rollback["generation"] = 3
    rollback["rollback"]["rollbackReceiptSha256"] = "d" * 64
    with pytest.raises(ActivationReceiptError):
        verify(signed(rollback), checkpoint=second.checkpoint)
    rollback["activationId"] = "f" * 32
    third = verify(signed(rollback), checkpoint=second.checkpoint)
    renewed_rollback = copy.deepcopy(rollback)
    renewed_rollback["generation"] = 4
    fourth = verify(signed(renewed_rollback), checkpoint=third.checkpoint)
    fourth.require_active()
    renewed_rollback["generation"] = 5
    renewed_rollback["rollback"]["rollbackReceiptSha256"] = None
    with pytest.raises(ActivationReceiptError):
        verify(signed(renewed_rollback), checkpoint=fourth.checkpoint)


def test_nan_and_noncanonical_signature_bits_are_denied() -> None:
    value = payload()
    value["generation"] = float("nan")
    nonstandard = json.dumps(value, sort_keys=True, separators=(",", ":"))
    signature = base64.urlsafe_b64encode(KEY.sign(nonstandard.encode())).decode().rstrip("=")
    with pytest.raises(ActivationReceiptError):
        verify(json.dumps({"payload": value, "signature": signature}).encode())
    envelope = json.loads(signed(payload()))
    alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
    original = envelope["signature"]
    envelope["signature"] = original[:-1] + alphabet[alphabet.index(original[-1]) + 1]
    assert base64.urlsafe_b64decode(original + "==") == base64.urlsafe_b64decode(
        envelope["signature"] + "=="
    )
    with pytest.raises(ActivationReceiptError):
        verify(canonical(envelope))


def test_duplicate_claim_cannot_hide_behind_a_valid_signature() -> None:
    receipt = signed(payload())
    duplicate = receipt.replace(b'"generation":1', b'"generation":0,"generation":1')
    assert duplicate != receipt
    with pytest.raises(ActivationReceiptError):
        verify(duplicate)


class _ManagedSourceFixture:
    def __init__(self, receipt: bytes) -> None:
        self.receipt = receipt
        self.loads = 0
        self.failure: Exception | None = None

    def load(self) -> TrustedActivationInputs:
        self.loads += 1
        if self.failure is not None:
            raise self.failure
        return TrustedActivationInputs(
            self.receipt,
            KEY.public_key(),
            "fixture-activation-v1",
            PublicationBinding.model_validate(payload()["publication"]),
            NETWORKS,
        )


class _AtomicCheckpointFixture:
    """A shared test double, not evidence of a production durable adapter."""

    def __init__(self, checkpoint: ActivationCheckpoint | None) -> None:
        self.current = checkpoint
        self.commits = 0
        self.failure: Exception | None = None
        self.conflict = False
        self.barrier: Barrier | None = None
        self.lock = Lock()

    def load(self) -> ActivationCheckpoint | None:
        if self.failure is not None:
            raise self.failure
        current = self.current
        if self.barrier is not None:
            self.barrier.wait(timeout=5)
        return current

    def compare_and_swap(
        self, *, expected: ActivationCheckpoint, desired: ActivationCheckpoint
    ) -> bool:
        if self.failure is not None:
            raise self.failure
        with self.lock:
            if self.conflict or self.current != expected:
                return False
            self.current = desired
            self.commits += 1
            return True


def _guard_fixture() -> tuple[_ManagedSourceFixture, _AtomicCheckpointFixture]:
    receipt = signed(payload())
    return _ManagedSourceFixture(receipt), _AtomicCheckpointFixture(verify(receipt).checkpoint)


def _next_receipt(previous: ActivationCheckpoint, *, state: str = "active") -> bytes:
    value = payload()
    value["generation"] = previous.generation + 1
    value["state"] = state
    value["rollback"]["previousActivationReceiptSha256"] = previous.receipt_sha256
    value["rollback"]["previousImageId"] = IMAGE_ID
    return signed(value)


def test_guard_reloads_managed_facts_and_checkpoints_for_every_admission() -> None:
    source, store = _guard_fixture()
    guard = ActivationReceiptGuard(source, store, clock=lambda: NOW)
    first = guard.require_active()
    source.receipt = _next_receipt(first.checkpoint)
    second = guard.require_active()
    assert second.checkpoint.generation == 2
    assert source.loads == store.commits == 2


def test_guard_never_bootstraps_a_missing_checkpoint() -> None:
    source, store = _guard_fixture()
    store.current = None
    with pytest.raises(ActivationReceiptError, match="^activation_checkpoint_missing$"):
        ActivationReceiptGuard(source, store, clock=lambda: NOW).require_active()
    assert store.current is None and store.commits == 0


def test_guard_persists_revocation_before_deny_and_reloads_it_after_recreation() -> None:
    source, store = _guard_fixture()
    old_active = source.receipt
    assert store.current is not None
    source.receipt = _next_receipt(store.current, state="revoked")
    with pytest.raises(ActivationReceiptError, match="^activation_receipt_revoked$"):
        ActivationReceiptGuard(source, store, clock=lambda: NOW).require_active()
    assert store.current is not None and store.current.generation == 2
    assert store.commits == 1
    source.receipt = old_active
    with pytest.raises(ActivationReceiptError, match="^activation_receipt_invalid$"):
        ActivationReceiptGuard(source, store, clock=lambda: NOW).require_active()
    assert store.commits == 1


@pytest.mark.parametrize(
    "invalid",
    [b"not JSON", signed(payload(), Ed25519PrivateKey.generate())],
    ids=["malformed", "foreign-signature"],
)
def test_guard_does_not_commit_unverified_receipts(invalid: bytes) -> None:
    source, store = _guard_fixture()
    previous = store.current
    source.receipt = invalid
    with pytest.raises(ActivationReceiptError, match="^activation_receipt_invalid$"):
        ActivationReceiptGuard(source, store, clock=lambda: NOW).require_active()
    assert store.current == previous and store.commits == 0


@pytest.mark.parametrize("port", ["source", "checkpoint-read", "checkpoint-write"])
def test_guard_port_failures_are_closed_and_do_not_echo_payloads(port: str) -> None:
    source, store = _guard_fixture()
    error = RuntimeError("fixture-secret-must-not-echo")
    if port == "source":
        source.failure = error
    elif port == "checkpoint-read":
        store.failure = error
    else:
        original_load = store.load

        def fail_write_after_load() -> ActivationCheckpoint | None:
            current = original_load()
            store.failure = error
            return current

        store.load = fail_write_after_load  # type: ignore[method-assign]
    with pytest.raises(ActivationReceiptError) as raised:
        ActivationReceiptGuard(source, store, clock=lambda: NOW).require_active()
    assert str(raised.value) == (
        "activation_inputs_unavailable" if port == "source" else "activation_checkpoint_unavailable"
    )
    assert raised.value.__cause__ is None
    assert store.commits == 0


def test_guard_requires_successful_cas_even_for_an_identical_receipt() -> None:
    source, store = _guard_fixture()
    store.conflict = True
    with pytest.raises(ActivationReceiptError, match="^activation_checkpoint_conflict$"):
        ActivationReceiptGuard(source, store, clock=lambda: NOW).require_active()
    assert store.commits == 0


@pytest.mark.parametrize(
    "after_commit",
    [NOW + timedelta(minutes=15), NOW - timedelta(seconds=1), NOW.replace(tzinfo=None)],
)
def test_guard_rechecks_lease_and_clock_after_durable_commit(after_commit: datetime) -> None:
    source, store = _guard_fixture()
    clock = iter([NOW, after_commit])
    with pytest.raises(ActivationReceiptError, match="^activation_lease_invalid$"):
        ActivationReceiptGuard(source, store, clock=lambda: next(clock)).require_active()
    assert store.commits == 1


def test_guard_concurrent_consumers_cannot_admit_after_losing_checkpoint_cas() -> None:
    source, store = _guard_fixture()
    assert store.current is not None
    source.receipt = _next_receipt(store.current)
    store.barrier = Barrier(2)

    def admit() -> str:
        try:
            ActivationReceiptGuard(source, store, clock=lambda: NOW).require_active()
        except ActivationReceiptError as error:
            return str(error)
        return "admitted"

    with ThreadPoolExecutor(max_workers=2) as executor:
        results = list(executor.map(lambda _: admit(), range(2)))
    assert sorted(results) == ["activation_checkpoint_conflict", "admitted"]
    assert store.current is not None and store.current.generation == 2
    assert store.commits == 1
