"""Synthetic signed fixtures for the disconnected controller activation v2 contract."""

from __future__ import annotations

import base64
import copy
import json
from datetime import UTC, datetime, timedelta, timezone
from typing import Any

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from pydantic import ValidationError

from packages.hub_runtime.rombuilder_activation import (
    ActivationCheckpoint,
    ActivationReceiptError,
    PublicationBinding,
    PublicationBindingV2,
    VerifiedActivation,
    verify_activation_receipt,
    verify_activation_receipt_v2,
)

NOW = datetime(2026, 10, 16, 10, 0, tzinfo=UTC)
KEY = Ed25519PrivateKey.from_private_bytes(bytes(range(32)))
BUILD_ID = "11111111-2222-4333-8444-555555555555"
REVISION = "a" * 40
IMAGE_ID = "sha256:" + "b" * 64
NETWORKS = ("1" * 64, "2" * 64, "3" * 64)


def payload() -> dict[str, Any]:
    return {
        "schema": "itworx.mcp-hub-optional-activation-receipt/v2",
        "issuer": "itworx-appops",
        "keyId": "fixture-controller-v2",
        "activationId": "c" * 32,
        "generation": 1,
        "state": "active",
        "issuedAt": "2026-10-16T10:00:00Z",
        "expiresAt": "2026-10-16T10:15:00Z",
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
            "buildId": BUILD_ID,
            "buildOutputSha256": "2" * 64,
            "manifestSha256": "3" * 64,
            "importReceiptSha256": "4" * 64,
        },
        "image": {
            "imageRef": "gitea.example.com/jens/itworx-mcp-hub/connector-rombuilder:"
            f"{REVISION}-controller-build-{BUILD_ID}@sha256:" + "5" * 64,
            "imageId": IMAGE_ID,
        },
        "publication": {
            "controlApiImageId": "sha256:" + "6" * 64,
            "workerImageId": "sha256:" + "7" * 64,
            "dataplaneImageId": "sha256:" + "0" * 64,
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
    return json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()


def signed(value: dict[str, Any], signer: Ed25519PrivateKey = KEY) -> bytes:
    signature = base64.urlsafe_b64encode(signer.sign(canonical(value))).decode().rstrip("=")
    return canonical({"payload": value, "signature": signature})


def verify(receipt: bytes, **overrides: Any) -> VerifiedActivation:
    arguments: dict[str, Any] = {
        "trusted_key": KEY.public_key(),
        "trusted_key_id": "fixture-controller-v2",
        "expected_publication": PublicationBindingV2.model_validate(payload()["publication"]),
        "expected_network_ids": NETWORKS,
        "checkpoint": None,
        "now": NOW,
        **overrides,
    }
    return verify_activation_receipt_v2(receipt, **arguments)


def test_v2_controller_receipt_is_idempotent_without_actions_identity() -> None:
    value = payload()
    assert set(value["artifact"]) == {
        "sourceRevision",
        "sourceTree",
        "buildId",
        "buildOutputSha256",
        "manifestSha256",
        "importReceiptSha256",
    }
    result = verify(signed(value))
    result.require_active()
    assert result.expires_at == NOW + timedelta(minutes=15)
    assert result.checkpoint.generation == 1
    assert (
        verify(
            json.dumps(json.loads(signed(value)), indent=2).encode(), checkpoint=result.checkpoint
        )
        == result
    )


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
@pytest.mark.parametrize("extra", [True, False])
def test_v2_every_object_remains_closed(path: tuple[str, ...], extra: bool) -> None:
    value = payload()
    node = value
    for key in path:
        node = node[key]
    if extra:
        node["unexpected"] = "fixture-sensitive-value"
    else:
        node.pop(next(iter(node)))
    with pytest.raises(ActivationReceiptError, match="^activation_receipt_invalid$") as error:
        verify(signed(value))
    assert "fixture-sensitive-value" not in str(error.value)


@pytest.mark.parametrize("field", list(payload()["artifact"]))
def test_v2_all_artifact_fields_are_required(field: str) -> None:
    value = payload()
    del value["artifact"][field]
    with pytest.raises(ActivationReceiptError, match="^activation_receipt_invalid$"):
        verify(signed(value))


@pytest.mark.parametrize(
    "field",
    ["workflowPath", "runId", "runAttempt", "artifactId", "artifactZipSha256", "dockerTarSha256"],
)
def test_v2_rejects_actions_fields_and_tar_hash_substitution(field: str) -> None:
    value = payload()
    value["artifact"][field] = "fixture-sensitive-value"
    with pytest.raises(ActivationReceiptError, match="^activation_receipt_invalid$"):
        verify(signed(value))


@pytest.mark.parametrize(
    "build_id",
    [
        "11111111-2222-1333-8444-555555555555",
        "11111111-2222-4333-7444-555555555555",
        "AAAAAAAA-2222-4333-8444-555555555555",
        BUILD_ID.replace("-", ""),
        "{" + BUILD_ID + "}",
        "urn:uuid:" + BUILD_ID,
        BUILD_ID + "\n",
        None,
        123,
        True,
    ],
)
def test_v2_requires_canonical_uuid4_even_when_tag_agrees(build_id: Any) -> None:
    value = payload()
    value["artifact"]["buildId"] = build_id
    value["image"]["imageRef"] = value["image"]["imageRef"].replace(BUILD_ID, str(build_id))
    with pytest.raises(ActivationReceiptError, match="^activation_receipt_invalid$"):
        verify(signed(value))


@pytest.mark.parametrize(
    "path,replacement",
    [
        (("schema",), "itworx.mcp-hub-optional-activation-receipt/v1"),
        (("issuer",), "foreign"),
        (("keyId",), "other-key"),
        (("activationId",), BUILD_ID),
        (("generation",), True),
        (("generation",), 0),
        (("generation",), 2**63),
        (("state",), "prepared"),
        (("target", "repository"), "Jens/ROMbuilder"),
        (("target", "environment"), "development"),
        (("target", "componentId"), "control-api"),
        (("target", "projectId"), "tower/*"),
        (("controller", "revision"), "a" * 39),
        (("controller", "tree"), "A" * 40),
        (("controller", "artifactSha256"), "sha256:" + "a" * 64),
        (("artifact", "sourceRevision"), "b" * 40),
        (("artifact", "sourceTree"), "1" * 39),
        (("image", "imageId"), "b" * 64),
        (("runtime", "imageId"), "sha256:" + "e" * 64),
        (("runtime", "composeProject"), "other-project"),
        (("runtime", "service"), "worker"),
        (("runtime", "containerId"), "a" * 63),
        (("runtime", "attestationSha256"), "g" * 64),
        (("runtime", "networkIds"), list(reversed(NETWORKS))),
        (("runtime", "networkIds"), [NETWORKS[0]] * 3),
        (("runtime", "networkIds"), list(NETWORKS[:2])),
        (("runtime", "networkIds"), ["4" * 64, "5" * 64, "6" * 64]),
    ],
)
def test_v2_rejects_invalid_identity_and_runtime_fields(
    path: tuple[str, ...], replacement: Any
) -> None:
    value = payload()
    node = value
    for key in path[:-1]:
        node = node[key]
    node[path[-1]] = replacement
    with pytest.raises(ActivationReceiptError, match="^activation_receipt_invalid$"):
        verify(signed(value))


@pytest.mark.parametrize("field", ["buildOutputSha256", "manifestSha256", "importReceiptSha256"])
@pytest.mark.parametrize(
    "bad_hash", ["a" * 63, "A" * 64, "z" * 64, "sha256:" + "a" * 64, None, 123]
)
def test_v2_artifact_hashes_have_exact_shape(field: str, bad_hash: Any) -> None:
    value = payload()
    value["artifact"][field] = bad_hash
    with pytest.raises(ActivationReceiptError, match="^activation_receipt_invalid$"):
        verify(signed(value))


@pytest.mark.parametrize(
    "mutation", ["registry", "service", "source", "build", "digest", "actions", "suffix"]
)
def test_v2_image_reference_is_bound_to_exact_controller_build(mutation: str) -> None:
    value = payload()
    reference = value["image"]["imageRef"]
    if mutation == "registry":
        reference = reference.replace("gitea.example.com", "foreign.invalid")
    elif mutation == "service":
        reference = reference.replace("connector-rombuilder:", "control-api:")
    elif mutation == "source":
        reference = reference.replace(REVISION, "b" * 40)
    elif mutation == "build":
        reference = reference.replace(BUILD_ID, "66666666-2222-4333-8444-555555555555")
    elif mutation == "digest":
        reference = reference[:-1]
    elif mutation == "actions":
        reference = reference.replace("controller-build-" + BUILD_ID, "run-1-attempt-1")
    else:
        reference += "/extra"
    value["image"]["imageRef"] = reference
    with pytest.raises(ActivationReceiptError, match="^activation_receipt_invalid$"):
        verify(signed(value))


@pytest.mark.parametrize("field", list(payload()["publication"]))
def test_v2_every_independently_expected_publication_field_is_bound(field: str) -> None:
    expected = copy.deepcopy(payload()["publication"])
    original = expected[field]
    expected[field] = original[:-1] + ("e" if original[-1] != "e" else "f")
    with pytest.raises(ActivationReceiptError, match="^activation_receipt_invalid$"):
        verify(
            signed(payload()), expected_publication=PublicationBindingV2.model_validate(expected)
        )


def test_v2_dataplane_binding_cannot_be_missing_or_downgraded_to_v1() -> None:
    value = payload()
    del value["publication"]["dataplaneImageId"]
    with pytest.raises(ValidationError):
        PublicationBindingV2.model_validate(value["publication"])
    with pytest.raises(ActivationReceiptError, match="^activation_receipt_invalid$"):
        verify(signed(value))
    with pytest.raises(ActivationReceiptError, match="^activation_receipt_invalid$"):
        verify(
            signed(payload()),
            expected_publication=PublicationBinding.model_validate(value["publication"]),
        )


@pytest.mark.parametrize(
    "issued,expires",
    [
        ("2026-10-16T10:00:00Z", "2026-10-16T10:00:00Z"),
        ("2026-10-16T09:45:00Z", "2026-10-16T10:00:00Z"),
        ("2026-10-16T10:00:00Z", "2026-10-16T10:15:01Z"),
        ("2026-10-16T10:01:01Z", "2026-10-16T10:15:00Z"),
        ("2026-10-16T10:00:00+00:00", "2026-10-16T10:15:00Z"),
    ],
)
def test_v2_lease_bounds_are_unchanged(issued: str, expires: str) -> None:
    value = payload()
    value.update(issuedAt=issued, expiresAt=expires)
    with pytest.raises(ActivationReceiptError, match="^activation_receipt_invalid$"):
        verify(signed(value))


@pytest.mark.parametrize(
    "now",
    [
        NOW.replace(tzinfo=None),
        NOW.astimezone(timezone(timedelta(hours=1))),
        NOW + timedelta(minutes=15),
    ],
)
def test_v2_requires_utc_and_unexpired_lease(now: datetime) -> None:
    with pytest.raises(ActivationReceiptError, match="^activation_receipt_invalid$"):
        verify(signed(payload()), now=now)


def test_v2_revocation_replay_and_rollback_lineage() -> None:
    initial = verify(signed(payload()))
    revoked = payload()
    revoked.update(generation=2, state="revoked")
    revoked["rollback"].update(
        previousActivationReceiptSha256=initial.checkpoint.receipt_sha256, previousImageId=IMAGE_ID
    )
    watermark = verify(signed(revoked), checkpoint=initial.checkpoint)
    with pytest.raises(ActivationReceiptError, match="^activation_receipt_revoked$"):
        watermark.require_active()
    with pytest.raises(ActivationReceiptError, match="^activation_receipt_invalid$"):
        verify(signed(payload()), checkpoint=watermark.checkpoint)
    changed = copy.deepcopy(revoked)
    changed["state"] = "active"
    with pytest.raises(ActivationReceiptError, match="^activation_receipt_invalid$"):
        verify(signed(changed), checkpoint=watermark.checkpoint)
    changed.update(generation=3)
    changed["rollback"]["rollbackReceiptSha256"] = "e" * 64
    with pytest.raises(ActivationReceiptError, match="^activation_receipt_invalid$"):
        verify(signed(changed), checkpoint=watermark.checkpoint)
    changed["activationId"] = "e" * 32
    rolled_back = verify(signed(changed), checkpoint=watermark.checkpoint)
    rolled_back.require_active()
    changed.update(generation=4)
    changed["rollback"]["rollbackReceiptSha256"] = None
    with pytest.raises(ActivationReceiptError, match="^activation_receipt_invalid$"):
        verify(signed(changed), checkpoint=rolled_back.checkpoint)


def test_v1_and_v2_do_not_fallback_or_accept_each_others_artifact_shape() -> None:
    v2 = payload()
    v1 = copy.deepcopy(v2)
    v1["schema"] = "itworx.mcp-hub-optional-activation-receipt/v1"
    v1["publication"].pop("dataplaneImageId")
    v1["artifact"] = {
        "sourceRevision": REVISION,
        "sourceTree": "1" * 40,
        "workflowPath": ".gitea/workflows/managed-validation.yml",
        "runId": 1,
        "runAttempt": 1,
        "artifactId": 1,
        "artifactZipSha256": "2" * 64,
        "manifestSha256": "3" * 64,
        "importReceiptSha256": "4" * 64,
    }
    v1["image"]["imageRef"] = v1["image"]["imageRef"].replace(
        "controller-build-" + BUILD_ID, "run-1-attempt-1"
    )
    arguments: dict[str, Any] = {
        "trusted_key": KEY.public_key(),
        "trusted_key_id": "fixture-controller-v2",
        "expected_publication": PublicationBinding.model_validate(v1["publication"]),
        "expected_network_ids": NETWORKS,
        "checkpoint": None,
        "now": NOW,
    }
    assert verify_activation_receipt(signed(v1), **arguments).state == "active"
    with pytest.raises(ActivationReceiptError, match="^activation_receipt_invalid$"):
        verify_activation_receipt(signed(v2), **arguments)
    with pytest.raises(ActivationReceiptError, match="^activation_receipt_invalid$"):
        verify(signed(v1))
    v2["artifact"] = v1["artifact"]
    with pytest.raises(ActivationReceiptError, match="^activation_receipt_invalid$"):
        verify(signed(v2))


def test_v2_signature_trust_duplicates_bounds_and_redaction() -> None:
    value = payload()
    receipt = signed(value)
    wrong_key = Ed25519PrivateKey.from_private_bytes(bytes(reversed(range(32))))
    tampered = json.loads(receipt)
    tampered["payload"]["controller"]["artifactSha256"] = "e" * 64
    extra_envelope = {**json.loads(receipt), "secret": "fixture-sensitive-value"}
    padded_signature = json.loads(receipt)
    padded_signature["signature"] += "=="
    malformed = [
        b"",
        b"x" * 32769,
        b"\xff",
        b"[]",
        b'{"payload":NaN}',
        receipt.replace(b'"generation":1', b'"generation":1,"generation":1'),
        canonical(tampered),
        canonical(extra_envelope),
        canonical(padded_signature),
        signed(value, wrong_key),
    ]
    for document in malformed:
        with pytest.raises(ActivationReceiptError, match="^activation_receipt_invalid$") as error:
            verify(document)
        assert "fixture-sensitive-value" not in str(error.value)
    with pytest.raises(ActivationReceiptError, match="^activation_receipt_invalid$"):
        verify(receipt, trusted_key=wrong_key.public_key())


def test_v2_checkpoint_equal_generation_binds_the_canonical_receipt_hash() -> None:
    first = verify(signed(payload()))
    conflicting = ActivationCheckpoint(1, first.checkpoint.activation_id, "e" * 64)
    with pytest.raises(ActivationReceiptError, match="^activation_receipt_invalid$"):
        verify(signed(payload()), checkpoint=conflicting)
