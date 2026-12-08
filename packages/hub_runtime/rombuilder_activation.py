"""Closed optional-activation receipt verification; deliberately not wired to activation.

Trust keys, own-publication facts and network identities must come from managed
configuration, never from the receipt. The caller must durably CAS the returned
checkpoint before publishing, including for a verified revoked receipt. Provisioning
that trust, restart binding, checkpoint storage and controller leases are separate
release gates. This module alone cannot enable production ROMbuilder publication.
"""

from __future__ import annotations

import base64
import hashlib
import json
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Annotated, Any, Literal, Never

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from pydantic import BaseModel, ConfigDict, Field, ValidationError

Hex40 = Annotated[str, Field(pattern=r"^[0-9a-f]{40}$")]
Hex64 = Annotated[str, Field(pattern=r"^[0-9a-f]{64}$")]
ImageId = Annotated[str, Field(pattern=r"^sha256:[0-9a-f]{64}$")]
Uuid32 = Annotated[str, Field(pattern=r"^[0-9a-f]{32}$")]
Uuid4Text = Annotated[
    str,
    Field(pattern=r"^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$"),
]
PositiveId = Annotated[int, Field(gt=0, le=2**63 - 1)]
UtcText = Annotated[str, Field(pattern=r"^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z$")]
KeyId = Annotated[str, Field(pattern=r"^[a-z0-9][a-z0-9-]{0,63}$")]


class ActivationReceiptError(ValueError):
    """Fixed diagnostics only; receipt contents must not be echoed."""


class _Closed(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True, frozen=True)


class _Target(_Closed):
    repository: Literal["Jens/ITWorx_MCP_Hub"]
    environment: Literal["production"]
    component_id: Literal["connector-rombuilder"] = Field(alias="componentId")
    project_id: Literal["tower/itworx-mcp-hub-rombuilder"] = Field(alias="projectId")


class _Controller(_Closed):
    revision: Hex40
    tree: Hex40
    artifact_sha256: Hex64 = Field(alias="artifactSha256")


class _Artifact(_Closed):
    source_revision: Hex40 = Field(alias="sourceRevision")
    source_tree: Hex40 = Field(alias="sourceTree")
    workflow_path: Literal[".gitea/workflows/managed-validation.yml"] = Field(alias="workflowPath")
    run_id: PositiveId = Field(alias="runId")
    run_attempt: PositiveId = Field(alias="runAttempt")
    artifact_id: PositiveId = Field(alias="artifactId")
    artifact_zip_sha256: Hex64 = Field(alias="artifactZipSha256")
    manifest_sha256: Hex64 = Field(alias="manifestSha256")
    import_receipt_sha256: Hex64 = Field(alias="importReceiptSha256")


class _ArtifactV2(_Closed):
    source_revision: Hex40 = Field(alias="sourceRevision")
    source_tree: Hex40 = Field(alias="sourceTree")
    build_id: Uuid4Text = Field(alias="buildId")
    build_output_sha256: Hex64 = Field(
        alias="buildOutputSha256",
        description="Hash of the complete flat build-output inventory, not the Docker tar.",
    )
    manifest_sha256: Hex64 = Field(
        alias="manifestSha256", description="Hash of the exact emitted manifest bytes."
    )
    import_receipt_sha256: Hex64 = Field(
        alias="importReceiptSha256", description="Owner's immutable import binding hash."
    )


class _Image(_Closed):
    image_ref: Annotated[str, Field(max_length=300)] = Field(alias="imageRef")
    image_id: ImageId = Field(alias="imageId")


class PublicationBinding(_Closed):
    """Expected facts supplied by the future managed publication mechanism."""

    control_api_image_id: ImageId = Field(alias="controlApiImageId")
    worker_image_id: ImageId = Field(alias="workerImageId")
    catalog_revision: Hex40 = Field(alias="catalogRevision")
    catalog_sha256: Hex64 = Field(alias="catalogSha256")
    configuration_sha256: Hex64 = Field(alias="configurationSha256")
    recipient_instance_id: Uuid32 = Field(alias="recipientInstanceId")


class PublicationBindingV2(PublicationBinding):
    """Independent managed publication facts, including the enforcing dataplane."""

    dataplane_image_id: ImageId = Field(alias="dataplaneImageId")


class _Runtime(_Closed):
    compose_project: Literal["itworx-rombuilder-mcp"] = Field(alias="composeProject")
    service: Literal["connector-rombuilder"]
    container_id: Hex64 = Field(alias="containerId")
    image_id: ImageId = Field(alias="imageId")
    network_ids: Annotated[list[Hex64], Field(min_length=3, max_length=3)] = Field(
        alias="networkIds"
    )
    attestation_sha256: Hex64 = Field(alias="attestationSha256")


class _Rollback(_Closed):
    previous_activation_receipt_sha256: Hex64 | None = Field(
        alias="previousActivationReceiptSha256"
    )
    previous_image_id: ImageId | None = Field(alias="previousImageId")
    rollback_receipt_sha256: Hex64 | None = Field(alias="rollbackReceiptSha256")


class _Payload(_Closed):
    schema_: Literal["itworx.mcp-hub-optional-activation-receipt/v1"] = Field(alias="schema")
    issuer: Literal["itworx-appops"]
    key_id: KeyId = Field(alias="keyId")
    activation_id: Uuid32 = Field(alias="activationId")
    generation: PositiveId
    state: Literal["active", "revoked"]
    issued_at: UtcText = Field(alias="issuedAt")
    expires_at: UtcText = Field(alias="expiresAt")
    target: _Target
    controller: _Controller
    artifact: _Artifact
    image: _Image
    publication: PublicationBinding
    runtime: _Runtime
    rollback: _Rollback


class _Envelope(_Closed):
    payload: _Payload
    signature: Annotated[str, Field(pattern=r"^[A-Za-z0-9_-]{86}$")]


class _PayloadV2(_Closed):
    schema_: Literal["itworx.mcp-hub-optional-activation-receipt/v2"] = Field(alias="schema")
    issuer: Literal["itworx-appops"]
    key_id: KeyId = Field(alias="keyId")
    activation_id: Uuid32 = Field(alias="activationId")
    generation: PositiveId
    state: Literal["active", "revoked"]
    issued_at: UtcText = Field(alias="issuedAt")
    expires_at: UtcText = Field(alias="expiresAt")
    target: _Target
    controller: _Controller
    artifact: _ArtifactV2
    image: _Image
    publication: PublicationBindingV2
    runtime: _Runtime
    rollback: _Rollback


class _EnvelopeV2(_Closed):
    payload: _PayloadV2
    signature: Annotated[str, Field(pattern=r"^[A-Za-z0-9_-]{86}$")]


@dataclass(frozen=True)
class ActivationCheckpoint:
    generation: int
    activation_id: str
    receipt_sha256: str
    rollback_receipt_sha256: str | None = None


@dataclass(frozen=True)
class VerifiedActivation:
    checkpoint: ActivationCheckpoint
    state: Literal["active", "revoked"]
    expires_at: datetime

    def require_active(self) -> None:
        if self.state != "active":
            raise ActivationReceiptError("activation_receipt_revoked")


def _canonical(value: Any) -> bytes:
    return json.dumps(
        value, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False
    ).encode("utf-8")


def _unique_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ActivationReceiptError("activation_receipt_invalid")
        result[key] = value
    return result


def _invalid_constant(_value: str) -> Never:
    raise ActivationReceiptError("activation_receipt_invalid")


def verify_activation_receipt(
    receipt: bytes,
    *,
    trusted_key: Ed25519PublicKey,
    trusted_key_id: str,
    expected_publication: PublicationBinding,
    expected_network_ids: tuple[str, str, str],
    checkpoint: ActivationCheckpoint | None,
    now: datetime,
) -> VerifiedActivation:
    """Verify without file, database, network or activation side effects.

    An expired/missing/invalid receipt never permits publication. A valid revoked
    receipt returns a watermark so it can be persisted before require_active().
    Identical receipt replay is idempotent; any changed equal generation is denied.
    """
    return _verify_activation_receipt(
        receipt,
        envelope_model=_Envelope,
        trusted_key=trusted_key,
        trusted_key_id=trusted_key_id,
        expected_publication=expected_publication,
        expected_network_ids=expected_network_ids,
        checkpoint=checkpoint,
        now=now,
    )


def verify_activation_receipt_v2(
    receipt: bytes,
    *,
    trusted_key: Ed25519PublicKey,
    trusted_key_id: str,
    expected_publication: PublicationBindingV2,
    expected_network_ids: tuple[str, str, str],
    checkpoint: ActivationCheckpoint | None,
    now: datetime,
) -> VerifiedActivation:
    """Verify only the controller-build v2 receipt, without activation side effects.

    Publication facts must be independently trusted. The owner must establish the
    inventory, exact manifest and immutable import hashes before signing; this
    disconnected verifier does not fetch artifacts or infer those facts. A caller
    must durably CAS the returned checkpoint, including revocation, before use.
    """
    return _verify_activation_receipt(
        receipt,
        envelope_model=_EnvelopeV2,
        trusted_key=trusted_key,
        trusted_key_id=trusted_key_id,
        expected_publication=expected_publication,
        expected_network_ids=expected_network_ids,
        checkpoint=checkpoint,
        now=now,
    )


def _verify_activation_receipt(
    receipt: bytes,
    *,
    envelope_model: type[_Envelope] | type[_EnvelopeV2],
    trusted_key: Ed25519PublicKey,
    trusted_key_id: str,
    expected_publication: PublicationBinding | PublicationBindingV2,
    expected_network_ids: tuple[str, str, str],
    checkpoint: ActivationCheckpoint | None,
    now: datetime,
) -> VerifiedActivation:
    try:
        if not isinstance(receipt, bytes) or not 1 <= len(receipt) <= 32768:
            raise ValueError
        raw = json.loads(
            receipt.decode("utf-8"),
            object_pairs_hook=_unique_object,
            parse_constant=_invalid_constant,
        )
        envelope = envelope_model.model_validate(raw)
        payload = envelope.payload
        if payload.key_id != trusted_key_id:
            raise ValueError
        signature = base64.urlsafe_b64decode(envelope.signature + "==")
        if (
            len(signature) != 64
            or base64.urlsafe_b64encode(signature).decode().rstrip("=") != envelope.signature
        ):
            raise ValueError
        trusted_key.verify(signature, _canonical(raw["payload"]))
        issued_at = datetime.strptime(payload.issued_at, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=UTC)
        expires_at = datetime.strptime(payload.expires_at, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=UTC)
        if now.tzinfo is None or now.utcoffset() != timedelta(0):
            raise ValueError
        if not issued_at < expires_at <= issued_at + timedelta(minutes=15):
            raise ValueError
        if issued_at > now + timedelta(seconds=60) or expires_at <= now:
            raise ValueError
        if payload.publication != expected_publication:
            raise ValueError
        if payload.artifact.source_revision != payload.publication.catalog_revision:
            raise ValueError
        if isinstance(payload.artifact, _ArtifactV2):
            tag = (
                "gitea.example.com/jens/itworx-mcp-hub/connector-rombuilder:"
                f"{payload.artifact.source_revision}-controller-build-"
                f"{payload.artifact.build_id}@sha256:"
            )
        else:
            tag = (
                "gitea.example.com/jens/itworx-mcp-hub/connector-rombuilder:"
                f"{payload.artifact.source_revision}-run-{payload.artifact.run_id}"
                f"-attempt-{payload.artifact.run_attempt}@sha256:"
            )
        digest = payload.image.image_ref.removeprefix(tag)
        if (
            not payload.image.image_ref.startswith(tag)
            or len(digest) != 64
            or any(c not in "0123456789abcdef" for c in digest)
        ):
            raise ValueError
        if payload.runtime.image_id != payload.image.image_id:
            raise ValueError
        networks = payload.runtime.network_ids
        if networks != sorted(set(networks)) or tuple(networks) != expected_network_ids:
            raise ValueError
        previous = payload.rollback
        if (previous.previous_activation_receipt_sha256 is None) != (
            previous.previous_image_id is None
        ):
            raise ValueError
        if payload.generation != 1 and previous.previous_image_id is None:
            raise ValueError
        if previous.rollback_receipt_sha256 is not None and previous.previous_image_id is None:
            raise ValueError
        receipt_sha256 = hashlib.sha256(_canonical(raw)).hexdigest()
        incoming = ActivationCheckpoint(
            payload.generation,
            payload.activation_id,
            receipt_sha256,
            previous.rollback_receipt_sha256,
        )
        if checkpoint is not None:
            if payload.generation < checkpoint.generation:
                raise ValueError
            if payload.generation == checkpoint.generation and incoming != checkpoint:
                raise ValueError
            if (
                checkpoint.rollback_receipt_sha256 is not None
                and previous.rollback_receipt_sha256 is None
            ):
                raise ValueError
            if (
                previous.rollback_receipt_sha256 is not None
                and previous.rollback_receipt_sha256 != checkpoint.rollback_receipt_sha256
                and payload.activation_id == checkpoint.activation_id
            ):
                raise ValueError
        return VerifiedActivation(incoming, payload.state, expires_at)
    except (
        InvalidSignature,
        ValidationError,
        ValueError,
        TypeError,
        RecursionError,
        OverflowError,
        KeyError,
    ):
        raise ActivationReceiptError("activation_receipt_invalid") from None
