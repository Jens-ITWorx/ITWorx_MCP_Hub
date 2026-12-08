"""Unwired consumer sequencing for the managed optional-activation contract.

Production must supply independently trusted, fresh publication inputs and an
atomic durable checkpoint adapter. Neither interface provisions files, keys or
initial state. Missing bootstrap state denies activation; this module does not
publish gateways or enable a production flag.
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Protocol

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from .rombuilder_activation import (
    ActivationCheckpoint,
    ActivationReceiptError,
    PublicationBinding,
    PublicationBindingV2,
    VerifiedActivation,
    verify_activation_receipt,
    verify_activation_receipt_v2,
)


@dataclass(frozen=True)
class TrustedActivationInputs:
    receipt: bytes
    trusted_key: Ed25519PublicKey
    trusted_key_id: str
    publication: PublicationBinding
    network_ids: tuple[str, str, str]


class ActivationInputSource(Protocol):
    def load(self) -> TrustedActivationInputs:
        """Read fresh managed inputs; never derive expected facts from the receipt."""
        ...


@dataclass(frozen=True)
class TrustedActivationInputsV2:
    receipt: bytes
    trusted_key: Ed25519PublicKey
    trusted_key_id: str
    publication: PublicationBindingV2
    network_ids: tuple[str, str, str]


class ActivationInputSourceV2(Protocol):
    def load(self) -> TrustedActivationInputsV2:
        """Load independent managed v2 facts afresh, including the dataplane binding."""
        ...


class ActivationCheckpointStore(Protocol):
    def load(self) -> ActivationCheckpoint | None:
        """Read the durable watermark shared by publication consumers."""
        ...

    def compare_and_swap(
        self, *, expected: ActivationCheckpoint, desired: ActivationCheckpoint
    ) -> bool:
        """Atomically commit and durably flush before True, including equal values.

        Return False if any current field differs from expected. Never create a
        missing checkpoint or replace newer/revoked state with a stale snapshot.
        """
        ...


def _utc_now() -> datetime:
    return datetime.now(UTC)


class ActivationReceiptGuard:
    def __init__(
        self,
        source: ActivationInputSource,
        checkpoints: ActivationCheckpointStore,
        *,
        clock: Callable[[], datetime] = _utc_now,
    ) -> None:
        self._source = source
        self._checkpoints = checkpoints
        self._clock = clock

    def require_active(self) -> VerifiedActivation:
        """Load, verify, durably CAS, then check active state and remaining lease.

        Do not cache this result as continuing authorization. Consumers must call
        again before each protected publication/invocation. A verified revocation
        is persisted before denial so a later call/restart cannot replay active.
        """
        try:
            inputs = self._source.load()
        except Exception:
            raise ActivationReceiptError("activation_inputs_unavailable") from None

        def verify(checkpoint: ActivationCheckpoint, checked_at: datetime) -> VerifiedActivation:
            return verify_activation_receipt(
                inputs.receipt,
                trusted_key=inputs.trusted_key,
                trusted_key_id=inputs.trusted_key_id,
                expected_publication=inputs.publication,
                expected_network_ids=inputs.network_ids,
                checkpoint=checkpoint,
                now=checked_at,
            )

        return _require_active(self._checkpoints, self._clock, verify)


class ActivationReceiptGuardV2:
    """Disconnected v2 consumer; no schema fallback or production provisioning."""

    def __init__(
        self,
        source: ActivationInputSourceV2,
        checkpoints: ActivationCheckpointStore,
        *,
        clock: Callable[[], datetime] = _utc_now,
    ) -> None:
        self._source = source
        self._checkpoints = checkpoints
        self._clock = clock

    def require_active(self) -> VerifiedActivation:
        """Reload trusted v2 inputs and durably CAS before each admission.

        Never cache admission. Persist verified revocation before denying, and
        recheck the lease after commit. Missing bootstrap state remains denied.
        """
        try:
            inputs = self._source.load()
        except Exception:
            raise ActivationReceiptError("activation_inputs_unavailable") from None

        def verify(checkpoint: ActivationCheckpoint, checked_at: datetime) -> VerifiedActivation:
            return verify_activation_receipt_v2(
                inputs.receipt,
                trusted_key=inputs.trusted_key,
                trusted_key_id=inputs.trusted_key_id,
                expected_publication=inputs.publication,
                expected_network_ids=inputs.network_ids,
                checkpoint=checkpoint,
                now=checked_at,
            )

        return _require_active(self._checkpoints, self._clock, verify)


def _require_active(
    checkpoints: ActivationCheckpointStore,
    clock: Callable[[], datetime],
    verify: Callable[[ActivationCheckpoint, datetime], VerifiedActivation],
) -> VerifiedActivation:
    """Shared sequencing only; each public guard fixes its own wire verifier."""
    try:
        checkpoint = checkpoints.load()
    except Exception:
        raise ActivationReceiptError("activation_checkpoint_unavailable") from None
    if checkpoint is None:
        raise ActivationReceiptError("activation_checkpoint_missing")
    try:
        checked_at = clock()
    except Exception:
        raise ActivationReceiptError("activation_inputs_invalid") from None
    try:
        verified = verify(checkpoint, checked_at)
    except ActivationReceiptError:
        raise
    except Exception:
        raise ActivationReceiptError("activation_inputs_invalid") from None
    try:
        committed = checkpoints.compare_and_swap(expected=checkpoint, desired=verified.checkpoint)
    except Exception:
        raise ActivationReceiptError("activation_checkpoint_unavailable") from None
    if committed is not True:
        raise ActivationReceiptError("activation_checkpoint_conflict")
    verified.require_active()
    try:
        admitted_at = clock()
        if (
            admitted_at.tzinfo is None
            or admitted_at.utcoffset() != timedelta(0)
            or admitted_at < checked_at
            or admitted_at >= verified.expires_at
        ):
            raise ValueError
    except Exception:
        raise ActivationReceiptError("activation_lease_invalid") from None
    return verified
