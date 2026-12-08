"""Concrete fixed managed inputs and the existing durable ROMbuilder verifier.

No provisioning or checkpoint insertion occurs here. Preview verifies without
CAS and must never be used as continuing admission authority.
"""

from __future__ import annotations

from collections.abc import Callable
from contextvars import ContextVar
from dataclasses import dataclass
from datetime import datetime

from sqlalchemy.orm import Session

from packages.hub_runtime.rombuilder_activation import (
    ActivationReceiptError,
    VerifiedActivation,
    verify_activation_receipt_v2,
)
from packages.hub_runtime.rombuilder_activation_guard import (
    ActivationReceiptGuardV2,
    TrustedActivationInputsV2,
)
from packages.hub_runtime.rombuilder_managed_inputs import (
    FixedManagedActivationSourceV2,
    ManagedActivationSnapshot,
)
from services.control_api.persistence.activation_checkpoints import (
    RomBuilderActivationCheckpointStore,
)


@dataclass(frozen=True)
class ManagedActivationPreview:
    verified: VerifiedActivation
    inputs_sha256: str
    trust_sha256: str


class _AdmissionSource:
    def __init__(self) -> None:
        self.reader = FixedManagedActivationSourceV2()
        # Each require_active begins with a new load. This is a per-call identity
        # fence, not an authorization cache; concurrent contexts do not share it.
        self.current: ContextVar[ManagedActivationSnapshot] = ContextVar("rombuilder_inputs")

    def load(self) -> TrustedActivationInputsV2:
        snapshot = self.reader.load_snapshot()
        self.current.set(snapshot)
        return snapshot.inputs

    def checked_now(self) -> datetime:
        expected = self.current.get()
        actual = self.reader.load_snapshot()
        if (
            actual.inputs_sha256 != expected.inputs_sha256
            or actual.trust_sha256 != expected.trust_sha256
            or actual.checked_at < expected.checked_at
        ):
            raise ActivationReceiptError("activation_managed_inputs_changed")
        return actual.checked_at


def build_rombuilder_activation_guard(
    sessions: Callable[[], Session],
) -> ActivationReceiptGuardV2:
    source = _AdmissionSource()
    return ActivationReceiptGuardV2(
        source, RomBuilderActivationCheckpointStore(sessions), clock=source.checked_now
    )


def preview_rombuilder_activation(sessions: Callable[[], Session]) -> ManagedActivationPreview:
    try:
        source = _AdmissionSource()
        inputs = source.load()
        checkpoint = RomBuilderActivationCheckpointStore(sessions).load()
        if checkpoint is None:
            raise ActivationReceiptError("activation_checkpoint_missing")
        checked = source.checked_now()
        verified = verify_activation_receipt_v2(
            inputs.receipt,
            trusted_key=inputs.trusted_key,
            trusted_key_id=inputs.trusted_key_id,
            expected_publication=inputs.publication,
            expected_network_ids=inputs.network_ids,
            checkpoint=checkpoint,
            now=checked,
        )
        verified.require_active()
        finished = source.checked_now()
        if finished < checked or finished >= verified.expires_at:
            raise ActivationReceiptError("activation_lease_invalid")
        snapshot = source.current.get()
        return ManagedActivationPreview(verified, snapshot.inputs_sha256, snapshot.trust_sha256)
    except ActivationReceiptError:
        raise
    except Exception:
        raise ActivationReceiptError("activation_preview_unavailable") from None
