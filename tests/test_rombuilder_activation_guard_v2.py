"""Disconnected v2 consumer checks; synthetic fixtures do not enable production."""

from __future__ import annotations

import traceback
from dataclasses import replace
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from packages.hub_runtime.rombuilder_activation import (
    ActivationCheckpoint,
    ActivationReceiptError,
    PublicationBinding,
    PublicationBindingV2,
)
from packages.hub_runtime.rombuilder_activation_guard import (
    ActivationReceiptGuard,
    ActivationReceiptGuardV2,
    TrustedActivationInputs,
    TrustedActivationInputsV2,
)
from services.control_api.persistence.activation_checkpoints import (
    RomBuilderActivationCheckpointStore,
)
from services.control_api.persistence.db import Base, create_engine_from_url, session_factory
from services.control_api.persistence.models import RomBuilderActivationCheckpointRow
from tests.test_rombuilder_activation_receipt import _guard_fixture as v1_guard_fixture
from tests.test_rombuilder_activation_receipt import payload as v1_payload
from tests.test_rombuilder_activation_receipt_v2 import (
    IMAGE_ID,
    KEY,
    NETWORKS,
    NOW,
    payload,
    signed,
    verify,
)


class Source:
    def __init__(self) -> None:
        self.inputs = TrustedActivationInputsV2(
            signed(payload()),
            KEY.public_key(),
            "fixture-controller-v2",
            PublicationBindingV2.model_validate(payload()["publication"]),
            NETWORKS,
        )
        self.loads = 0
        self.failure = False

    def load(self) -> TrustedActivationInputsV2:
        self.loads += 1
        if self.failure:
            raise RuntimeError("private-source-secret")
        return self.inputs


class Store:
    """In-memory sequencing double, not a durable storage claim."""

    def __init__(self) -> None:
        self.current: ActivationCheckpoint | None = verify(signed(payload())).checkpoint
        self.loads = 0
        self.commits = 0
        self.attempts = 0
        self.failure: str | None = None
        self.conflict = False

    def load(self) -> ActivationCheckpoint | None:
        self.loads += 1
        if self.failure == "load":
            raise RuntimeError("private-store-secret")
        return self.current

    def compare_and_swap(
        self, *, expected: ActivationCheckpoint, desired: ActivationCheckpoint
    ) -> bool:
        self.attempts += 1
        if self.failure == "commit":
            raise RuntimeError("private-commit-secret")
        if self.conflict or expected != self.current:
            return False
        self.current = desired
        self.commits += 1
        return True


def next_receipt(previous: ActivationCheckpoint, *, revoked: bool = False) -> bytes:
    value = payload()
    value["generation"] = previous.generation + 1
    value["state"] = "revoked" if revoked else "active"
    value["rollback"]["previousActivationReceiptSha256"] = previous.receipt_sha256
    value["rollback"]["previousImageId"] = IMAGE_ID
    return signed(value)


def test_v2_fresh_source_and_identical_cas_required_each_call() -> None:
    source, store = Source(), Store()
    guard = ActivationReceiptGuardV2(source, store, clock=lambda: NOW)
    initial = guard.require_active()
    assert guard.require_active() == initial
    source.inputs = replace(source.inputs, receipt=next_receipt(initial.checkpoint))
    assert guard.require_active().checkpoint.generation == 2
    assert source.loads == store.loads == store.commits == store.attempts == 3
    source.inputs = replace(
        source.inputs,
        publication=source.inputs.publication.model_copy(
            update={"dataplane_image_id": "sha256:" + "f" * 64}
        ),
    )
    with pytest.raises(ActivationReceiptError, match="^activation_receipt_invalid$"):
        guard.require_active()
    assert source.loads == 4 and store.commits == 3


def test_missing_bootstrap_is_not_created() -> None:
    source, store = Source(), Store()
    store.current = None
    with pytest.raises(ActivationReceiptError, match="^activation_checkpoint_missing$"):
        ActivationReceiptGuardV2(source, store, clock=lambda: NOW).require_active()
    assert store.current is None and store.attempts == 0


@pytest.mark.parametrize("port", ["source", "load", "commit"])
def test_unavailable_inputs_or_store_deny_and_redact(port: str) -> None:
    source, store = Source(), Store()
    source.failure = port == "source"
    store.failure = port
    expected = (
        "activation_inputs_unavailable" if port == "source" else "activation_checkpoint_unavailable"
    )
    with pytest.raises(ActivationReceiptError, match=f"^{expected}$") as caught:
        ActivationReceiptGuardV2(source, store, clock=lambda: NOW).require_active()
    assert "private-" not in "".join(traceback.format_exception(caught.value))
    assert store.commits == 0
    if port == "source":
        assert store.loads == 0


def test_identical_receipt_cas_conflict_denies() -> None:
    source, store = Source(), Store()
    store.conflict = True
    with pytest.raises(ActivationReceiptError, match="^activation_checkpoint_conflict$"):
        ActivationReceiptGuardV2(source, store, clock=lambda: NOW).require_active()
    assert store.attempts == 1 and store.commits == 0


@pytest.mark.parametrize("receipt", [b"", b"private-invalid-receipt"])
def test_missing_or_invalid_receipt_never_reaches_cas(receipt: bytes) -> None:
    source, store = Source(), Store()
    source.inputs = replace(source.inputs, receipt=receipt)
    with pytest.raises(ActivationReceiptError, match="^activation_receipt_invalid$"):
        ActivationReceiptGuardV2(source, store, clock=lambda: NOW).require_active()
    assert store.attempts == 0


def test_expired_before_verification_never_reaches_cas() -> None:
    source, store = Source(), Store()
    with pytest.raises(ActivationReceiptError, match="^activation_receipt_invalid$"):
        ActivationReceiptGuardV2(
            source, store, clock=lambda: NOW + timedelta(minutes=15)
        ).require_active()
    assert store.attempts == 0


def test_clock_failure_after_commit_denies_without_echoing_error() -> None:
    source, store = Source(), Store()
    calls = 0

    def clock() -> datetime:
        nonlocal calls
        calls += 1
        if calls == 2:
            assert store.commits == 1
            raise RuntimeError("private-clock-secret")
        return NOW

    with pytest.raises(ActivationReceiptError, match="^activation_lease_invalid$") as caught:
        ActivationReceiptGuardV2(source, store, clock=clock).require_active()
    assert "private-" not in "".join(traceback.format_exception(caught.value))
    assert calls == 2 and store.commits == 1


@pytest.mark.parametrize("version", [1, 2])
@pytest.mark.parametrize("error_type", [ActivationReceiptError, RuntimeError])
def test_initial_clock_failure_is_redacted_before_verification_or_cas(
    version: int, error_type: type[Exception]
) -> None:
    source, store = Source(), Store()
    v1_source, v1_store = v1_guard_fixture()

    def clock() -> datetime:
        raise error_type("sensitive-clock-sentinel")

    guard = (
        ActivationReceiptGuard(v1_source, v1_store, clock=clock)
        if version == 1
        else ActivationReceiptGuardV2(source, store, clock=clock)
    )
    with pytest.raises(ActivationReceiptError, match="^activation_inputs_invalid$") as caught:
        guard.require_active()
    assert "sensitive-clock-sentinel" not in "".join(traceback.format_exception(caught.value))
    assert caught.value.__cause__ is None
    assert v1_store.commits == store.commits == store.attempts == 0


@pytest.mark.parametrize(
    "after_commit",
    [
        NOW + timedelta(minutes=15),
        NOW - timedelta(microseconds=1),
        NOW.replace(tzinfo=None),
        NOW.astimezone(timezone(timedelta(hours=1))),
    ],
)
def test_clock_and_lease_rechecked_after_cas(after_commit: datetime) -> None:
    source, store = Source(), Store()
    times = iter([NOW, after_commit])
    with pytest.raises(ActivationReceiptError, match="^activation_lease_invalid$"):
        ActivationReceiptGuardV2(source, store, clock=lambda: next(times)).require_active()
    assert store.commits == 1


def test_revocation_committed_before_denial_and_recreation_rejects_replay() -> None:
    source, store = Source(), Store()
    old = source.inputs
    assert store.current is not None
    source.inputs = replace(old, receipt=next_receipt(store.current, revoked=True))
    with pytest.raises(ActivationReceiptError, match="^activation_receipt_revoked$"):
        ActivationReceiptGuardV2(source, store, clock=lambda: NOW).require_active()
    assert store.commits == 1 and store.current is not None and store.current.generation == 2
    source.inputs = old
    with pytest.raises(ActivationReceiptError, match="^activation_receipt_invalid$"):
        ActivationReceiptGuardV2(source, store, clock=lambda: NOW).require_active()
    assert store.attempts == 1


def test_versions_never_autodispatch() -> None:
    source, store = Source(), Store()
    v1 = v1_payload()
    v1["keyId"] = source.inputs.trusted_key_id
    source.inputs = replace(source.inputs, receipt=signed(v1))
    with pytest.raises(ActivationReceiptError, match="^activation_receipt_invalid$"):
        ActivationReceiptGuardV2(source, store, clock=lambda: NOW).require_active()

    class V1Source:
        def load(self) -> TrustedActivationInputs:
            v2 = Source().inputs
            publication = payload()["publication"]
            del publication["dataplaneImageId"]
            return TrustedActivationInputs(
                v2.receipt,
                v2.trusted_key,
                v2.trusted_key_id,
                PublicationBinding.model_validate(publication),
                v2.network_ids,
            )

    with pytest.raises(ActivationReceiptError, match="^activation_receipt_invalid$"):
        ActivationReceiptGuard(V1Source(), store, clock=lambda: NOW).require_active()
    assert store.attempts == 0


def test_v2_sqlite_checkpoint_survives_engine_restart_and_denies_active_replay(
    tmp_path: Path,
) -> None:
    """Real local durable adapter integration; not PostgreSQL or production wiring."""
    url = f"sqlite:///{tmp_path / 'v2-guard.db'}"
    source = Source()
    initial = verify(source.inputs.receipt).checkpoint
    engine = create_engine_from_url(url)
    Base.metadata.tables["rombuilder_activation_checkpoint"].create(engine)
    sessions = session_factory(engine)
    try:
        # Explicit fixture bootstrap; the production adapter has no create/reset API.
        with sessions() as session, session.begin():
            session.add(
                RomBuilderActivationCheckpointRow(
                    id=1,
                    generation=initial.generation,
                    activation_id=initial.activation_id,
                    receipt_sha256=initial.receipt_sha256,
                    rollback_receipt_sha256=None,
                )
            )
        source.inputs = replace(source.inputs, receipt=next_receipt(initial, revoked=True))
        with pytest.raises(ActivationReceiptError, match="^activation_receipt_revoked$"):
            ActivationReceiptGuardV2(
                source, RomBuilderActivationCheckpointStore(sessions), clock=lambda: NOW
            ).require_active()
    finally:
        engine.dispose()
    restarted = create_engine_from_url(url)
    try:
        store = RomBuilderActivationCheckpointStore(session_factory(restarted))
        before = store.load()
        assert before is not None and before.generation == 2
        source.inputs = replace(source.inputs, receipt=signed(payload()))
        with pytest.raises(ActivationReceiptError, match="^activation_receipt_invalid$"):
            ActivationReceiptGuardV2(source, store, clock=lambda: NOW).require_active()
        assert store.load() == before
    finally:
        restarted.dispose()
