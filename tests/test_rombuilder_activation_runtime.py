"""Concrete guard/preview integration; SQLite is a test store, not production evidence."""

from __future__ import annotations

from datetime import timedelta
from typing import Any

import pytest

from packages.hub_runtime import rombuilder_managed_inputs as managed
from packages.hub_runtime.rombuilder_activation import ActivationReceiptError
from services.control_api.persistence.activation_checkpoints import (
    RomBuilderActivationCheckpointStore,
)
from services.control_api.persistence.db import Base, create_engine_from_url, session_factory
from services.control_api.persistence.models import RomBuilderActivationCheckpointRow
from services.runtime import rombuilder_activation_runtime as runtime
from tests.test_rombuilder_activation_receipt_v2 import NOW, payload, signed, verify
from tests.test_rombuilder_managed_inputs import Files, documents


@pytest.fixture
def setup(monkeypatch: pytest.MonkeyPatch) -> Any:
    files = Files()
    monkeypatch.setattr(managed, "_FS", files)
    now = [NOW]
    monkeypatch.setattr(
        runtime,
        "FixedManagedActivationSourceV2",
        lambda: managed.FixedManagedActivationSourceV2(clock=lambda: now[0]),
    )
    engine = create_engine_from_url("sqlite+pysqlite:///:memory:")
    Base.metadata.create_all(engine)
    sessions = session_factory(engine)
    checkpoint = verify(signed(payload())).checkpoint
    with sessions.begin() as session:
        session.add(
            RomBuilderActivationCheckpointRow(
                id=1,
                generation=checkpoint.generation,
                activation_id=checkpoint.activation_id,
                receipt_sha256=checkpoint.receipt_sha256,
                rollback_receipt_sha256=checkpoint.rollback_receipt_sha256,
            )
        )
    yield files, now, sessions
    engine.dispose()


def test_preview_is_read_only_and_guard_uses_real_store(
    setup: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    files, _, sessions = setup
    before = RomBuilderActivationCheckpointStore(sessions).load()

    def forbidden(*args: Any, **kwargs: Any) -> bool:
        pytest.fail("preview attempted CAS")

    with monkeypatch.context() as context:
        context.setattr(RomBuilderActivationCheckpointStore, "compare_and_swap", forbidden)
        preview = runtime.preview_rombuilder_activation(sessions)
    assert preview.verified.checkpoint == before
    assert len(preview.inputs_sha256) == len(preview.trust_sha256) == 64
    assert RomBuilderActivationCheckpointStore(sessions).load() == before
    guard = runtime.build_rombuilder_activation_guard(sessions)
    assert guard.require_active().checkpoint == before
    anchor, bundle = documents()
    bundle["facts"]["publication"]["dataplaneImageId"] = "sha256:" + "f" * 64
    files.write_documents(anchor, bundle)
    with pytest.raises(ActivationReceiptError):
        guard.require_active()


@pytest.mark.parametrize("operation", ["preview", "guard"])
def test_absent_bootstrap_never_created(setup: Any, operation: str) -> None:
    _, _, sessions = setup
    with sessions.begin() as session:
        session.delete(session.get(RomBuilderActivationCheckpointRow, 1))
    with pytest.raises(ActivationReceiptError, match="activation_checkpoint_missing"):
        if operation == "preview":
            runtime.preview_rombuilder_activation(sessions)
        else:
            runtime.build_rombuilder_activation_guard(sessions).require_active()
    assert RomBuilderActivationCheckpointStore(sessions).load() is None


@pytest.mark.parametrize(
    "failure", ["expiry", "replacement", "trust", "backwards", "conflict", "commit"]
)
def test_post_cas_managed_facts_fence(
    setup: Any, monkeypatch: pytest.MonkeyPatch, failure: str
) -> None:
    files, now, sessions = setup
    original = RomBuilderActivationCheckpointStore.compare_and_swap

    def change(self: Any, **kwargs: Any) -> bool:
        if failure == "conflict":
            return False
        if failure == "commit":
            raise RuntimeError("private-commit-sentinel")
        result = original(self, **kwargs)
        if failure == "expiry":
            now[0] = NOW + timedelta(minutes=15)
        elif failure == "backwards":
            now[0] = NOW - timedelta(seconds=1)
        else:
            anchor, bundle = documents()
            if failure == "replacement":
                bundle["facts"]["expiresAt"] = "2026-10-16T10:14:59Z"
            else:
                anchor["keyId"] = "replacement-key"
            files.write_documents(anchor, bundle)
        return result

    monkeypatch.setattr(RomBuilderActivationCheckpointStore, "compare_and_swap", change)
    with pytest.raises(ActivationReceiptError) as error:
        runtime.build_rombuilder_activation_guard(sessions).require_active()
    assert "private" not in str(error.value)


def test_revocation_persists_before_denial_and_replay_after_new_guard(setup: Any) -> None:
    files, _, sessions = setup
    anchor, bundle = documents()
    value = payload()
    value["generation"] = 2
    value["state"] = "revoked"
    value["rollback"].update(
        previousActivationReceiptSha256=verify(signed(payload())).checkpoint.receipt_sha256,
        previousImageId=payload()["image"]["imageId"],
    )
    import base64

    bundle["receiptBase64"] = base64.b64encode(signed(value)).decode()
    files.write_documents(anchor, bundle)
    with pytest.raises(ActivationReceiptError, match="activation_receipt_revoked"):
        runtime.build_rombuilder_activation_guard(sessions).require_active()
    assert RomBuilderActivationCheckpointStore(sessions).load().generation == 2
    files.write_documents(*documents())
    with pytest.raises(ActivationReceiptError):
        runtime.build_rombuilder_activation_guard(sessions).require_active()
