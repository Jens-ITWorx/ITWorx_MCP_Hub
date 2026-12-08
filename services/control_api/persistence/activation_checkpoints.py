"""Durable, fixed-scope ROMbuilder checkpoint CAS; never bootstraps or activates."""

from __future__ import annotations

import re
from collections.abc import Callable

from sqlalchemy import text, update
from sqlalchemy.orm import Session

from packages.hub_runtime.rombuilder_activation import ActivationCheckpoint

from .models import RomBuilderActivationCheckpointRow


class ActivationCheckpointStoreError(RuntimeError):
    """Stable storage denial without SQL, credentials or checkpoint contents."""


def _validate(checkpoint: ActivationCheckpoint) -> None:
    if (
        type(checkpoint) is not ActivationCheckpoint
        or type(checkpoint.generation) is not int
        or not 1 <= checkpoint.generation <= 2**63 - 1
        or type(checkpoint.activation_id) is not str
        or re.fullmatch(r"[0-9a-f]{32}", checkpoint.activation_id) is None
        or type(checkpoint.receipt_sha256) is not str
        or re.fullmatch(r"[0-9a-f]{64}", checkpoint.receipt_sha256) is None
        or (
            checkpoint.rollback_receipt_sha256 is not None
            and (
                type(checkpoint.rollback_receipt_sha256) is not str
                or re.fullmatch(r"[0-9a-f]{64}", checkpoint.rollback_receipt_sha256) is None
            )
        )
    ):
        raise ActivationCheckpointStoreError("activation_checkpoint_invalid")


def _validate_transition(expected: ActivationCheckpoint, desired: ActivationCheckpoint) -> None:
    _validate(expected)
    _validate(desired)
    if (
        desired.generation < expected.generation
        or (desired.generation == expected.generation and desired != expected)
        or (
            expected.rollback_receipt_sha256 is not None and desired.rollback_receipt_sha256 is None
        )
        or (
            desired.rollback_receipt_sha256 is not None
            and desired.rollback_receipt_sha256 != expected.rollback_receipt_sha256
            and desired.activation_id == expected.activation_id
        )
    ):
        raise ActivationCheckpointStoreError("activation_checkpoint_invalid")


class RomBuilderActivationCheckpointStore:
    """Implement ActivationCheckpointStore using the existing Hub session factory.

    The singleton belongs only to ROMbuilder production. There is no caller scope,
    create/reset API, implicit seed, or connection configuration. The receipt guard
    remains responsible for cryptographic verification; this adapter additionally
    prevents malformed watermarks, rollback and loss of rollback lineage.
    """

    def __init__(self, sessions: Callable[[], Session]) -> None:
        self._sessions = sessions

    def load(self) -> ActivationCheckpoint | None:
        try:
            with self._sessions() as session:
                row = session.get(RomBuilderActivationCheckpointRow, 1)
                if row is None:
                    return None
                checkpoint = ActivationCheckpoint(
                    row.generation,
                    row.activation_id,
                    row.receipt_sha256,
                    row.rollback_receipt_sha256,
                )
                _validate(checkpoint)
                return checkpoint
        except ActivationCheckpointStoreError:
            raise
        except Exception:
            raise ActivationCheckpointStoreError("activation_checkpoint_unavailable") from None

    def compare_and_swap(
        self, *, expected: ActivationCheckpoint, desired: ActivationCheckpoint
    ) -> bool:
        _validate_transition(expected, desired)
        row = RomBuilderActivationCheckpointRow
        statement = (
            update(row)
            .where(
                row.id == 1,
                row.generation == expected.generation,
                row.activation_id == expected.activation_id,
                row.receipt_sha256 == expected.receipt_sha256,
                row.rollback_receipt_sha256 == expected.rollback_receipt_sha256,
            )
            .values(
                generation=desired.generation,
                activation_id=desired.activation_id,
                receipt_sha256=desired.receipt_sha256,
                rollback_receipt_sha256=desired.rollback_receipt_sha256,
            )
            .returning(row.id)
            .execution_options(synchronize_session=False)
        )
        try:
            with self._sessions() as session:
                with session.begin():
                    if session.get_bind().dialect.name == "postgresql":
                        # Override an asynchronous session default: commit must wait
                        # for PostgreSQL's local WAL flush before admission returns.
                        session.execute(text("SET LOCAL synchronous_commit = 'on'"))
                        if session.execute(text("SHOW fsync")).scalar_one() != "on":
                            raise ActivationCheckpointStoreError(
                                "activation_checkpoint_unavailable"
                            )
                    matched = session.execute(statement).scalar_one_or_none() == 1
                # The transaction context has committed, including an identical CAS.
            return matched
        except Exception:
            # An interrupted commit can have succeeded at the database. Do not
            # retry here or claim failure rolled it back: a fresh load resolves it.
            raise ActivationCheckpointStoreError("activation_checkpoint_unavailable") from None
