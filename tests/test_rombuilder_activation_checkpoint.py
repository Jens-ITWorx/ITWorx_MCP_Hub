"""Durable adapter tests; SQLite concurrency is not a PostgreSQL runtime proof."""

from __future__ import annotations

from collections.abc import Callable, Iterator
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from pathlib import Path
from threading import Barrier
from typing import Any, cast
from unittest.mock import MagicMock

import pytest
from sqlalchemy import Engine, event, select, text, update
from sqlalchemy.dialects.postgresql.base import PGDialect
from sqlalchemy.engine import Dialect
from sqlalchemy.orm import Session

from packages.hub_runtime.rombuilder_activation import ActivationCheckpoint
from packages.hub_runtime.rombuilder_activation_guard import ActivationCheckpointStore
from services.control_api.persistence.activation_checkpoints import (
    ActivationCheckpointStoreError,
    RomBuilderActivationCheckpointStore,
)
from services.control_api.persistence.db import Base, create_engine_from_url, session_factory
from services.control_api.persistence.models import RomBuilderActivationCheckpointRow

INITIAL = ActivationCheckpoint(1, "a" * 32, "b" * 64)
NEXT = ActivationCheckpoint(2, "a" * 32, "c" * 64)
# SQLAlchemy's PostgreSQL dialect constructor lacks an annotated public signature.
POSTGRESQL_DIALECT = cast(Callable[[], Dialect], PGDialect)()


@pytest.fixture
def database(tmp_path: Path) -> Iterator[tuple[Engine, Callable[[], Session]]]:
    engine = create_engine_from_url(f"sqlite:///{tmp_path / 'checkpoint.db'}")
    Base.metadata.tables["rombuilder_activation_checkpoint"].create(engine)
    yield engine, session_factory(engine)
    engine.dispose()


def seed(sessions: Callable[[], Session], checkpoint: ActivationCheckpoint = INITIAL) -> None:
    """Fixture-only bootstrap: the production adapter deliberately has no such API."""
    with sessions() as session, session.begin():
        session.add(
            RomBuilderActivationCheckpointRow(
                id=1,
                generation=checkpoint.generation,
                activation_id=checkpoint.activation_id,
                receipt_sha256=checkpoint.receipt_sha256,
                rollback_receipt_sha256=checkpoint.rollback_receipt_sha256,
            )
        )


def test_absent_checkpoint_is_never_created(database: tuple[Engine, Callable[[], Session]]) -> None:
    _, sessions = database
    store: ActivationCheckpointStore = RomBuilderActivationCheckpointStore(sessions)
    assert store.load() is None
    assert store.compare_and_swap(expected=INITIAL, desired=NEXT) is False
    assert store.load() is None


def test_committed_checkpoint_survives_engine_restart(tmp_path: Path) -> None:
    url = f"sqlite:///{tmp_path / 'restart.db'}"
    engine = create_engine_from_url(url)
    Base.metadata.tables["rombuilder_activation_checkpoint"].create(engine)
    sessions = session_factory(engine)
    seed(sessions)
    assert RomBuilderActivationCheckpointStore(sessions).compare_and_swap(
        expected=INITIAL, desired=NEXT
    )
    engine.dispose()
    restarted = create_engine_from_url(url)
    try:
        store = RomBuilderActivationCheckpointStore(session_factory(restarted))
        assert store.load() == NEXT
        assert store.compare_and_swap(expected=INITIAL, desired=NEXT) is False
    finally:
        restarted.dispose()


def test_concurrent_independent_sessions_have_one_winner(
    database: tuple[Engine, Callable[[], Session]],
) -> None:
    _, sessions = database
    seed(sessions)
    barrier = Barrier(2)

    def attempt(receipt: str) -> bool:
        store = RomBuilderActivationCheckpointStore(sessions)
        expected = store.load()
        assert expected == INITIAL
        barrier.wait(timeout=10)
        return store.compare_and_swap(
            expected=expected, desired=replace(NEXT, receipt_sha256=receipt)
        )

    with ThreadPoolExecutor(max_workers=2) as pool:
        results = list(pool.map(attempt, ("c" * 64, "d" * 64)))
    assert sorted(results) == [False, True]
    current = RomBuilderActivationCheckpointStore(sessions).load()
    assert current in (NEXT, replace(NEXT, receipt_sha256="d" * 64))


@pytest.mark.parametrize(
    "field,value",
    [
        ("generation", 2),
        ("activation_id", "e" * 32),
        ("receipt_sha256", "e" * 64),
        ("rollback_receipt_sha256", "e" * 64),
    ],
)
def test_every_current_field_participates_in_cas(
    database: tuple[Engine, Callable[[], Session]], field: str, value: Any
) -> None:
    _, sessions = database
    current = replace(INITIAL, **{field: value})
    seed(sessions, current)
    store = RomBuilderActivationCheckpointStore(sessions)
    assert store.compare_and_swap(expected=INITIAL, desired=NEXT) is False
    assert store.load() == current


def test_nullable_rollback_comparison_and_lineage_preservation(
    database: tuple[Engine, Callable[[], Session]],
) -> None:
    _, sessions = database
    rollback = replace(NEXT, activation_id="d" * 32, rollback_receipt_sha256="e" * 64)
    renewed = replace(rollback, generation=3, receipt_sha256="f" * 64)
    seed(sessions)
    store = RomBuilderActivationCheckpointStore(sessions)
    assert store.compare_and_swap(expected=INITIAL, desired=rollback)
    assert store.compare_and_swap(expected=rollback, desired=renewed)
    assert store.load() == renewed
    assert (
        store.compare_and_swap(
            expected=replace(renewed, rollback_receipt_sha256=None),
            desired=replace(renewed, generation=4, activation_id="a" * 32),
        )
        is False
    )


@pytest.mark.parametrize(
    "checkpoint",
    [
        replace(INITIAL, generation=True),
        replace(INITIAL, generation=0),
        replace(INITIAL, generation=-1),
        replace(INITIAL, generation=2**63),
        replace(INITIAL, generation=cast(Any, 1.0)),
        replace(INITIAL, activation_id="A" * 32),
        replace(INITIAL, activation_id="a" * 31),
        replace(INITIAL, receipt_sha256="sha256:" + "b" * 64),
        replace(INITIAL, receipt_sha256="z" * 64),
        replace(INITIAL, rollback_receipt_sha256="secret-value"),
        None,
        {"generation": 1},
    ],
)
@pytest.mark.parametrize("side", ["expected", "desired"])
def test_malformed_arguments_are_redacted_without_database_access(
    checkpoint: Any, side: str
) -> None:
    def forbidden_session() -> Session:
        pytest.fail("invalid checkpoint reached the database")

    values = {"expected": INITIAL, "desired": NEXT, side: checkpoint}
    with pytest.raises(ActivationCheckpointStoreError, match="^activation_checkpoint_invalid$"):
        RomBuilderActivationCheckpointStore(forbidden_session).compare_and_swap(**values)


@pytest.mark.parametrize(
    "current,desired",
    [
        (NEXT, INITIAL),
        (INITIAL, replace(INITIAL, receipt_sha256="c" * 64)),
        (INITIAL, replace(INITIAL, activation_id="c" * 32)),
        (INITIAL, replace(NEXT, rollback_receipt_sha256="d" * 64)),
        (
            replace(INITIAL, rollback_receipt_sha256="d" * 64),
            replace(NEXT, activation_id="e" * 32),
        ),
        (
            replace(INITIAL, rollback_receipt_sha256="d" * 64),
            replace(NEXT, rollback_receipt_sha256="e" * 64),
        ),
    ],
)
def test_invalid_transition_never_writes(
    database: tuple[Engine, Callable[[], Session]],
    current: ActivationCheckpoint,
    desired: ActivationCheckpoint,
) -> None:
    _, sessions = database
    seed(sessions, current)
    store = RomBuilderActivationCheckpointStore(sessions)
    with pytest.raises(ActivationCheckpointStoreError, match="^activation_checkpoint_invalid$"):
        store.compare_and_swap(expected=current, desired=desired)
    assert store.load() == current


def test_identical_cas_executes_update_and_commits(
    database: tuple[Engine, Callable[[], Session]],
) -> None:
    engine, sessions = database
    seed(sessions)
    statements: list[str] = []
    commits: list[bool] = []

    def capture(_conn: Any, _cursor: Any, statement: str, *_args: Any) -> None:
        statements.append(statement)

    event.listen(engine, "before_cursor_execute", capture)
    event.listen(engine, "commit", lambda _conn: commits.append(True))
    assert RomBuilderActivationCheckpointStore(sessions).compare_and_swap(
        expected=INITIAL, desired=INITIAL
    )
    assert len([sql for sql in statements if sql.startswith("UPDATE ")]) == 1
    assert commits == [True]


@pytest.mark.parametrize("after_commit", [False, True])
def test_failed_or_uncertain_commit_never_reports_success(
    database: tuple[Engine, Callable[[], Session]], after_commit: bool
) -> None:
    _, sessions = database
    seed(sessions)

    def failing_sessions() -> Session:
        session = sessions()

        def fail(_session: Session) -> None:
            raise RuntimeError("postgres://private-password@host database payload")

        event.listen(session, "after_commit" if after_commit else "before_commit", fail)
        return session

    with pytest.raises(
        ActivationCheckpointStoreError, match="^activation_checkpoint_unavailable$"
    ) as error:
        RomBuilderActivationCheckpointStore(failing_sessions).compare_and_swap(
            expected=INITIAL, desired=NEXT
        )
    assert error.value.__suppress_context__ is True
    assert RomBuilderActivationCheckpointStore(sessions).load() == (
        NEXT if after_commit else INITIAL
    )


@pytest.mark.parametrize("operation", ["load", "cas"])
def test_database_failure_is_redacted(operation: str) -> None:
    def unavailable() -> Session:
        raise RuntimeError("private SQL/credential/receipt contents")

    store = RomBuilderActivationCheckpointStore(unavailable)
    with pytest.raises(ActivationCheckpointStoreError, match="^activation_checkpoint_unavailable$"):
        if operation == "load":
            store.load()
        else:
            store.compare_and_swap(expected=INITIAL, desired=NEXT)


@pytest.mark.parametrize(
    "field,value",
    [
        ("generation", 0),
        ("generation", 1.5),
        ("activation_id", "A" * 32),
        ("receipt_sha256", "z" * 64),
        ("rollback_receipt_sha256", "sensitive-corrupt-value"),
    ],
)
def test_malformed_stored_values_are_denied(
    database: tuple[Engine, Callable[[], Session]], field: str, value: Any
) -> None:
    engine, sessions = database
    seed(sessions)
    # Simulate damaged historical storage, bypassing schema checks only in this fixture.
    with engine.begin() as connection:
        connection.execute(text("PRAGMA ignore_check_constraints=ON"))
        connection.execute(update(RomBuilderActivationCheckpointRow).values(**{field: value}))
    with pytest.raises(ActivationCheckpointStoreError, match="^activation_checkpoint_invalid$"):
        RomBuilderActivationCheckpointStore(sessions).load()


def test_singleton_constraint_blocks_foreign_rows(
    database: tuple[Engine, Callable[[], Session]],
) -> None:
    from sqlalchemy.exc import IntegrityError

    _, sessions = database
    seed(sessions)
    with pytest.raises(IntegrityError), sessions() as session, session.begin():
        session.add(
            RomBuilderActivationCheckpointRow(
                id=2, generation=1, activation_id="a" * 32, receipt_sha256="b" * 64
            )
        )
    with sessions() as session:
        assert len(session.scalars(select(RomBuilderActivationCheckpointRow)).all()) == 1


@pytest.mark.parametrize("rollback", [None, "e" * 64])
def test_actual_cas_compiles_as_one_fixed_scope_postgresql_update(
    database: tuple[Engine, Callable[[], Session]], rollback: str | None
) -> None:
    _, sessions = database
    expected = replace(INITIAL, rollback_receipt_sha256=rollback)
    desired = replace(NEXT, rollback_receipt_sha256=rollback)
    seed(sessions, expected)
    compiled: list[str] = []

    def recording_sessions() -> Session:
        session = sessions()

        def capture(state: Any) -> None:
            if state.is_update:
                compiled.append(str(state.statement.compile(dialect=POSTGRESQL_DIALECT)))

        event.listen(session, "do_orm_execute", capture)
        return session

    assert RomBuilderActivationCheckpointStore(recording_sessions).compare_and_swap(
        expected=expected, desired=desired
    )
    assert len(compiled) == 1
    where = compiled[0].split(" WHERE ")[1]
    for column in (
        "id",
        "generation",
        "activation_id",
        "receipt_sha256",
        "rollback_receipt_sha256",
    ):
        assert f"rombuilder_activation_checkpoint.{column}" in where
    assert ("rollback_receipt_sha256 IS NULL" in where) is (rollback is None)
    assert "INSERT" not in compiled[0]


@pytest.mark.parametrize("fsync", ["on", "off", None])
def test_postgresql_durability_settings_are_required_before_update(fsync: str | None) -> None:
    """A mocked dialect port verifies SQL ordering, not PostgreSQL runtime behavior."""
    session = MagicMock(spec=Session)
    session.__enter__.return_value = session
    session.get_bind.return_value.dialect.name = "postgresql"
    statements: list[str] = []

    def execute(statement: Any) -> MagicMock:
        sql = str(statement.compile(dialect=POSTGRESQL_DIALECT))
        statements.append(sql)
        result = MagicMock()
        result.scalar_one.return_value = fsync
        result.scalar_one_or_none.return_value = 1
        return result

    session.execute.side_effect = execute
    store = RomBuilderActivationCheckpointStore(lambda: session)
    if fsync == "on":
        assert store.compare_and_swap(expected=INITIAL, desired=NEXT)
        assert len(statements) == 3
        assert statements[2].startswith("UPDATE rombuilder_activation_checkpoint ")
        session.begin.return_value.__exit__.assert_called_once_with(None, None, None)
    else:
        with pytest.raises(
            ActivationCheckpointStoreError, match="^activation_checkpoint_unavailable$"
        ):
            store.compare_and_swap(expected=INITIAL, desired=NEXT)
        assert len(statements) == 2
    assert statements[:2] == ["SET LOCAL synchronous_commit = 'on'", "SHOW fsync"]
