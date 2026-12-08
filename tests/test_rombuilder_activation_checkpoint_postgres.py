"""Opt-in real PostgreSQL gate, never a connection to an existing/shared server.

Set ITWORX_TEST_POSTGRES_BIN to an explicitly provisioned PostgreSQL 18 bin directory.
There are no downloads, Docker calls, service registrations or caller DSNs here.
The fixture creates a private SCRAM-authenticated, loopback-only temporary cluster,
stops it on exit and removes its bootstrap password file immediately after initdb.
An ordinary CI skip is not evidence that this runtime gate passed.
"""

from __future__ import annotations

import csv
import io
import multiprocessing
import os
import secrets
import select
import socket
import struct
import subprocess
import tempfile
import time
from collections.abc import Iterator
from concurrent.futures import ProcessPoolExecutor
from dataclasses import dataclass, field, replace
from pathlib import Path
from threading import Event, Thread
from typing import Any

import pytest
from sqlalchemy import Engine, delete, event, text
from sqlalchemy.engine import URL

from packages.hub_runtime.rombuilder_activation import ActivationCheckpoint
from services.control_api.persistence.activation_checkpoints import (
    ActivationCheckpointStoreError,
    RomBuilderActivationCheckpointStore,
)
from services.control_api.persistence.db import Base, create_engine_from_url, session_factory
from services.control_api.persistence.models import RomBuilderActivationCheckpointRow

INITIAL = ActivationCheckpoint(1, "a" * 32, "b" * 64)
NEXT = ActivationCheckpoint(2, "a" * 32, "c" * 64)
_ENABLED = bool(os.environ.get("ITWORX_TEST_POSTGRES_BIN"))
pytestmark = pytest.mark.skipif(
    not _ENABLED,
    reason="opt-in local PostgreSQL binaries absent; the real PostgreSQL gate is unproven",
)


def _run(arguments: list[str], *, timeout: int = 60) -> str:
    # A Windows postmaster can inherit pg_ctl's output handles. A regular file
    # avoids waiting for pipe EOF until the long-lived server itself exits.
    with tempfile.TemporaryFile(mode="w+b") as output:
        completed = subprocess.run(  # noqa: S603 - explicit local PG fixture binaries, no shell
            arguments,
            stdin=subprocess.DEVNULL,
            stdout=output,
            stderr=output,
            timeout=timeout,
            creationflags=subprocess.CREATE_NO_WINDOW if os.name == "nt" else 0,
        )
        if completed.returncode != 0:
            # Keep private PostgreSQL logs local; do not print connection material.
            raise RuntimeError(
                f"local PostgreSQL fixture command failed: {Path(arguments[0]).name}"
            )
        output.seek(0)
        return output.read(65536).decode("utf-8", errors="replace")


def _private_directory(path: Path) -> None:
    path.chmod(0o700)
    if os.name == "nt":
        windows = Path(os.environ["SystemRoot"]) / "System32"
        identity = _run([str(windows / "whoami.exe"), "/user", "/fo", "csv", "/nh"])
        sid = next(csv.reader(io.StringIO(identity)))[1]
        assert sid.startswith("S-1-")
        _run(
            [
                str(windows / "icacls.exe"),
                str(path),
                "/inheritance:r",
                "/grant:r",
                f"*{sid}:(OI)(CI)F",
            ]
        )


def _free_port() -> int:
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        return int(listener.getsockname()[1])


@dataclass
class _Cluster:
    binary: Path
    root: Path
    port: int
    password: str = field(repr=False)

    @property
    def data(self) -> Path:
        return self.root / "data"

    def executable(self, name: str) -> str:
        return str(self.binary / (f"{name}.exe" if os.name == "nt" else name))

    def start(self) -> None:
        _run(
            [
                self.executable("pg_ctl"),
                "-D",
                str(self.data),
                "-l",
                str(self.root / "postgres.log"),
                "-w",
                "-t",
                "30",
                "start",
            ]
        )

    def stop(self) -> None:
        if (self.data / "postmaster.pid").exists():
            _run(
                [
                    self.executable("pg_ctl"),
                    "-D",
                    str(self.data),
                    "-m",
                    "fast",
                    "-w",
                    "-t",
                    "30",
                    "stop",
                ]
            )

    def engine(self, *, port: int | None = None, asynchronous_default: bool = False) -> Engine:
        url = URL.create(
            "postgresql+psycopg",
            username="checkpoint_fixture",
            password=self.password,
            host="127.0.0.1",
            port=port or self.port,
            database="postgres",
            query={
                "sslmode": "disable",
                "gssencmode": "disable",
                "connect_timeout": "5",
                "options": "-c statement_timeout=10000 -c synchronous_commit="
                + ("off" if asynchronous_default else "on"),
            },
        )
        return create_engine_from_url(url.render_as_string(hide_password=False))


@pytest.fixture(scope="module")
def cluster(tmp_path_factory: pytest.TempPathFactory) -> Iterator[_Cluster]:
    binary = Path(os.environ["ITWORX_TEST_POSTGRES_BIN"]).resolve(strict=True)
    root = tmp_path_factory.mktemp("rombuilder-private-postgres")
    _private_directory(root)
    instance = _Cluster(binary, root, _free_port(), secrets.token_urlsafe(32))
    assert _run([instance.executable("postgres"), "--version"]).startswith(
        "postgres (PostgreSQL) 18."
    )
    password_file = root / "initdb-password"
    password_file.write_text(instance.password + "\n", encoding="utf-8")
    password_file.chmod(0o600)
    try:
        _run(
            [
                instance.executable("initdb"),
                "-D",
                str(instance.data),
                "-U",
                "checkpoint_fixture",
                "--auth=scram-sha-256",
                "--pwfile=" + str(password_file),
                "--encoding=UTF8",
                "--locale=C",
            ]
        )
    finally:
        password_file.unlink(missing_ok=True)
    with (instance.data / "postgresql.conf").open("a", encoding="utf-8") as configuration:
        configuration.write(
            "\nlisten_addresses = '127.0.0.1'\n"
            f"port = {instance.port}\n"
            "unix_socket_directories = ''\nssl = off\n"
            "shared_buffers = '16MB'\nmax_connections = 12\n"
            "max_wal_size = '128MB'\nmin_wal_size = '32MB'\n"
            "fsync = on\nsynchronous_commit = on\nfull_page_writes = on\n"
            "log_statement = 'none'\nlog_min_error_statement = 'panic'\n"
        )
    try:
        instance.start()
        engine = instance.engine()
        try:
            with engine.connect() as connection:
                assert connection.execute(text("SHOW listen_addresses")).scalar_one() == "127.0.0.1"
                assert int(connection.execute(text("SHOW port")).scalar_one()) == instance.port
                assert (
                    Path(connection.execute(text("SHOW data_directory")).scalar_one()).resolve()
                    == instance.data.resolve()
                )
                assert connection.execute(text("SHOW fsync")).scalar_one() == "on"
                assert (
                    connection.execute(text("SHOW password_encryption")).scalar_one()
                    == "scram-sha-256"
                )
            Base.metadata.tables["rombuilder_activation_checkpoint"].create(engine)
        finally:
            engine.dispose()
        yield instance
    finally:
        instance.stop()


@pytest.fixture
def engine(cluster: _Cluster) -> Iterator[Engine]:
    engine = cluster.engine()
    with engine.begin() as connection:
        connection.execute(delete(RomBuilderActivationCheckpointRow))
    yield engine
    engine.dispose()


def _seed(engine: Engine, checkpoint: ActivationCheckpoint = INITIAL) -> None:
    with session_factory(engine)() as session, session.begin():
        session.add(
            RomBuilderActivationCheckpointRow(
                id=1,
                generation=checkpoint.generation,
                activation_id=checkpoint.activation_id,
                receipt_sha256=checkpoint.receipt_sha256,
                rollback_receipt_sha256=checkpoint.rollback_receipt_sha256,
            )
        )


def _race(instance: _Cluster, barrier: Any, receipt: str) -> tuple[int, bool]:
    engine = instance.engine(asynchronous_default=True)
    try:
        store = RomBuilderActivationCheckpointStore(session_factory(engine))
        checkpoint = store.load()
        assert checkpoint == INITIAL
        barrier.wait(timeout=20)
        return os.getpid(), store.compare_and_swap(
            expected=checkpoint, desired=replace(NEXT, receipt_sha256=receipt)
        )
    finally:
        engine.dispose()


def test_real_postgres_missing_checkpoint_stays_absent(engine: Engine) -> None:
    store = RomBuilderActivationCheckpointStore(session_factory(engine))
    assert store.load() is None
    assert store.compare_and_swap(expected=INITIAL, desired=NEXT) is False
    assert store.load() is None


def test_real_postgres_process_race_has_one_winner(cluster: _Cluster, engine: Engine) -> None:
    _seed(engine)
    context = multiprocessing.get_context("spawn")
    with (
        context.Manager() as manager,
        ProcessPoolExecutor(max_workers=2, mp_context=context) as pool,
    ):
        barrier = manager.Barrier(2)
        futures = [
            pool.submit(_race, cluster, barrier, receipt) for receipt in ("c" * 64, "d" * 64)
        ]
        outcomes = [future.result(timeout=40) for future in futures]
    assert len({pid for pid, _ in outcomes}) == 2
    assert all(pid != os.getpid() for pid, _ in outcomes)
    assert sorted(success for _, success in outcomes) == [False, True]
    assert RomBuilderActivationCheckpointStore(session_factory(engine)).load() in (
        NEXT,
        replace(NEXT, receipt_sha256="d" * 64),
    )


def test_real_postgres_restart_retains_checkpoint_and_denies_replay(
    cluster: _Cluster, engine: Engine
) -> None:
    _seed(engine)
    store = RomBuilderActivationCheckpointStore(session_factory(engine))
    assert store.compare_and_swap(expected=INITIAL, desired=NEXT)
    with engine.connect() as connection:
        before = connection.execute(text("SELECT pg_postmaster_start_time()")).scalar_one()
    engine.dispose()
    cluster.stop()
    cluster.start()
    restarted = cluster.engine()
    try:
        with restarted.connect() as connection:
            assert (
                connection.execute(text("SELECT pg_postmaster_start_time()")).scalar_one() > before
            )
        store = RomBuilderActivationCheckpointStore(session_factory(restarted))
        assert store.load() == NEXT
        assert store.compare_and_swap(expected=INITIAL, desired=NEXT) is False
        assert store.compare_and_swap(expected=NEXT, desired=NEXT) is True
    finally:
        restarted.dispose()


def test_real_postgres_backend_interruption_before_commit_denies_and_rolls_back(
    cluster: _Cluster, engine: Engine
) -> None:
    _seed(engine)
    interrupted = cluster.engine()
    killed: list[int] = []

    def terminate_before_commit(connection: Any) -> None:
        pid = int(connection.execute(text("SELECT pg_backend_pid()")).scalar_one())
        with engine.connect().execution_options(isolation_level="AUTOCOMMIT") as killer:
            assert (
                killer.execute(
                    text("SELECT pg_terminate_backend(:pid, 5000)"), {"pid": pid}
                ).scalar_one()
                is True
            )
        killed.append(pid)

    event.listen(interrupted, "commit", terminate_before_commit)
    try:
        with pytest.raises(
            ActivationCheckpointStoreError, match="^activation_checkpoint_unavailable$"
        ):
            RomBuilderActivationCheckpointStore(session_factory(interrupted)).compare_and_swap(
                expected=INITIAL, desired=NEXT
            )
        assert len(killed) == 1
        assert RomBuilderActivationCheckpointStore(session_factory(engine)).load() == INITIAL
    finally:
        interrupted.dispose()


class _DropCommitAck:
    """One local fixture connection; never prints, persists or examines credentials.

    PostgreSQL's CommandComplete(COMMIT) proves server completion. Withholding
    that frame and closing the socket reproduces a genuinely uncertain client
    commit without monkeypatching the driver or the adapter.
    """

    def __init__(self, server_port: int) -> None:
        self.server_port = server_port
        self.listener = socket.socket()
        self.listener.bind(("127.0.0.1", 0))
        self.port = int(self.listener.getsockname()[1])
        self.listener.listen(1)
        self.listener.settimeout(10)
        self.armed = Event()
        self.dropped = Event()
        self.finished = Event()
        self.failed = Event()
        self.thread = Thread(target=self._forward, daemon=True)

    def _forward(self) -> None:
        try:
            client, _ = self.listener.accept()
            with (
                client,
                socket.create_connection(("127.0.0.1", self.server_port), timeout=5) as server,
            ):
                pending = b""
                deadline = time.monotonic() + 30
                while not self.finished.is_set() and time.monotonic() < deadline:
                    readable, _, _ = select.select([client, server], [], [], 0.2)
                    for source in readable:
                        chunk = source.recv(65536)
                        if not chunk:
                            return
                        if source is client:
                            server.sendall(chunk)
                            continue
                        pending += chunk
                        while len(pending) >= 5:
                            size = struct.unpack("!I", pending[1:5])[0]
                            if not 4 <= size <= 1024 * 1024:
                                raise ValueError("invalid fixture protocol frame")
                            if len(pending) < size + 1:
                                break
                            frame, pending = pending[: size + 1], pending[size + 1 :]
                            if (
                                self.armed.is_set()
                                and frame[:1] == b"C"
                                and frame[5:] == b"COMMIT\x00"
                            ):
                                self.dropped.set()
                                return
                            client.sendall(frame)
                self.failed.set()
        except (OSError, ValueError):
            self.failed.set()

    def __enter__(self) -> _DropCommitAck:
        self.thread.start()
        return self

    def __exit__(self, *_args: Any) -> None:
        self.finished.set()
        self.listener.close()
        self.thread.join(timeout=12)
        assert not self.thread.is_alive()


def test_real_postgres_lost_commit_ack_denies_but_preserves_committed_watermark(
    cluster: _Cluster, engine: Engine
) -> None:
    _seed(engine)
    with _DropCommitAck(cluster.port) as proxy:
        uncertain = cluster.engine(port=proxy.port, asynchronous_default=True)
        event.listen(uncertain, "commit", lambda _connection: proxy.armed.set())
        try:
            with pytest.raises(
                ActivationCheckpointStoreError, match="^activation_checkpoint_unavailable$"
            ):
                RomBuilderActivationCheckpointStore(session_factory(uncertain)).compare_and_swap(
                    expected=INITIAL, desired=NEXT
                )
            assert proxy.dropped.wait(timeout=5)
            assert not proxy.failed.is_set()
            store = RomBuilderActivationCheckpointStore(session_factory(engine))
            assert store.load() == NEXT
            assert store.compare_and_swap(expected=INITIAL, desired=NEXT) is False
            assert store.compare_and_swap(expected=NEXT, desired=NEXT) is True
        finally:
            uncertain.dispose()
