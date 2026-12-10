#!/usr/bin/env python3
"""Isolated restore acceptance for the pinned controller-built PostgreSQL image.

Restores existing custom-format dumps into a disposable, network-none container
started from the exact pinned image, then records restore, extension, index,
ownership and PostgreSQL process restart facts as sanitized JSON evidence.
The container stays running across the process restart so that its isolated
tmpfs data survives. It never attaches a production volume, secret or network.
A passing receipt requires the disposable container to be removed.

The Debian (glibc) to Alpine (musl) move changes text collation. Restoring
rebuilds every index under the candidate's collation; reusing an existing
data directory would not, so this evidence covers dump/restore only.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import secrets
import subprocess
import sys
import time
from collections.abc import Callable, Mapping, Sequence
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from scripts import build_mcp_hub_release_images as producer  # noqa: E402

SCHEMA = "itworx.postgres-candidate-restore-acceptance/v1"
DATABASES = ("itworx_mcp_hub", "contextforge")
PGDATA = "/var/lib/postgresql/data/pgdata"
DUMP_MOUNT = "/acceptance-dumps"
EXPECTED_UID_GID = "999:999"
READY_ATTEMPTS = 60
COMMAND_TIMEOUT = 1800
CLEANUP_TIMEOUT = 60
OWNER_LABEL = "io.itworx.hub.postgres-restore-owner"
# Keep PID 1 alive after pg_ctl shuts down the original postmaster. Restarting
# the container itself would discard the tmpfs, including the restored data.
_POSTGRES_START = """\
/usr/local/bin/docker-entrypoint.sh postgres -c listen_addresses=127.0.0.1 &
wait "$!"
while :; do sleep 3600; done
"""
_SAFE_LINE = re.compile(r"^[A-Za-z0-9_.:,/ ()+=-]{0,200}$")

Runner = Callable[..., subprocess.CompletedProcess[str]]


class AcceptanceRejected(RuntimeError):
    """A restore acceptance precondition or check failed."""


def _reject(message: str) -> None:
    raise AcceptanceRejected(message)


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def _docker(runner: Runner, *args: str, timeout: int = COMMAND_TIMEOUT) -> str:
    result = runner(
        ["docker", *args],
        check=False,
        capture_output=True,
        text=True,
        stdin=subprocess.DEVNULL,
        timeout=timeout,
    )
    if result.returncode != 0:
        # Never echo command output: it may contain row data.
        _reject(f"docker {args[0]} failed with exit code {result.returncode}")
    return result.stdout


def _remove_owned_container(runner: Runner, name: str, *, started: bool) -> bool:
    # A daemon may create the container before the client reports failure.
    # Match both this run's name and ownership label, then remove by full ID.
    container_id = _docker(
        runner,
        "ps",
        "--all",
        "--quiet",
        "--no-trunc",
        "--filter",
        f"name=^/{name}$",
        "--filter",
        f"label={OWNER_LABEL}={name}",
        timeout=CLEANUP_TIMEOUT,
    ).strip()
    if not container_id and not started:
        return False
    if not re.fullmatch(r"[0-9a-f]{64}", container_id):
        _reject("candidate restore container identity could not be verified")
    _docker(runner, "rm", "-f", "-v", container_id, timeout=CLEANUP_TIMEOUT)
    return True


def _psql(runner: Runner, container: str, database: str, sql: str) -> list[str]:
    output = _docker(
        runner,
        "exec",
        "-u",
        "postgres",
        container,
        "psql",
        "-X",
        "-v",
        "ON_ERROR_STOP=1",
        "-At",
        "-d",
        database,
        "-c",
        sql,
    )
    lines = [line for line in output.splitlines() if line]
    for line in lines:
        if not _SAFE_LINE.fullmatch(line):
            _reject("unexpected psql output shape")
    return lines


def _wait_ready(runner: Runner, container: str, sleep: Callable[[float], None]) -> None:
    for _ in range(READY_ATTEMPTS):
        result = runner(
            [
                "docker",
                "exec",
                "-u",
                "postgres",
                container,
                "pg_isready",
                "-q",
                "-h",
                "127.0.0.1",
            ],
            check=False,
            capture_output=True,
            text=True,
            stdin=subprocess.DEVNULL,
            timeout=60,
        )
        if result.returncode == 0:
            return
        sleep(2)
    _reject("candidate PostgreSQL did not become ready")


def _postmaster_pid(runner: Runner, container: str) -> str:
    pid = _docker(runner, "exec", container, "head", "-n", "1", f"{PGDATA}/postmaster.pid").strip()
    if not re.fullmatch(r"[1-9][0-9]{0,9}", pid) or pid == "1":
        _reject("candidate PostgreSQL postmaster PID is invalid")
    return pid


def _fingerprint(runner: Runner, container: str) -> dict[str, Any]:
    databases: dict[str, Any] = {}
    for database in DATABASES:
        tables = _psql(
            runner,
            container,
            database,
            "SELECT count(*) FROM pg_tables WHERE schemaname NOT IN "
            "('pg_catalog','information_schema')",
        )
        alembic = _psql(
            runner,
            container,
            database,
            "SELECT string_agg(version_num, ',' ORDER BY version_num) FROM alembic_version",
        )
        extensions = _psql(
            runner,
            container,
            database,
            "SELECT extname || '=' || extversion FROM pg_extension ORDER BY extname",
        )
        locale = _psql(
            runner,
            container,
            database,
            "SELECT datlocprovider::text || ':' || datcollate || ':' || datctype "
            "FROM pg_database WHERE datname = current_database()",
        )
        databases[database] = {
            "tableCount": int(tables[0]),
            "alembicHeads": alembic[0].split(",") if alembic and alembic[0] else [],
            "extensions": extensions,
            "locale": locale[0] if locale else "",
        }
    hub = DATABASES[0]
    audit = _psql(runner, container, hub, "SELECT count(*) FROM audit_events")
    databases[hub]["auditRows"] = int(audit[0])
    return databases


def _index_check(runner: Runner, container: str) -> dict[str, int]:
    results: dict[str, int] = {}
    for database in DATABASES:
        _psql(runner, container, database, "CREATE EXTENSION IF NOT EXISTS amcheck")
        checked = _psql(
            runner,
            container,
            database,
            "SELECT count(bt_index_check(c.oid, true)) FROM pg_index i "
            "JOIN pg_class c ON c.oid = i.indexrelid "
            "JOIN pg_am am ON am.oid = c.relam "
            "JOIN pg_namespace n ON n.oid = c.relnamespace "
            "WHERE am.amname = 'btree' AND i.indisvalid AND i.indisready "
            "AND n.nspname NOT IN ('pg_catalog','information_schema','pg_toast')",
        )
        results[database] = int(checked[0])
    return results


def run_acceptance(
    *,
    image: str,
    dumps: Mapping[str, Path],
    runner: Runner = subprocess.run,
    sleep: Callable[[float], None] = time.sleep,
    now: Callable[[], datetime] = lambda: datetime.now(UTC),
) -> dict[str, Any]:
    pinned = producer.EXTERNAL_IMAGES["postgres"][0]
    if image != pinned:
        _reject("image is not the pinned controller-built PostgreSQL reference")
    if set(dumps) != set(DATABASES):
        _reject("exactly one dump per Hub database is required")
    dump_dir = {path.parent.resolve() for path in dumps.values()}
    if len(dump_dir) != 1:
        _reject("all dumps must share one read-only directory")
    for database, path in dumps.items():
        if path.suffix != ".dump" or not path.is_file() or path.is_symlink():
            _reject(f"dump for {database} must be a regular .dump file")
    started = now()
    container = f"itworx-pg-acceptance-{secrets.token_hex(12)}"
    evidence: dict[str, Any] = {
        "schema": SCHEMA,
        "image": image,
        "startedAt": started.isoformat(),
        "isolation": {
            "network": "none",
            "productionVolumesMounted": False,
            "dataDirectory": "tmpfs",
            "dumpMount": "read-only",
        },
        "dumps": {database: {"sha256": _sha256(path)} for database, path in dumps.items()},
        "migrationMode": "dump-restore (indexes rebuilt under the candidate collation)",
        "status": "fail",
    }
    created = False
    try:
        _docker(
            runner,
            "run",
            "-d",
            "--name",
            container,
            "--label",
            f"{OWNER_LABEL}={container}",
            "--pull",
            "never",
            "--network",
            "none",
            "--tmpfs",
            "/var/lib/postgresql/data:rw,size=4g,mode=2700,uid=999,gid=999",
            "--mount",
            f"type=bind,src={dump_dir.pop()},dst={DUMP_MOUNT},readonly",
            "-e",
            f"PGDATA={PGDATA}",
            "-e",
            "POSTGRES_HOST_AUTH_METHOD=trust",
            "--entrypoint",
            "/bin/sh",
            image,
            "-ec",
            _POSTGRES_START,
        )
        created = True
        _wait_ready(runner, container, sleep)
        evidence["serverVersion"] = _psql(runner, container, "postgres", "SHOW server_version")[0]
        owner = _docker(runner, "exec", container, "stat", "-c", "%u:%g", PGDATA).strip()
        postmaster = _postmaster_pid(runner, container)
        process = _docker(
            runner, "exec", container, "stat", "-c", "%u:%g", f"/proc/{postmaster}"
        ).strip()
        evidence["ownership"] = {"dataDirectory": owner, "postmaster": process}
        if owner != EXPECTED_UID_GID or process != EXPECTED_UID_GID:
            _reject("candidate data directory or postmaster is not owned by 999:999")
        restore: dict[str, int] = {}
        for database, path in dumps.items():
            _psql(runner, container, "postgres", f'CREATE DATABASE "{database}"')
            result = runner(
                [
                    "docker",
                    "exec",
                    "-u",
                    "postgres",
                    container,
                    "pg_restore",
                    "--exit-on-error",
                    "--no-owner",
                    "--no-privileges",
                    "-d",
                    database,
                    f"{DUMP_MOUNT}/{path.name}",
                ],
                check=False,
                capture_output=True,
                text=True,
                stdin=subprocess.DEVNULL,
                timeout=COMMAND_TIMEOUT,
            )
            restore[database] = result.returncode
            if result.returncode != 0:
                evidence["restoreExitCodes"] = restore
                _reject(f"pg_restore failed for {database}")
        evidence["restoreExitCodes"] = restore
        # The index check creates the amcheck extension, so fingerprint afterwards:
        # the restart comparison must only see changes the restart itself caused.
        evidence["btreeIndexesChecked"] = _index_check(runner, container)
        before = _fingerprint(runner, container)
        evidence["databases"] = before
        _docker(
            runner,
            "exec",
            "-u",
            "postgres",
            container,
            "pg_ctl",
            "-D",
            PGDATA,
            "-w",
            "-m",
            "fast",
            "-l",
            "/dev/null",
            "restart",
        )
        _wait_ready(runner, container, sleep)
        restarted = _postmaster_pid(runner, container)
        if restarted == postmaster:
            _reject("candidate PostgreSQL postmaster did not restart")
        if (
            _docker(runner, "exec", container, "stat", "-c", "%u:%g", f"/proc/{restarted}").strip()
            != EXPECTED_UID_GID
        ):
            _reject("restarted PostgreSQL postmaster is not owned by 999:999")
        after = _fingerprint(runner, container)
        evidence["restart"] = {"fingerprintUnchanged": after == before}
        if after != before:
            _reject("restart changed the restored database fingerprint")
        evidence["status"] = "pass"
    except AcceptanceRejected as rejection:
        evidence["failure"] = str(rejection)
    except subprocess.TimeoutExpired:
        evidence["failure"] = "candidate restore command timed out"
    finally:
        removed = False
        try:
            removed = _remove_owned_container(runner, container, started=created)
        except (AcceptanceRejected, OSError, subprocess.TimeoutExpired):
            evidence["status"] = "fail"
            evidence["cleanupFailure"] = "candidate restore container could not be removed"
        evidence["containerRemoved"] = removed
        evidence["finishedAt"] = now().isoformat()
    return evidence


def _parse_dump(value: str) -> tuple[str, Path]:
    name, separator, path = value.partition("=")
    if not separator or name not in DATABASES:
        raise argparse.ArgumentTypeError(f"--dump must be one of {DATABASES} as NAME=PATH")
    return name, Path(path)


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--image", required=True)
    parser.add_argument("--dump", action="append", type=_parse_dump, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args(argv)
    if args.output.exists():
        parser.error("--output must not exist")
    evidence = run_acceptance(image=args.image, dumps=dict(args.dump))
    args.output.write_text(json.dumps(evidence, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(json.dumps({"status": evidence["status"], "output": str(args.output)}))
    return 0 if evidence["status"] == "pass" else 1


if __name__ == "__main__":
    raise SystemExit(main())
