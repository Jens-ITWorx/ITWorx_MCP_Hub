#!/usr/bin/env python3
"""Publish a secret-free, atomic backup/restore status projection for the Hub UI.

``restoreVerified`` is only ever written with a restore proof that names the
exact dump hashes, and ``completedAt`` is the age of the backed-up data, not the
time this script ran. Re-running it therefore cannot renew a timestamp.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import tempfile
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

REQUIRED_DATABASES = ("itworx_mcp_hub", "contextforge")
ACCEPTANCE_SCHEMA = "itworx.postgres-candidate-restore-acceptance/v1"
CONTROLLER_MANIFEST_SCHEMA = "itworx.mcp-hub-backup/v1"
# Matches the AppOps promotion gate and the dashboard's default stale limit.
MAX_VERIFIED_AGE = timedelta(hours=26)
MAX_FUTURE_SKEW = timedelta(minutes=5)
MAX_PROOF_BYTES = 4 * 1024 * 1024


def _hash_artifacts(artifacts: list[Path]) -> tuple[list[dict[str, object]], datetime]:
    """Hash regular, non-empty artifacts and return the oldest modification time."""
    checksums: list[dict[str, object]] = []
    oldest: datetime | None = None
    seen: set[str] = set()
    for artifact in artifacts:
        if artifact.is_symlink():
            raise ValueError("backup artifact must be a regular file")
        resolved = artifact.resolve(strict=True)
        if not resolved.is_file():
            raise ValueError("backup artifact must be a regular file")
        if resolved.name in seen or len(resolved.name) > 255:
            raise ValueError("backup artifact names must be unique and at most 255 characters")
        seen.add(resolved.name)
        digest = hashlib.sha256()
        size = 0
        with resolved.open("rb") as handle:
            while chunk := handle.read(1024 * 1024):
                size += len(chunk)
                digest.update(chunk)
        if size <= 0:
            raise ValueError("backup artifact must not be empty")
        checksums.append({"name": resolved.name, "bytes": size, "sha256": digest.hexdigest()})
        modified = datetime.fromtimestamp(resolved.stat().st_mtime, UTC)
        oldest = modified if oldest is None or modified < oldest else oldest
    if oldest is None:
        raise ValueError("one to 1000 backup artifacts are required")
    return checksums, oldest


def _timestamp(value: object) -> datetime:
    parsed = datetime.fromisoformat(str(value))
    if parsed.tzinfo is None or parsed.utcoffset() is None:
        raise ValueError("restore proof timestamp must include a timezone")
    return parsed.astimezone(UTC)


def _read_acceptance_proof(proof: dict[str, Any]) -> tuple[dict[str, str], set[str], datetime]:
    isolation = proof.get("isolation")
    restart = proof.get("restart")
    exit_codes = proof.get("restoreExitCodes")
    dumps = proof.get("dumps")
    if (
        proof.get("status") != "pass"
        or not isinstance(isolation, dict)
        or isolation.get("network") != "none"
        or isolation.get("productionVolumesMounted") is not False
        or not isinstance(restart, dict)
        or restart.get("fingerprintUnchanged") is not True
        or proof.get("containerRemoved") is not True
        or not isinstance(exit_codes, dict)
        or not isinstance(dumps, dict)
        or any(exit_codes.get(name) != 0 for name in REQUIRED_DATABASES)
        or any(not isinstance(dumps.get(name), dict) for name in REQUIRED_DATABASES)
    ):
        raise ValueError("restore proof does not record a passing isolated restore")
    hashes = {name: str(dumps[name].get("sha256")) for name in REQUIRED_DATABASES}
    # A dump necessarily existed before the restore that read it began.
    return hashes, set(hashes.values()), _timestamp(proof.get("startedAt"))


def _read_controller_manifest(proof: dict[str, Any]) -> tuple[dict[str, str], set[str], datetime]:
    restore = proof.get("restore")
    databases = proof.get("databases")
    archive = proof.get("configArchive")
    if (
        not isinstance(restore, dict)
        or restore.get("status") != "verified"
        or restore.get("network") != "none"
        or restore.get("productionVolumes") is not False
        or restore.get("productionSecrets") is not False
        or set(restore.get("databases") or ()) != set(REQUIRED_DATABASES)
        or proof.get("configRestoreVerified") is not True
        or not isinstance(databases, dict)
        or any(not isinstance(databases.get(name), dict) for name in REQUIRED_DATABASES)
    ):
        raise ValueError("restore proof does not record a verified isolated restore")
    hashes = {name: str(databases[name].get("sha256")) for name in REQUIRED_DATABASES}
    covered = set(hashes.values())
    if isinstance(archive, dict):
        covered.add(str(archive.get("sha256")))
    epoch = proof.get("createdAtEpoch")
    if not isinstance(epoch, int) or isinstance(epoch, bool):
        raise ValueError("restore proof has no capture time")
    return hashes, covered, datetime.fromtimestamp(epoch, UTC)


def _verified_completed_at(
    proof_path: Path,
    checksums: list[dict[str, object]],
    oldest_artifact: datetime,
    now: datetime,
) -> datetime:
    """Bind a restore proof to these artifacts and return the data's capture time."""
    if proof_path.is_symlink() or not proof_path.is_file():
        raise ValueError("restore proof must be a regular file")
    if proof_path.stat().st_size > MAX_PROOF_BYTES:
        raise ValueError("restore proof is too large")
    proof = json.loads(proof_path.read_text(encoding="utf-8"))
    schema = proof.get("schema") if isinstance(proof, dict) else None
    if schema == ACCEPTANCE_SCHEMA:
        hashes, covered, captured_by = _read_acceptance_proof(proof)
    elif schema == CONTROLLER_MANIFEST_SCHEMA:
        hashes, covered, captured_by = _read_controller_manifest(proof)
    else:
        raise ValueError("restore proof has an unknown schema")

    by_name = {str(item["name"]): str(item["sha256"]) for item in checksums}
    for database, expected in hashes.items():
        if by_name.get(f"{database}.dump") != expected:
            raise ValueError(f"restore proof does not match the {database} dump")
    if any(digest not in covered for digest in by_name.values()):
        raise ValueError("every recorded artifact must be covered by the restore proof")

    completed = min(captured_by, oldest_artifact)
    if completed > now + MAX_FUTURE_SKEW:
        raise ValueError("restore proof is future-dated")
    if now - completed > MAX_VERIFIED_AGE:
        raise ValueError("backup is too old to publish as restore-verified")
    return completed


def _refuse_timestamp_renewal(
    output: Path, checksums: list[dict[str, object]], completed: datetime
) -> None:
    """Fail when publishing would move the clock without a new backup behind it."""
    try:
        previous = json.loads(output.read_text(encoding="utf-8"))
        previous_completed = _timestamp(previous["completedAt"])
        previous_hashes = {str(item["sha256"]) for item in previous.get("artifacts", [])}
    except (OSError, ValueError, KeyError, TypeError, AttributeError):
        return  # Nothing trustworthy to compare; the new proof stands on its own.
    if completed < previous_completed:
        raise ValueError("a newer backup status is already published")
    reused = previous_hashes & {str(item["sha256"]) for item in checksums}
    if completed > previous_completed and reused:
        raise ValueError("refusing to renew the timestamp of an already published backup")


def _write_atomically(
    output: Path, document: dict[str, object], owner: tuple[int, int] | None
) -> None:
    output.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    if owner is None and hasattr(os, "chown"):
        # A root-run publisher must not leave a file control-api cannot read.
        try:
            info = output.stat()
        except OSError:
            pass
        else:
            owner = (info.st_uid, info.st_gid)
    descriptor, name = tempfile.mkstemp(dir=output.parent, prefix=f".{output.name}.")
    temporary = Path(name)
    try:
        with os.fdopen(descriptor, "w", encoding="utf-8") as handle:
            handle.write(json.dumps(document, indent=2, sort_keys=True) + "\n")
            handle.flush()
            os.fsync(handle.fileno())
        os.chmod(temporary, 0o600)
        if owner is not None and hasattr(os, "chown"):
            os.chown(temporary, *owner)
        temporary.replace(output)
    except BaseException:
        temporary.unlink(missing_ok=True)
        raise


def publish(
    output: Path,
    artifacts: list[Path],
    *,
    restore_verified: bool,
    restore_proof: Path | None = None,
    owner: tuple[int, int] | None = None,
    now: datetime | None = None,
) -> dict[str, object]:
    if not artifacts or len(artifacts) > 1000:
        raise ValueError("one to 1000 backup artifacts are required")
    if restore_verified and restore_proof is None:
        raise ValueError("restore verification requires a restore proof")
    if restore_proof is not None and not restore_verified:
        raise ValueError("a restore proof is only meaningful with restore verification")
    current = now or datetime.now(UTC)
    checksums, oldest_artifact = _hash_artifacts(artifacts)
    completed = oldest_artifact
    if restore_proof is not None:
        completed = _verified_completed_at(restore_proof, checksums, oldest_artifact, current)
    _refuse_timestamp_renewal(output, checksums, completed)
    document: dict[str, object] = {
        "schemaVersion": "1",
        "completedAt": completed.isoformat(),
        "restoreVerified": restore_verified,
        "artifactCount": len(checksums),
        "artifacts": checksums,
    }
    _write_atomically(output, document, owner)
    return document


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--artifact", type=Path, action="append", required=True)
    parser.add_argument("--restore-verified", action="store_true")
    parser.add_argument(
        "--restore-proof",
        type=Path,
        help="JSON from a real isolated restore; required with --restore-verified",
    )
    parser.add_argument("--owner-uid", type=int)
    parser.add_argument("--owner-gid", type=int)
    args = parser.parse_args()
    if (args.owner_uid is None) != (args.owner_gid is None):
        parser.error("--owner-uid and --owner-gid must be given together")
    owner = None if args.owner_uid is None else (args.owner_uid, args.owner_gid)
    document = publish(
        args.output,
        args.artifact,
        restore_verified=args.restore_verified,
        restore_proof=args.restore_proof,
        owner=owner,
    )
    print(
        json.dumps(
            {
                "artifactCount": document["artifactCount"],
                "completedAt": document["completedAt"],
                "restoreVerified": document["restoreVerified"],
                "statusFile": str(args.output),
            },
            sort_keys=True,
        )
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
