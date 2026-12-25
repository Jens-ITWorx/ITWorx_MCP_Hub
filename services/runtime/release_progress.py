"""Read-only, secret-free projection of the repository release record."""

from __future__ import annotations

import json
import os
import re
import stat
from collections.abc import Mapping
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

MAX_RECORD_BYTES = 64 * 1024
MAX_EVIDENCE_AGE = timedelta(hours=24)
MAX_FUTURE_SKEW = timedelta(minutes=5)

_REVISION = re.compile(r"^[0-9a-f]{40}$")
_DIGEST = re.compile(r"^sha256:[0-9a-f]{64}$")
_JOB_ID = re.compile(
    r"^(?:[0-9]{1,20}|job-[a-f0-9]{12,64}|"
    r"[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12})$"
)
_PHASES = (
    ("commit", "Source commit"),
    ("ci", "Required CI"),
    ("images", "Image provenance"),
    ("promotion", "Promotion"),
    ("runtime", "Runtime verification"),
)
# Keep this inventory aligned with the fixed production-candidate contract in
# scripts/build_mcp_hub_release_images.py. A partial map is not image provenance
# for a release. The three entries below are fixed external inputs; they need
# immutable digests but do not carry this Hub checkout's source revision.
_EXPECTED_IMAGES = frozenset(
    {
        "connector-appops",
        "connector-gitea",
        "connector-ingestion",
        "connector-knowledge",
        "connector-mobilityops",
        "connector-projectbrain",
        "connector-stitch",
        "connector-devrunbook",
        "connector-unraid",
        "contextforge",
        "control-api",
        "dataplane-router",
        "docker-read-broker",
        "ingestion-clamd",
        "postgres",
        "redis",
        "web",
        "worker",
    }
)
_EXTERNAL_IMAGES = frozenset({"ingestion-clamd", "postgres", "redis"})
_HUB_BUILT_IMAGES = _EXPECTED_IMAGES - _EXTERNAL_IMAGES
_OBSERVATION_PHASES = {"ci": "CI", "promotion": "PROMOTION", "runtime": "RUNTIME"}
_EXPECTED_OWNER = {"ci": "CI", "promotion": "RELEASE", "runtime": "RUNTIME"}
_BLOCKERS = {
    "NONE",
    "CI_PENDING",
    "CI_RUNNING",
    "CI_FAILED",
    "PROMOTION_PENDING",
    "PROMOTION_RUNNING",
    "PROMOTION_FAILED",
    "RUNTIME_PENDING",
    "RUNTIME_RUNNING",
    "RUNTIME_FAILED",
    "SOURCE_MISMATCH",
    "EVIDENCE_STALE",
    "EVIDENCE_INVALID",
    "EVIDENCE_UNAVAILABLE",
    "IMAGE_SOURCE_MISMATCH",
    "IMAGE_PROVENANCE_UNAVAILABLE",
    "DEPLOYED_REVISION_CONFLICT",
    "DEPLOYED_REVISION_MISMATCH",
    "DEPLOYED_REVISION_UNAVAILABLE",
    "RUNTIME_HEALTH_UNVERIFIED",
}
_OWNERS = {"NONE", "CI", "RELEASE", "RUNTIME", "OPERATOR"}
_NEXT_ACTIONS = {
    "NONE",
    "RECORD_SOURCE_COMMIT",
    "RECORD_CI_RESULT",
    "WAIT_FOR_CI",
    "INVESTIGATE_CI",
    "VERIFY_IMAGE_PROVENANCE",
    "RECORD_PROMOTION_RESULT",
    "WAIT_FOR_PROMOTION",
    "INVESTIGATE_PROMOTION",
    "VERIFY_RUNTIME",
    "WAIT_FOR_RUNTIME",
    "INVESTIGATE_RUNTIME",
    "RENDER_FRESH_RECORD",
}


def _revision(value: object) -> str | None:
    return value if isinstance(value, str) and _REVISION.fullmatch(value) else None


def _timestamp(value: object) -> datetime | None:
    if not isinstance(value, str):
        return None
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None
    if parsed.tzinfo is None or parsed.utcoffset() is None:
        return None
    return parsed.astimezone(UTC)


def _fresh(timestamp: datetime, now: datetime) -> bool:
    age = now - timestamp
    return -MAX_FUTURE_SKEW <= age <= MAX_EVIDENCE_AGE


def _now_utc(value: datetime | None) -> datetime | None:
    if value is None:
        return datetime.now(UTC)
    if value.tzinfo is None or value.utcoffset() is None:
        return None
    return value.astimezone(UTC)


def _read_record(path: str | Path) -> dict[str, Any] | None:
    descriptor: int | None = None
    try:
        record_path = Path(path)
        before = record_path.lstat()
        if not stat.S_ISREG(before.st_mode) or stat.S_ISLNK(before.st_mode):
            return None
        if before.st_size > MAX_RECORD_BYTES:
            return None

        flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_BINARY", 0)
        descriptor = os.open(record_path, flags)
        opened = os.fstat(descriptor)
        if (
            not stat.S_ISREG(opened.st_mode)
            or opened.st_size > MAX_RECORD_BYTES
            or (before.st_dev, before.st_ino) != (opened.st_dev, opened.st_ino)
        ):
            return None

        raw = bytearray()
        while len(raw) <= MAX_RECORD_BYTES:
            chunk = os.read(descriptor, min(8192, MAX_RECORD_BYTES + 1 - len(raw)))
            if not chunk:
                break
            raw.extend(chunk)
        if len(raw) > MAX_RECORD_BYTES:
            return None
        value = json.loads(raw.decode("utf-8"))
        if not isinstance(value, dict) or value.get("schemaVersion") != "1.0":
            return None
        return value
    except (OSError, UnicodeDecodeError, json.JSONDecodeError, TypeError, ValueError):
        return None
    finally:
        if descriptor is not None:
            os.close(descriptor)


def _deployed_revision(value: object) -> tuple[str | None, str | None]:
    if not isinstance(value, Mapping) or not value:
        return None, None
    revisions = list(value.values())
    if any(_revision(item) is None for item in revisions):
        return None, None
    distinct = set(revisions)
    if len(distinct) != 1:
        return None, "DEPLOYED_REVISION_CONFLICT"
    return next(iter(distinct)), None


def _images_state(record: Mapping[str, Any], source: str | None) -> tuple[str, str]:
    if source is None:
        return "unknown", "IMAGE_PROVENANCE_UNAVAILABLE"
    build_revision = _revision(record.get("imageBuildRevision"))
    if build_revision is not None and build_revision != source:
        return "failed", "IMAGE_SOURCE_MISMATCH"
    images = record.get("images")
    if not isinstance(images, Mapping):
        return "unknown", "IMAGE_PROVENANCE_UNAVAILABLE"
    inventory_complete = set(images) == _EXPECTED_IMAGES
    evidence_complete = True
    for name, image in images.items():
        if name not in _EXPECTED_IMAGES:
            continue
        if not isinstance(image, Mapping):
            evidence_complete = False
            continue
        raw_revision = image.get("revision")
        image_revision = _revision(raw_revision)
        digest = image.get("digest")
        if raw_revision is not None and image_revision is None:
            evidence_complete = False
        if name in _HUB_BUILT_IMAGES and image_revision is not None and image_revision != source:
            return "failed", "IMAGE_SOURCE_MISMATCH"
        if (
            name in _HUB_BUILT_IMAGES
            and image_revision != source
            or not isinstance(digest, str)
            or not _DIGEST.fullmatch(digest)
        ):
            evidence_complete = False
    if not inventory_complete:
        return "unknown", "IMAGE_INVENTORY_INCOMPLETE"
    if not evidence_complete or build_revision != source:
        return "unknown", "IMAGE_PROVENANCE_UNAVAILABLE"
    return "passed", "IMAGE_PROVENANCE_VERIFIED"


def _observation(
    phase: str,
    raw: object,
    source: str | None,
    now: datetime,
    *,
    record_fresh: bool,
) -> tuple[dict[str, Any], str]:
    upper = _OBSERVATION_PHASES[phase]
    missing = {
        "state": "unknown",
        "detail": f"{upper}_EVIDENCE_UNAVAILABLE",
        "observed_at": None,
        "job_id": None,
        "owner": "NONE",
        "blocker": "EVIDENCE_UNAVAILABLE",
    }
    if not isinstance(raw, Mapping):
        return missing, f"RECORD_{upper}_RESULT"

    required = {"state", "observedAt", "sourceRevision", "jobId", "blocker", "owner", "nextAction"}
    if set(raw) != required:
        return {
            **missing,
            "detail": "EVIDENCE_INVALID",
            "blocker": "EVIDENCE_INVALID",
        }, "RENDER_FRESH_RECORD"

    state = raw.get("state")
    observed_at = _timestamp(raw.get("observedAt"))
    observed_source = _revision(raw.get("sourceRevision"))
    job_id = raw.get("jobId")
    blocker = raw.get("blocker")
    owner = raw.get("owner")
    next_action = raw.get("nextAction")
    if (
        not isinstance(state, str)
        or state not in {"pending", "running", "passed", "failed", "unknown"}
        or observed_at is None
        or observed_source is None
        or (job_id is not None and (not isinstance(job_id, str) or not _JOB_ID.fullmatch(job_id)))
        or not isinstance(blocker, str)
        or blocker not in _BLOCKERS
        or not isinstance(owner, str)
        or owner not in _OWNERS
        or not isinstance(next_action, str)
        or next_action not in _NEXT_ACTIONS
    ):
        return (
            {
                **missing,
                "detail": "EVIDENCE_INVALID",
                "blocker": "EVIDENCE_INVALID",
            },
            "RENDER_FRESH_RECORD",
        )

    # A job identifier from a different source is never surfaced as a resume hint.
    if source is None or observed_source != source:
        return (
            {
                "state": "failed",
                "detail": "OBSERVATION_SOURCE_MISMATCH",
                "observed_at": observed_at.isoformat(),
                "job_id": None,
                "owner": "OPERATOR",
                "blocker": "SOURCE_MISMATCH",
            },
            f"INVESTIGATE_{upper}",
        )

    if not record_fresh or not _fresh(observed_at, now):
        return (
            {
                "state": "unknown",
                "detail": "EVIDENCE_STALE",
                "observed_at": observed_at.isoformat(),
                "job_id": job_id,
                "owner": "OPERATOR",
                "blocker": "EVIDENCE_STALE",
            },
            "RENDER_FRESH_RECORD",
        )

    expected_owner = _EXPECTED_OWNER[phase]
    expected_blocker = {
        "pending": f"{upper}_PENDING",
        "running": f"{upper}_RUNNING",
        "passed": "NONE",
        "failed": f"{upper}_FAILED",
    }
    expected_action = {
        "pending": f"RECORD_{upper}_RESULT",
        "running": f"WAIT_FOR_{upper}",
        "passed": "NONE",
        "failed": f"INVESTIGATE_{upper}",
    }
    if state == "unknown":
        consistent = (
            blocker in {"EVIDENCE_STALE", "EVIDENCE_INVALID", "EVIDENCE_UNAVAILABLE"}
            and owner in {"NONE", "OPERATOR"}
            and next_action == "RENDER_FRESH_RECORD"
        )
    else:
        allowed_owners = {
            "pending": {expected_owner},
            "running": {expected_owner},
            "passed": {expected_owner, "NONE"},
            "failed": {expected_owner, "OPERATOR"},
        }
        allowed_blockers = {expected_blocker[state]}
        if state == "failed":
            allowed_blockers.add("SOURCE_MISMATCH")
        allowed_actions = {expected_action[state]}
        if state == "failed":
            allowed_actions.add("RENDER_FRESH_RECORD")
        consistent = (
            blocker in allowed_blockers
            and owner in allowed_owners[state]
            and next_action in allowed_actions
            and (state != "running" or job_id is not None)
        )
    if not consistent:
        return (
            {
                "state": "unknown",
                "detail": "EVIDENCE_INVALID",
                "observed_at": observed_at.isoformat(),
                "job_id": None,
                "owner": "NONE",
                "blocker": "EVIDENCE_INVALID",
            },
            "RENDER_FRESH_RECORD",
        )

    detail = "EVIDENCE_STALE" if state == "unknown" else f"{upper}_{state.upper()}"
    if state == "failed" and blocker == "SOURCE_MISMATCH":
        detail = "OBSERVATION_SOURCE_MISMATCH"
    action = str(next_action)
    return (
        {
            "state": state,
            "detail": detail,
            "observed_at": observed_at.isoformat(),
            "job_id": job_id,
            "owner": owner,
            "blocker": blocker,
        },
        action,
    )


def release_progress(path: str | Path, *, now: datetime | None = None) -> dict[str, Any]:
    """Return a bounded safe projection of one existing release record.

    The response omits free-form notes, logs, unknown keys, and raw errors. A
    release record's source, images, and deployment are independent evidence;
    CI, promotion, and runtime health require source-bound observations.
    """

    current = _now_utc(now)
    if current is None:
        current = datetime.now(UTC)
        return _empty_snapshot(current, detail="EVIDENCE_INVALID")

    record = _read_record(path)
    if record is None:
        return _empty_snapshot(current, detail="RELEASE_RECORD_UNAVAILABLE")

    source = _revision(record.get("releaseSourceCommit"))
    deployed, deployed_error = _deployed_revision(record.get("deployedRevision"))
    generated_at = _timestamp(record.get("generatedAt"))
    if generated_at is None or not _fresh(generated_at, current):
        phase_values = [
            _phase(
                phase_id,
                "unknown",
                "EVIDENCE_STALE",
                generated_at.isoformat() if generated_at else None,
                None,
                owner="NONE",
                blocker="EVIDENCE_STALE",
            )
            for phase_id, _label in _PHASES
        ]
        return {
            "generatedAt": current.isoformat(),
            "sourceRevision": source,
            "deployedRevision": deployed,
            "status": "unknown",
            "phases": phase_values,
            "nextAction": "RENDER_FRESH_RECORD",
        }
    record_fresh = True

    commit_state, commit_detail = (
        ("passed", "SOURCE_REVISION_RECORDED")
        if source is not None
        else ("unknown", "SOURCE_REVISION_UNAVAILABLE")
    )
    commit = _phase(
        "commit",
        commit_state,
        commit_detail,
        generated_at.isoformat(),
        None,
        owner="NONE",
        blocker="NONE" if source is not None else "EVIDENCE_INVALID",
    )
    ci, ci_action = _observation(
        "ci",
        _phase_observation(record, "ci"),
        source,
        current,
        record_fresh=record_fresh,
    )
    image_state, image_detail = _images_state(record, source)
    images = _phase(
        "images",
        image_state,
        image_detail,
        generated_at.isoformat(),
        None,
        owner="NONE",
        blocker="NONE" if image_state == "passed" else image_detail,
    )
    promotion, promotion_action = _observation(
        "promotion",
        _phase_observation(record, "promotion"),
        source,
        current,
        record_fresh=record_fresh,
    )

    runtime_observation = _phase_observation(record, "runtime")
    runtime, runtime_action = _observation(
        "runtime", runtime_observation, source, current, record_fresh=record_fresh
    )
    if deployed_error is not None:
        runtime = {
            "state": "failed",
            "detail": deployed_error,
            "observed_at": generated_at.isoformat(),
            "job_id": None,
            "owner": "OPERATOR",
            "blocker": deployed_error,
        }
        runtime_action = "INVESTIGATE_RUNTIME"
    elif deployed is None:
        runtime = {
            "state": "unknown",
            "detail": "DEPLOYED_REVISION_UNAVAILABLE",
            "observed_at": generated_at.isoformat(),
            "job_id": runtime.get("job_id"),
            "owner": "NONE",
            "blocker": "DEPLOYED_REVISION_UNAVAILABLE",
        }
        runtime_action = "VERIFY_RUNTIME"
    elif source is not None and deployed != source:
        runtime = {
            "state": "failed",
            "detail": "DEPLOYED_REVISION_MISMATCH",
            "observed_at": generated_at.isoformat(),
            "job_id": runtime.get("job_id"),
            "owner": "OPERATOR",
            "blocker": "DEPLOYED_REVISION_MISMATCH",
        }
        runtime_action = "INVESTIGATE_RUNTIME"
    elif runtime_observation is None:
        runtime = {
            "state": "unknown",
            "detail": "DEPLOYED_REVISION_RECORDED_HEALTH_UNVERIFIED",
            "observed_at": generated_at.isoformat(),
            "job_id": None,
            "owner": "NONE",
            "blocker": "RUNTIME_HEALTH_UNVERIFIED",
        }
        runtime_action = "VERIFY_RUNTIME"

    phases = [
        commit,
        _phase("ci", **ci),
        images,
        _phase("promotion", **promotion),
        _phase("runtime", **runtime),
    ]
    states = [str(item["state"]) for item in phases]
    if "failed" in states:
        status_value = "degraded"
    elif (
        all(state == "passed" for state in states)
        and source is not None
        and deployed is not None
        and source == deployed
    ):
        status_value = "healthy"
    else:
        status_value = "unknown"

    next_action = "NONE"
    actions = (
        "RECORD_SOURCE_COMMIT",
        ci_action,
        "VERIFY_IMAGE_PROVENANCE",
        promotion_action,
        runtime_action,
    )
    for phase, action in zip(phases, actions, strict=True):
        if phase["state"] != "passed":
            next_action = action if action in _NEXT_ACTIONS else "RENDER_FRESH_RECORD"
            break

    return {
        "generatedAt": current.isoformat(),
        "sourceRevision": source,
        "deployedRevision": deployed,
        "status": status_value,
        "phases": phases,
        "nextAction": next_action,
    }


def _phase_observation(record: Mapping[str, Any], phase: str) -> object:
    value = record.get("phaseObservations")
    if value is None:
        return None
    if not isinstance(value, Mapping) or not set(value) <= set(_OBSERVATION_PHASES):
        return {"invalid": True}
    return value.get(phase)


def _phase(
    phase_id: str,
    state: str,
    detail: str,
    observed_at: str | None,
    job_id: str | None,
    owner: str,
    blocker: str,
) -> dict[str, Any]:
    label = dict(_PHASES)[phase_id]
    return {
        "id": phase_id,
        "label": label,
        "state": state,
        "detail": detail,
        "observedAt": observed_at,
        "jobId": job_id,
        "owner": owner,
        "blocker": blocker,
    }


def _empty_snapshot(now: datetime, *, detail: str) -> dict[str, Any]:
    return {
        "generatedAt": now.isoformat(),
        "sourceRevision": None,
        "deployedRevision": None,
        "status": "unknown",
        "phases": [
            _phase(
                phase_id,
                "unknown",
                detail,
                None,
                None,
                owner="NONE",
                blocker=(
                    "EVIDENCE_INVALID" if detail == "EVIDENCE_INVALID" else "EVIDENCE_UNAVAILABLE"
                ),
            )
            for phase_id, _label in _PHASES
        ],
        "nextAction": "RENDER_FRESH_RECORD",
    }
