"""Closed v2 controller artifact contract; no CI identity or admission authority."""

from __future__ import annotations

import hashlib
import importlib
import json
import re
import shutil
import tempfile
import uuid
from collections.abc import Mapping
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

legacy = importlib.import_module(
    "scripts.package_mcp_hub_release_artifact"
    if __package__
    else "package_mcp_hub_release_artifact"
)
producer = importlib.import_module(
    "scripts.build_mcp_hub_release_images" if __package__ else "build_mcp_hub_release_images"
)
ArtifactRejected = legacy.ArtifactRejected
SCHEMA = "itworx.mcp-hub-controller-image-artifact/v2"
CONTEXT_SCHEMA = "itworx.mcp-hub-controller-build-context/v2"
CONTEXT_FIELDS = frozenset(
    {
        "schema",
        "producerKind",
        "phase",
        "buildId",
        "repository",
        "sourceRevision",
        "sourceTree",
        "builtAt",
        "sourceDateEpoch",
        "controllerArtifactSha256",
        "expectedEngineId",
    }
)
PHASE_SERVICES = {
    "core": legacy.SERVICES,
    "rombuilder": legacy.ROMBUILDER_SERVICES,
    "security-bases": producer.SECURITY_BASE_SERVICES,
}


def canonical_build_id(value: object) -> str:
    if not isinstance(value, str):
        raise ArtifactRejected("Controller build ID must be a canonical UUID4")
    try:
        parsed = uuid.UUID(value)
    except ValueError:
        raise ArtifactRejected("Controller build ID must be a canonical UUID4") from None
    if parsed.version != 4 or str(parsed) != value:
        raise ArtifactRejected("Controller build ID must be a canonical UUID4")
    return value


def _timestamp(value: object, *, now: datetime, maximum: timedelta = timedelta(hours=24)) -> str:
    if (
        not isinstance(value, str)
        or re.fullmatch(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z", value) is None
    ):
        raise ArtifactRejected("Controller evidence timestamp must be canonical UTC milliseconds")
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        raise ArtifactRejected("Controller evidence timestamp is invalid") from None
    if not timedelta(seconds=-300) <= now - parsed <= maximum:
        raise ArtifactRejected("Controller evidence timestamp is stale or future-dated")
    return value


def validate_context(raw: bytes, *, now: datetime | None = None) -> dict[str, Any]:
    if not isinstance(raw, bytes) or not 0 < len(raw) <= 16 * 1024:
        raise ArtifactRejected("Controller context is not bounded JSON")
    try:
        context = json.loads(raw, object_pairs_hook=legacy._unique_pairs)
    except (ValueError, UnicodeDecodeError):
        raise ArtifactRejected("Controller context is invalid or duplicate-key JSON") from None
    if not isinstance(context, dict) or set(context) != CONTEXT_FIELDS:
        raise ArtifactRejected("Controller context differs from its closed contract")
    if (
        context["schema"] != CONTEXT_SCHEMA
        or context["producerKind"] != "deployment-controller"
        or context["repository"] != legacy.REPOSITORY
        or not isinstance(context["phase"], str)
        or context["phase"] not in PHASE_SERVICES
    ):
        raise ArtifactRejected("Controller context has an unsupported producer or phase")
    canonical_build_id(context["buildId"])
    for key, pattern in (
        ("sourceRevision", r"[0-9a-f]{40}"),
        ("sourceTree", r"[0-9a-f]{40}"),
        ("controllerArtifactSha256", r"[0-9a-f]{64}"),
        ("sourceDateEpoch", r"[1-9][0-9]{0,11}"),
        ("expectedEngineId", r"[A-Za-z0-9:_-]{16,128}"),
    ):
        if not isinstance(context[key], str) or re.fullmatch(pattern, context[key]) is None:
            raise ArtifactRejected("Controller context contains an invalid fixed identity")
    clock = now or datetime.now(UTC)
    _timestamp(context["builtAt"], now=clock)
    if int(context["sourceDateEpoch"]) > int(clock.timestamp()) + 300:
        raise ArtifactRejected("Controller source epoch is future-dated")
    return context


def build_metadata(context: Mapping[str, Any]) -> dict[str, str]:
    return {
        "id": context["sourceRevision"][:12],
        "repository": legacy.REPOSITORY,
        "revision": context["sourceRevision"],
        "tree": context["sourceTree"],
        "treeDigest": hashlib.sha256(f"git-tree:{context['sourceTree']}".encode()).hexdigest(),
        "builtAt": context["builtAt"],
    }


def controller_tag(service: str, revision: str, build_id: str) -> str:
    canonical_build_id(build_id)
    if (
        service
        not in ("connector-ingestion", "connector-rombuilder", "postgres", "ingestion-clamd")
        or re.fullmatch(r"[0-9a-f]{40}", revision) is None
    ):
        raise ArtifactRejected("Controller publication identity is unsupported")
    return f"{producer.IMAGE_PREFIX}/{service}:{revision}-controller-build-{build_id}"


def validate_images(context: Mapping[str, Any], images: object) -> dict[str, dict[str, str]]:
    services = PHASE_SERVICES[context["phase"]]
    if not isinstance(images, Mapping) or set(images) != set(services):
        raise ArtifactRejected("Controller image inventory differs from its exact phase")
    result: dict[str, dict[str, str]] = {}
    for service in services:
        row = images[service]
        if (
            not isinstance(row, Mapping)
            or set(row) != legacy.IMAGE_FIELDS
            or any(not isinstance(value, str) for value in row.values())
            or re.fullmatch(r"sha256:[0-9a-f]{64}", row["imageId"]) is None
        ):
            raise ArtifactRejected("Controller image identity has an invalid shape")
        reference, archive = row["imageRef"], row["archiveRef"]
        if context["phase"] == "core" and service in producer.LOCAL_BUILD_SERVICES:
            expected = f"{producer.IMAGE_REPOSITORIES[service]}:{context['sourceRevision']}"
            valid = reference == archive == expected
        elif context["phase"] == "core" and service == "contextforge":
            valid = (
                reference
                == archive
                == f"itworx-mcp-hub/contextforge-schema:{context['sourceRevision']}"
            )
        elif context["phase"] == "core" and service in producer.EXTERNAL_IMAGES:
            valid = (reference, archive) == producer.EXTERNAL_IMAGES[service]
        else:
            expected = controller_tag(service, context["sourceRevision"], context["buildId"])
            valid = (
                archive == expected
                and re.fullmatch(re.escape(expected) + r"@sha256:[0-9a-f]{64}", reference)
                is not None
            )
        if not valid:
            raise ArtifactRejected(
                "Controller image reference is outside its fixed source and registry"
            )
        result[service] = dict(row)
    return result


def report_names(phase: str) -> frozenset[str]:
    return frozenset(
        {"trivy-db-metadata.json"}
        | {
            f"{kind}-{service}.json"
            for service in PHASE_SERVICES[phase]
            for kind in ("vulnerability", "secret")
        }
    )


def validate_report(
    name: str, data: bytes, images: Mapping[str, Mapping[str, str]], *, now: datetime | None = None
) -> None:
    clock = now or datetime.now(UTC)
    legacy._validate_report_binding(name, data, images)
    value = json.loads(data, object_pairs_hook=legacy._unique_pairs)
    if name == "trivy-db-metadata.json":
        for field in ("UpdatedAt", "DownloadedAt"):
            try:
                stamp = datetime.fromisoformat(str(value[field]).replace("Z", "+00:00"))
            except ValueError:
                raise ArtifactRejected("Controller database timestamp is invalid") from None
            if stamp.tzinfo is None or not timedelta(seconds=-300) <= clock - stamp <= timedelta(
                hours=24
            ):
                raise ArtifactRejected("Controller database is stale or future-dated")
        if "Version" in value and (type(value["Version"]) is not int or value["Version"] != 2):
            raise ArtifactRejected("Controller database schema is unsupported")
    elif name.startswith("secret-"):
        if value.get("TrivyVersion") != producer.TRIVY_VERSION:
            raise ArtifactRejected("Controller secret report scanner version is invalid")
        _timestamp(value.get("CreatedAt"), now=clock)
    else:
        service = name.removeprefix("vulnerability-").removesuffix(".json")
        try:
            producer._validate_vulnerability(value, images[service]["imageId"], service=service)
        except producer.BuildRejected:
            raise ArtifactRejected(
                "Controller vulnerability evidence failed its image or security gate"
            ) from None
        # No acceptance path exists in this producer, including unfixed high findings.
        if any(
            finding.get("Severity") in {"CRITICAL", "HIGH"}
            for row in value["Results"]
            for finding in row.get("Vulnerabilities", [])
        ):
            raise ArtifactRejected("Controller image contains a high or critical vulnerability")


def package_controller_artifact(
    *,
    output_dir: Path,
    context: Mapping[str, Any],
    images: Mapping[str, Mapping[str, str]],
    image_tar_path: Path,
    report_dir: Path,
) -> dict[str, Any]:
    context = validate_context(json.dumps(dict(context)).encode())
    inventory = validate_images(context, images)
    names = report_names(context["phase"])
    if (
        output_dir.exists()
        or output_dir.is_symlink()
        or not output_dir.parent.is_dir()
        or output_dir.parent.is_symlink()
    ):
        raise ArtifactRejected(
            "Controller output must be a new directory below its existing parent"
        )
    if (
        report_dir.is_symlink()
        or not report_dir.is_dir()
        or {p.name for p in report_dir.iterdir()} != names
    ):
        raise ArtifactRejected("Controller reports differ from the exact phase inventory")
    stage = Path(tempfile.mkdtemp(prefix=".controller-artifact-", dir=output_dir.parent))
    try:
        reports = {}
        for name in sorted(names):
            data = legacy._read_report(report_dir / name)
            validate_report(name, data, inventory)
            legacy._write_new(stage / name, data)
            reports[name] = {"sha256": hashlib.sha256(data).hexdigest(), "bytes": len(data)}
        size, digest = legacy._copy_tar(image_tar_path, stage / "images.tar")
        manifest = {
            key: context[key]
            for key in (
                "producerKind",
                "buildId",
                "controllerArtifactSha256",
                "phase",
                "repository",
                "sourceRevision",
                "sourceTree",
                "builtAt",
                "sourceDateEpoch",
            )
        }
        manifest.update(
            schema=SCHEMA,
            build=build_metadata(context),
            dockerTarBytes=size,
            dockerTarSha256=digest,
            images=inventory,
            reports=reports,
        )
        legacy._write_new(
            stage / "manifest.json",
            (json.dumps(manifest, sort_keys=True, separators=(",", ":")) + "\n").encode(),
        )
        legacy._rename_noreplace(stage, output_dir)
        return manifest
    finally:
        if stage.exists():
            shutil.rmtree(stage)
