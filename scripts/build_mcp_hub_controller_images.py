#!/usr/bin/env python3
"""Build one root-owned controller candidate; never deploy, admit, or approve it."""

from __future__ import annotations

import argparse
import errno
import hashlib
import importlib
import json
import os
import platform
import re
import stat
import subprocess
import sys
from collections.abc import Mapping
from pathlib import Path
from typing import Any, NoReturn, cast

sys.dont_write_bytecode = True
producer = importlib.import_module(
    "scripts.build_mcp_hub_release_images" if __package__ else "build_mcp_hub_release_images"
)
contract = importlib.import_module(
    "scripts.package_mcp_hub_controller_artifact"
    if __package__
    else "package_mcp_hub_controller_artifact"
)
SOURCE_PARENT = Path("/controller-hub-releases/releases")
WORK_ROOT = Path("/mnt/cache/appdata/gitea-deploy-runners/state/mcp-hub-controller-builds")
BULK_WORK_ROOT = Path("/hub-controller-build-cache")
WORKSPACE_SCHEMA = "itworx.mcp-hub-controller-workspace/v1"
DOCKER_HOST = "unix:///var/run/docker.sock"
BUILDX_VERSION = "github.com/docker/buildx 0.36.1-1 1d8dde89b8aba914e05e45366770736fea1fd690"
# A module-local syscall port allows bounded non-POSIX tests without changing os
# globally. Production always uses the real OS; no caller can supply this port.
_buildx_os: Any = os
_credential_os: Any = os


class _ClosedParser(argparse.ArgumentParser):
    def error(self, message: str) -> NoReturn:
        # argparse's default includes unknown caller arguments in stderr.
        self.exit(2, "controller_arguments_invalid\n")


# Closed producer stages; the last one entered names where a rejection happened.
PRODUCER_STAGES = (
    "admission",
    "source_validation",
    "toolchain",
    "compose_render",
    "local_build",
    "image_verify",
    "connector_publish",
    "render_model",
    "image_inventory",
    "archive_export",
    "scan_gate",
    "publish",
)
_current_stage = "admission"


def _enter(stage: str) -> None:
    global _current_stage
    if stage not in PRODUCER_STAGES:
        _reject("Controller producer stage is not in its closed set")
    _current_stage = stage


def _reject(message: str) -> NoReturn:
    raise contract.ArtifactRejected(message)


def validate_file_identity(info: os.stat_result, *, directory: bool) -> None:
    kind = stat.S_ISDIR if directory else stat.S_ISREG
    if (
        not kind(info.st_mode)
        or info.st_uid != 0
        or stat.S_IMODE(info.st_mode) != (0o700 if directory else 0o600)
    ):
        _reject("Controller input must be private and root-owned")
    if not directory and (info.st_nlink != 1 or not 0 < info.st_size <= 16 * 1024):
        _reject("Controller input must be a bounded single-link regular file")


def _private_path(path: Path, *, directory: bool) -> None:
    try:
        validate_file_identity(path.lstat(), directory=directory)
        if path.resolve(strict=True) != path.absolute():
            _reject("Controller input path is not canonical")
        list_attributes = getattr(os, "listxattr", None)
        if not callable(list_attributes):
            _reject("Controller access policy inspection is unavailable")
        if any(
            name in {"system.posix_acl_access", "system.posix_acl_default"}
            for name in list_attributes(path, follow_symlinks=False)
        ):
            _reject("Controller input must not have an extended access policy")
    except (OSError, AttributeError):
        _reject("Controller input ownership or access policy cannot be verified")


def _read_private_json(path: Path) -> bytes:
    _private_path(path, directory=False)
    descriptor, before = contract.legacy._safe_regular_open(path, maximum=16 * 1024)
    try:
        with os.fdopen(descriptor, "rb") as stream:
            validate_file_identity(os.fstat(stream.fileno()), directory=False)
            data = stream.read(16 * 1024 + 1)
            after = os.fstat(stream.fileno())
        if (before.st_size, before.st_mtime_ns, before.st_ino) != (
            after.st_size,
            after.st_mtime_ns,
            after.st_ino,
        ) or len(data) != before.st_size:
            _reject("Controller private input changed while reading")
    except OSError:
        _reject("Controller private input could not be read")
    _private_path(path, directory=False)
    return data


def fixed_paths(root: Path, build_id: str) -> tuple[str, Path]:
    contract.canonical_build_id(build_id)
    revision = root.name
    if root.parent != SOURCE_PARENT or re.fullmatch(r"[0-9a-f]{40}", revision) is None:
        _reject("Controller producer must run from its exact protected source root")
    return revision, WORK_ROOT / revision / build_id


def _bulk_workspace(work: Path) -> Path:
    """Resolve only the Root-created cache attempt; metadata stays in state."""
    try:
        relative = work.relative_to(WORK_ROOT)
    except ValueError:
        _reject("Controller metadata workspace is outside its fixed root")
    if len(relative.parts) != 2 or re.fullmatch(r"[0-9a-f]{40}", relative.parts[0]) is None:
        _reject("Controller metadata workspace identity is invalid")
    revision, build_id = relative.parts
    contract.canonical_build_id(build_id)
    for directory in (WORK_ROOT, work.parent, work):
        _private_path(directory, directory=True)
    expected = {
        "schema": WORKSPACE_SCHEMA,
        "revision": revision,
        "buildId": build_id,
    }
    marker = _read_private_json(work / "workspace.json")
    canonical = (json.dumps(expected, sort_keys=True, separators=(",", ":")) + "\n").encode()
    if marker != canonical:
        _reject("Controller cache workspace marker is invalid")
    bulk = BULK_WORK_ROOT / revision / build_id
    for directory in (BULK_WORK_ROOT, bulk.parent, bulk):
        _private_path(directory, directory=True)
        if directory.lstat().st_gid != 0:
            _reject("Controller cache workspace group is invalid")
    return bulk


def _buildx_directory_identity(path: Path, descriptor: int | None = None) -> tuple[int, int]:
    info = _buildx_os.lstat(path)
    validate_file_identity(info, directory=True)
    identity = (info.st_dev, info.st_ino)
    if path.resolve(strict=True) != path.absolute():
        _reject("Controller buildx directory is not canonical")
    targets: list[Path | int] = [path] if descriptor is None else [path, descriptor]
    for target in targets:
        attributes = (
            _buildx_os.listxattr(target)
            if isinstance(target, int)
            else _buildx_os.listxattr(target, follow_symlinks=False)
        )
        if {"system.posix_acl_access", "system.posix_acl_default"}.intersection(attributes):
            _reject("Controller buildx directory has an extended access policy")
    snapshots = [_buildx_os.lstat(path)]
    if descriptor is not None:
        snapshots.append(_buildx_os.fstat(descriptor))
    for current in snapshots:
        validate_file_identity(current, directory=True)
        if (current.st_dev, current.st_ino) != identity:
            _reject("Controller buildx directory identity changed")
    return identity


def _create_buildx_workspace(work: Path) -> Path:
    """Create exactly one fresh child through a validated parent directory FD.

    Never repair or reuse an existing child. On any race/failure the attempt is
    terminal; leave its private artifacts for managed cleanup, not path deletion.
    """
    parent_fd: int | None = None
    child_fd: int | None = None
    try:
        nofollow = getattr(_buildx_os, "O_NOFOLLOW", None)
        directory = getattr(_buildx_os, "O_DIRECTORY", None)
        if (
            type(nofollow) is not int
            or nofollow <= 0
            or type(directory) is not int
            or directory <= 0
            or not callable(getattr(_buildx_os, "listxattr", None))
        ):
            _reject("Controller buildx workspace requires safe directory inspection")
        flags = _buildx_os.O_RDONLY | nofollow | directory
        parent_identity = _buildx_directory_identity(work)
        parent_fd = _buildx_os.open(work, flags)
        if _buildx_directory_identity(work, parent_fd) != parent_identity:
            _reject("Controller buildx parent identity changed")
        _buildx_os.mkdir("buildx", 0o700, dir_fd=parent_fd)
        if _buildx_directory_identity(work, parent_fd) != parent_identity:
            _reject("Controller buildx parent identity changed")
        child_fd = _buildx_os.open("buildx", flags, dir_fd=parent_fd)
        child = work / "buildx"
        child_identity = _buildx_directory_identity(child, child_fd)
        relative = _buildx_os.stat("buildx", dir_fd=parent_fd, follow_symlinks=False)
        validate_file_identity(relative, directory=True)
        if (
            (relative.st_dev, relative.st_ino) != child_identity
            or _buildx_directory_identity(work, parent_fd) != parent_identity
            or _buildx_directory_identity(child, child_fd) != child_identity
        ):
            _reject("Controller buildx workspace changed during creation")
        return child
    except (OSError, AttributeError, NotImplementedError, TypeError, ValueError):
        _reject("Controller buildx workspace could not be created safely")
    finally:
        # Attempt both closes even if one descriptor reports a close error.
        close_failed = False
        for descriptor in (child_fd, parent_fd):
            if descriptor is not None:
                try:
                    _buildx_os.close(descriptor)
                except OSError:
                    close_failed = True
        if close_failed:
            _reject("Controller buildx workspace descriptors could not be closed")


def _credential_metadata(info: os.stat_result) -> tuple[int, ...]:
    return (
        info.st_dev,
        info.st_ino,
        info.st_mode,
        info.st_uid,
        info.st_gid,
        info.st_nlink,
        info.st_size,
        info.st_mtime_ns,
        info.st_ctime_ns,
    )


def _credential_acl(descriptor: int) -> None:
    if {"system.posix_acl_access", "system.posix_acl_default"}.intersection(
        _credential_os.listxattr(descriptor)
    ):
        _reject("Controller Docker credential access policy is unsafe")


def _docker_credential_document(config: Path) -> bytes:
    """Fence fixed native Docker leaves; read only config.json, never seed contents."""
    parent_fd: int | None = None
    leaves: dict[str, tuple[int, tuple[int, ...]]] = {}
    try:
        nofollow = getattr(_credential_os, "O_NOFOLLOW", None)
        directory = getattr(_credential_os, "O_DIRECTORY", None)
        nonblock = getattr(_credential_os, "O_NONBLOCK", None)
        if any(
            type(flag) is not int or flag <= 0 for flag in (nofollow, directory, nonblock)
        ) or not callable(getattr(_credential_os, "listxattr", None)):
            _reject("Controller Docker credential inspection is unavailable")
        before = _credential_os.lstat(config)
        validate_file_identity(before, directory=True)
        parent_snapshot = _credential_metadata(before)
        if config.resolve(strict=True) != config.absolute():
            _reject("Controller Docker credential directory is not canonical")
        parent_fd = _credential_os.open(config, _credential_os.O_RDONLY | directory | nofollow)
        _credential_acl(parent_fd)
        if _credential_metadata(_credential_os.fstat(parent_fd)) != parent_snapshot:
            _reject("Controller Docker credential directory changed")
        names = set(_credential_os.listdir(parent_fd))
        if "config.json" not in names or names - {"config.json", ".token_seed", ".token_seed.lock"}:
            _reject("Controller Docker credentials have unexpected companion files")
        document = b""
        for name in sorted(names):
            before_leaf = _credential_os.stat(name, dir_fd=parent_fd, follow_symlinks=False)
            if (
                not stat.S_ISREG(before_leaf.st_mode)
                or before_leaf.st_uid != 0
                or stat.S_IMODE(before_leaf.st_mode) != 0o600
                or before_leaf.st_nlink != 1
                or (
                    before_leaf.st_size != 0
                    if name == ".token_seed.lock"
                    else not 1 <= before_leaf.st_size <= 16 * 1024
                )
            ):
                _reject("Controller Docker credential leaf metadata is unsafe")
            snapshot = _credential_metadata(before_leaf)
            descriptor = _credential_os.open(
                name, _credential_os.O_RDONLY | nofollow | nonblock, dir_fd=parent_fd
            )
            leaves[name] = (descriptor, snapshot)
            if _credential_metadata(_credential_os.fstat(descriptor)) != snapshot:
                _reject("Controller Docker credential leaf changed")
            _credential_acl(descriptor)
            if name == "config.json":
                while len(document) <= 16 * 1024:
                    part = _credential_os.read(descriptor, 16 * 1024 + 1 - len(document))
                    if not part:
                        break
                    document += part
                if len(document) != before_leaf.st_size:
                    _reject("Controller Docker credential document changed")
        # Check every still-open leaf again after the complete readonly inspection.
        for name, (descriptor, snapshot) in leaves.items():
            _credential_acl(descriptor)
            if (
                _credential_metadata(_credential_os.fstat(descriptor)) != snapshot
                or _credential_metadata(
                    _credential_os.stat(name, dir_fd=parent_fd, follow_symlinks=False)
                )
                != snapshot
            ):
                _reject("Controller Docker credential leaf changed")
        _credential_acl(parent_fd)
        if (
            set(_credential_os.listdir(parent_fd)) != names
            or _credential_metadata(_credential_os.fstat(parent_fd)) != parent_snapshot
            or _credential_metadata(_credential_os.lstat(config)) != parent_snapshot
            or config.resolve(strict=True) != config.absolute()
        ):
            _reject("Controller Docker credential directory changed")
        return document
    except (OSError, AttributeError, NotImplementedError, TypeError, ValueError):
        raise contract.ArtifactRejected(
            "Controller Docker credentials could not be inspected safely"
        ) from None
    finally:
        close_failed = False
        descriptors = [descriptor for descriptor, _snapshot in leaves.values()]
        if parent_fd is not None:
            descriptors.append(parent_fd)
        for descriptor in descriptors:
            try:
                _credential_os.close(descriptor)
            except OSError:
                close_failed = True
        if close_failed:
            raise contract.ArtifactRejected(
                "Controller Docker credential descriptors could not be closed"
            ) from None


def _validate_docker_credentials(work: Path) -> None:
    """Revalidate the fixed credential/native-file contract without creating state."""
    try:
        value = json.loads(
            _docker_credential_document(work / "docker-config"),
            object_pairs_hook=contract.legacy._unique_pairs,
        )
    except (ValueError, UnicodeDecodeError, RecursionError):
        raise contract.ArtifactRejected(
            "Controller Docker credential configuration is invalid"
        ) from None
    if (
        not isinstance(value, dict)
        or set(value) != {"auths"}
        or not isinstance(value["auths"], dict)
        or set(value["auths"]) != {producer.REGISTRY}
    ):
        _reject("Controller Docker credentials are outside the fixed registry")
    row = value["auths"][producer.REGISTRY]
    if (
        not isinstance(row, dict)
        or set(row) != {"auth"}
        or not isinstance(row["auth"], str)
        or not 0 < len(row["auth"]) <= 8192
    ):
        _reject("Controller Docker credential shape is unsupported")


def private_environment(work: Path) -> dict[str, str]:
    """No caller environment, credential tokens, config helpers, or context override."""
    _validate_docker_credentials(work)
    config = work / "docker-config"
    bulk = _bulk_workspace(work)
    buildx = _create_buildx_workspace(bulk)
    return {
        "PATH": "/usr/bin:/bin",
        "HOME": str(bulk / "build"),
        "DOCKER_CONFIG": str(config),
        "BUILDX_CONFIG": str(buildx),
        "DOCKER_HOST": DOCKER_HOST,
        "DOCKER_API_VERSION": "1.47",
        "DOCKER_CLI_HINTS": "false",
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_TERMINAL_PROMPT": "0",
        "PYTHONDONTWRITEBYTECODE": "1",
    }


def validate_toolchain(
    info: object, version: object, buildx: str, compose: str, expected_engine_id: str
) -> None:
    if not isinstance(info, dict) or not isinstance(version, dict):
        _reject("Controller Docker toolchain evidence is malformed")
    client, server = version.get("Client"), version.get("Server")
    if (
        info.get("ID") != expected_engine_id
        or info.get("Driver") != "btrfs"
        or info.get("OSType") != "linux"
        or info.get("Architecture") not in {"amd64", "x86_64"}
        or not isinstance(client, dict)
        or not isinstance(server, dict)
        or client.get("Version") != "29.7.2-1"
        or server.get("Version") != "27.5.1"
        or client.get("ApiVersion") != "1.47"
        or server.get("ApiVersion") != "1.47"
        or buildx.strip() != BUILDX_VERSION
        or compose.strip().removeprefix("v") != "5.4.0-2"
    ):
        _reject("Controller Docker toolchain differs from its fixed attested profile")


def _check_toolchain(
    context: Mapping[str, Any], env: Mapping[str, str], root: Path, *, runner: Any
) -> None:
    values = []
    for arguments in (
        ("info", "--format", "{{json .}}"),
        ("version", "--format", "{{json .}}"),
        ("buildx", "version"),
        ("compose", "version", "--short"),
    ):
        value = producer._capture(
            producer._docker(env, *arguments), env=env, cwd=root, runner=runner
        )
        if len(value) > 64 * 1024:
            _reject("Controller toolchain evidence exceeds its fixed bound")
        values.append(value)
    try:
        info, version = (
            json.loads(value, object_pairs_hook=contract.legacy._unique_pairs)
            for value in values[:2]
        )
    except ValueError:
        _reject("Controller toolchain evidence is invalid JSON")
    validate_toolchain(info, version, values[2], values[3], context["expectedEngineId"])


def _scan_archives(
    images: Mapping[str, Mapping[str, str]],
    temp: Path,
    env: Mapping[str, str],
    root: Path,
    *,
    runner: Any,
) -> dict[str, Path]:
    paths = {}
    nofollow = getattr(os, "O_NOFOLLOW", None)
    if type(nofollow) is not int:
        _reject("Controller archive export requires nofollow support")
    for service, row in images.items():
        path = temp / f"scan-{service}.tar"
        descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | nofollow, 0o600)
        with os.fdopen(descriptor, "wb") as stream:
            try:
                result = runner(
                    producer._docker(env, "image", "save", row["archiveRef"]),
                    cwd=root,
                    env=dict(env),
                    check=False,
                    stdin=subprocess.DEVNULL,
                    stdout=stream,
                    stderr=subprocess.DEVNULL,
                    timeout=producer.COMMAND_TIMEOUT,
                )
            except (OSError, subprocess.SubprocessError):
                _reject("Controller offline image archive export failed")
        if result.returncode != 0:
            _reject("Controller offline image archive export failed")
        descriptor, _info = contract.legacy._safe_regular_open(
            path, maximum=producer.MAX_DOCKER_TAR_BYTES
        )
        os.close(descriptor)
        paths[service] = path
    return paths


def _require_controller_security_bases() -> None:
    """Core can consume only explicitly pinned controller-built security bases."""
    provenance: set[tuple[str, str]] = set()
    for service in producer.SECURITY_BASE_SERVICES:
        refs = producer.EXTERNAL_IMAGES.get(service)
        if (
            not isinstance(refs, tuple)
            or len(refs) != 2
            or not all(isinstance(value, str) for value in refs)
        ):
            _reject("Controller core requires pinned controller security bases")
        reference, archive = refs
        match = re.fullmatch(
            re.escape(f"{producer.IMAGE_PREFIX}/{service}:")
            + r"([0-9a-f]{40})-controller-build-([0-9a-f-]{36})@sha256:([0-9a-f]{64})",
            reference,
        )
        if match is None:
            _reject("Controller core requires pinned controller security bases")
        tag = contract.controller_tag(service, match[1], match[2])
        if archive != tag:
            _reject("Controller core security base archive identity differs")
        provenance.add((match[1], match[2]))
    if len(provenance) != 1:
        _reject("Controller core security bases must share one source and build identity")


def build_core(
    context: Mapping[str, Any],
    root: Path,
    work: Path,
    env: Mapping[str, str],
    *,
    runner: Any = subprocess.run,
) -> dict[str, Any]:
    if context["phase"] != "core":
        _reject("Controller core preparation requires its exact phase")
    _require_controller_security_bases()
    revision, tree, epoch, built_at = (
        context[key] for key in ("sourceRevision", "sourceTree", "sourceDateEpoch", "builtAt")
    )
    temp = _bulk_workspace(work) / "build"
    temp.mkdir(mode=0o700)
    _enter("toolchain")
    _check_toolchain(context, env, root, runner=runner)
    metadata = {
        "revision": revision,
        "tree": tree,
        "sourceDateEpoch": epoch,
        "builtAt": built_at,
        "buildId": revision[:12],
    }
    common = dict(
        revision=revision, tree=tree, epoch=epoch, built_at=built_at, ci_environment=False
    )
    compose_env = producer._compose_env(
        env,
        ingestion_ref=(
            f"{producer.IMAGE_PREFIX}/connector-ingestion:{revision}-pending@sha256:{'0' * 64}"
        ),
        **common,
    )
    _enter("compose_render")
    prebuild = producer._render_compose(root, compose_env, runner=runner)
    refs = producer._validate_local_refs(prebuild, revision)
    # Build one service per BuildKit run: a single Compose build of every
    # service runs them concurrently and its peak memory hung the host.
    _enter("local_build")
    for service in producer.LOCAL_BUILD_SERVICES:
        producer._execute(
            producer._compose_base(root, compose_env)
            + ["build", "--pull", "--progress", "plain", service],
            env=compose_env,
            cwd=root,
            timeout=producer.COMMAND_TIMEOUT,
            stage="compose_local_build",
            runner=runner,
        )
    _enter("image_verify")
    for service, reference in refs.items():
        producer._validate_owned_image(
            service, producer._inspect_image(reference, env, root, runner=runner), metadata
        )
    _verify_python_runtime("connector-gitea", refs["connector-gitea"], env, root, runner=runner)
    producer._build_contextforge(root, compose_env, runner=runner, ci_environment=False)
    producer._validate_owned_image(
        "contextforge",
        producer._inspect_image(
            f"itworx-mcp-hub/contextforge-schema:{revision}", env, root, runner=runner
        ),
        metadata,
    )

    def verify_ingestion_before_publish(built: Mapping[str, Any]) -> None:
        scan_root = temp / "prepublish-ingestion"
        scan_root.mkdir(mode=0o700)
        _scan_connector_before_publish(
            context, "connector-ingestion", built, scan_root, env, root, runner=runner
        )
        _recheck(context, root, work, env, runner=runner)

    _enter("connector_publish")
    ingestion_ref, _tag = producer._build_and_publish_connector(
        root=root,
        revision=revision,
        tree=tree,
        epoch=epoch,
        built_at=built_at,
        service="connector-ingestion",
        tag=contract.controller_tag("connector-ingestion", revision, context["buildId"]),
        env=env,
        cwd=root,
        runner=runner,
        before_publish=verify_ingestion_before_publish,
    )
    final_env = producer._compose_env(env, ingestion_ref=ingestion_ref, **common)
    _enter("render_model")
    model = producer._render_compose(root, final_env, runner=runner)
    producer._validate_local_refs(model, revision)
    _enter("image_inventory")
    images = producer._collect_images(
        model,
        revision=revision,
        ingestion_ref=ingestion_ref,
        env=final_env,
        cwd=root,
        runner=runner,
    )
    contract.validate_images(context, images)
    _enter("archive_export")
    archive = temp / "images.tar"
    producer._images_tar(images, archive, env, root, metadata=metadata, runner=runner)
    reports = _scan_phase(context, images, temp, env, root, runner=runner)
    return _publish_phase(context, images, archive, reports, root, work, env, runner=runner)


def _recheck(
    context: Mapping[str, Any], root: Path, work: Path, env: Mapping[str, str], *, runner: Any
) -> None:
    _validate_docker_credentials(work)
    _check_toolchain(context, env, root, runner=runner)
    _validate_source(root, context)
    if contract.validate_context(_read_private_json(work / "controller-context.json")) != context:
        _reject("Controller context changed during its build attempt")
    _validate_docker_credentials(work)
    _bulk_workspace(work)


def _verify_python_runtime(
    service: str, reference: str, env: Mapping[str, str], root: Path, *, runner: Any
) -> None:
    if service not in {"connector-gitea", "connector-rombuilder"}:
        _reject("Controller Python runtime verification service is unsupported")
    pattern = (
        r"itworx-mcp-hub/connector-gitea:[0-9a-f]{40}"
        if service == "connector-gitea"
        else re.escape(producer.IMAGE_PREFIX)
        + (
            r"/connector-rombuilder:[0-9a-f]{40}-controller-build-[0-9a-f]{8}-[0-9a-f]{4}"
            r"-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}"
        )
    )
    if re.fullmatch(pattern, reference) is None:
        _reject("Controller Python runtime image is outside its fixed publication scope")
    producer._execute(
        producer._docker(
            env,
            "run",
            "--rm",
            "--network",
            "none",
            "--read-only",
            "--cap-drop",
            "ALL",
            "--security-opt",
            "no-new-privileges",
            "--pids-limit",
            "64",
            "--memory",
            "256m",
            "--cpus",
            "0.5",
            "--tmpfs",
            "/tmp:rw,noexec,nosuid,size=16m",  # noqa: S108 -- private bounded container tmpfs.
            "--entrypoint",
            "python",
            reference,
            "-B",
            "-m",
            "scripts.verify_python_image_runtime",
        ),
        env=env,
        cwd=root,
        timeout=90,
        stage="controller_python_runtime_verify",
        runner=runner,
    )


def _scan_phase(
    context: Mapping[str, Any],
    images: Mapping[str, Mapping[str, str]],
    temp: Path,
    env: Mapping[str, str],
    root: Path,
    *,
    runner: Any,
) -> Path:
    _enter("scan_gate")
    services = contract.PHASE_SERVICES[context["phase"]]
    return _scan_inventory(services, images, temp, env, root, runner=runner)


def _scan_connector_before_publish(
    context: Mapping[str, Any],
    service: str,
    built: Mapping[str, Any],
    temp: Path,
    env: Mapping[str, str],
    root: Path,
    *,
    runner: Any,
) -> Path:
    if (context["phase"], service) not in {
        ("core", "connector-ingestion"),
        ("rombuilder", "connector-rombuilder"),
    }:
        _reject("Controller prepublication scan differs from its fixed connector scope")
    image_id = built.get("imageId")
    if not isinstance(image_id, str) or re.fullmatch(r"sha256:[0-9a-f]{64}", image_id) is None:
        _reject("Controller prepublication scan requires an exact local image ID")
    tag = contract.controller_tag(service, context["sourceRevision"], context["buildId"])
    images = {service: {"imageRef": tag, "archiveRef": tag, "imageId": image_id}}
    services = (
        producer.INGESTION_SCAN_SERVICES
        if service == "connector-ingestion"
        else producer.ROMBUILDER_SERVICES
    )
    return _scan_inventory(services, images, temp, env, root, runner=runner)


def _scan_inventory(
    services: tuple[str, ...],
    images: Mapping[str, Mapping[str, str]],
    temp: Path,
    env: Mapping[str, str],
    root: Path,
    *,
    runner: Any,
) -> Path:
    if services not in (
        producer.ALL_SERVICES,
        producer.SECURITY_BASE_SERVICES,
        producer.ROMBUILDER_SERVICES,
        producer.INGESTION_SCAN_SERVICES,
    ) or set(images) != set(services):
        _reject("Controller scanner inventory differs from its exact phase")
    paths = _scan_archives(images, temp, env, root, runner=runner)
    reports = producer._install_and_scan(
        images=images,
        temp_root=temp,
        env=env,
        cwd=root,
        runner=runner,
        services=services,
        archive_inputs=paths,
    )
    names = {"trivy-db-metadata.json"} | {
        f"{kind}-{service}.json" for service in services for kind in ("vulnerability", "secret")
    }
    if {entry.name for entry in reports.iterdir()} != names:
        _reject("Controller scanner report inventory differs from its exact phase")
    # This also rejects unfixed HIGH/CRITICAL before publishing security/optional registry tags.
    for name in sorted(names):
        contract.validate_report(name, contract.legacy._read_report(reports / name), images)
    return cast(Path, reports)


def _publish_phase(
    context: Mapping[str, Any],
    images: Mapping[str, Mapping[str, str]],
    archive: Path,
    reports: Path,
    root: Path,
    work: Path,
    env: Mapping[str, str],
    *,
    runner: Any,
) -> dict[str, Any]:
    _enter("publish")
    contract.validate_images(context, images)
    _recheck(context, root, work, env, runner=runner)
    # Publication is the final step; failures never leave an apparently completed output.
    manifest = contract.package_controller_artifact(
        output_dir=_bulk_workspace(work) / "output",
        context=context,
        images=images,
        image_tar_path=archive,
        report_dir=reports,
    )
    return cast(dict[str, Any], manifest)


def _phase_archive(
    context: Mapping[str, Any],
    images: Mapping[str, Mapping[str, str]],
    temp: Path,
    env: Mapping[str, str],
    root: Path,
    *,
    runner: Any,
) -> Path:
    _enter("archive_export")
    archive = temp / "images.tar"
    metadata = {
        "revision": context["sourceRevision"],
        "tree": context["sourceTree"],
        "sourceDateEpoch": context["sourceDateEpoch"],
        "builtAt": context["builtAt"],
        "buildId": context["sourceRevision"][:12],
    }
    producer._images_tar(
        images,
        archive,
        env,
        root,
        metadata=metadata,
        runner=runner,
        services=contract.PHASE_SERVICES[context["phase"]],
    )
    return archive


def build_security_bases(
    context: Mapping[str, Any],
    root: Path,
    work: Path,
    env: Mapping[str, str],
    *,
    runner: Any = subprocess.run,
) -> dict[str, Any]:
    if context["phase"] != "security-bases":
        _reject("Controller security preparation requires its exact phase")
    preparation = producer._security_preparation_module()
    preparation.verify_recipe_parents(root)
    temp = _bulk_workspace(work) / "build"
    temp.mkdir(mode=0o700)
    _check_toolchain(context, env, root, runner=runner)
    result = preparation.prepare(
        root=root,
        temp_root=temp,
        output=_bulk_workspace(work) / "output",
        env=env,
        revision=context["sourceRevision"],
        tree=context["sourceTree"],
        epoch=context["sourceDateEpoch"],
        built_at=context["builtAt"],
        runner=runner,
        controller_build_id=context["buildId"],
        controller_scan=lambda images: _scan_phase(context, images, temp, env, root, runner=runner),
        before_publish=lambda: _recheck(context, root, work, env, runner=runner),
    )
    images, reports = result["images"], result["reports"]
    contract.validate_images(context, images)
    archive = _phase_archive(context, images, temp, env, root, runner=runner)
    return _publish_phase(context, images, archive, reports, root, work, env, runner=runner)


def build_rombuilder(
    context: Mapping[str, Any],
    root: Path,
    work: Path,
    env: Mapping[str, str],
    *,
    runner: Any = subprocess.run,
) -> dict[str, Any]:
    if context["phase"] != "rombuilder":
        _reject("Controller ROMbuilder preparation requires its exact phase")
    temp = _bulk_workspace(work) / "build"
    temp.mkdir(mode=0o700)
    _check_toolchain(context, env, root, runner=runner)
    tag = contract.controller_tag(
        "connector-rombuilder", context["sourceRevision"], context["buildId"]
    )
    reports: Path | None = None

    def verify_before_publish(built: Mapping[str, Any]) -> None:
        nonlocal reports
        _verify_python_runtime("connector-rombuilder", tag, env, root, runner=runner)
        reports = _scan_connector_before_publish(
            context, "connector-rombuilder", built, temp, env, root, runner=runner
        )
        _recheck(context, root, work, env, runner=runner)

    reference, archive_ref = producer._build_and_publish_connector(
        root=root,
        revision=context["sourceRevision"],
        tree=context["sourceTree"],
        epoch=context["sourceDateEpoch"],
        built_at=context["builtAt"],
        tag=tag,
        service="connector-rombuilder",
        env=env,
        cwd=root,
        runner=runner,
        before_publish=verify_before_publish,
    )
    if reports is None:
        _reject("Controller ROMbuilder publication omitted its pre-publication scan")
    inspected = producer._inspect_image(reference, env, root, runner=runner)
    images = {
        "connector-rombuilder": {
            "imageRef": reference,
            "archiveRef": archive_ref,
            "imageId": inspected["imageId"],
        }
    }
    contract.validate_images(context, images)
    archive = _phase_archive(context, images, temp, env, root, runner=runner)
    return _publish_phase(context, images, archive, reports, root, work, env, runner=runner)


def _validate_source(root: Path, context: Mapping[str, Any]) -> None:
    source = importlib.import_module(
        "scripts.controller_source_tree" if __package__ else "controller_source_tree"
    )
    try:
        source.validate_source_tree(root, context["sourceTree"])
    except ValueError:
        _reject("Controller protected source content does not match its frozen tree")


def run(build_id: str) -> dict[str, Any]:
    if platform.system() != "Linux" or producer._effective_uid() != 0:
        _reject("Controller producer requires its Linux root management context")
    root = Path(__file__).absolute().parents[1]
    revision, work = fixed_paths(root, build_id)
    if root.resolve(strict=True) != root:
        _reject("Controller protected source root must not contain symlinks")
    for parent in (WORK_ROOT, work.parent, work):
        _private_path(parent, directory=True)
    bulk = _bulk_workspace(work)
    for parent in (work, bulk):
        for leaf in ("build", "buildx", "output"):
            path = parent / leaf
            if path.exists() or path.is_symlink():
                _reject("Controller build attempt already has work or output")
    context = contract.validate_context(_read_private_json(work / "controller-context.json"))
    if context["sourceRevision"] != revision or context["buildId"] != build_id:
        _reject("Controller context differs from its protected source or attempt")
    # Root-owned admission creates this context; Hub independently verifies source content.
    _enter("source_validation")
    _validate_source(root, context)
    env = private_environment(work)
    old_umask = os.umask(0o077)
    try:
        build = {
            "core": build_core,
            "security-bases": build_security_bases,
            "rombuilder": build_rombuilder,
        }[context["phase"]]
        manifest = build(context, root, work, env)
    finally:
        os.umask(old_umask)
    return {
        "status": "candidate_built",
        "phase": context["phase"],
        "buildId": build_id,
        "revision": revision,
        "imageCount": len(manifest["images"]),
        "reportCount": len(manifest["reports"]),
    }


_REJECTION_STAGE_TEMPLATE = re.compile(
    r"fixed release stage failed: stage=(?P<stage>[a-z0-9_]{1,64})"
    r" category=(?P<category>[a-z_]{1,32})"
    r"(?: exitCode=(?P<exitCode>-?\d{1,10}))?"
    r"(?: substep=(?P<substep>[a-z0-9_]{1,64}))?"
    r"(?: cause=(?P<cause>[a-z0-9_]{1,64}))?"
)


_VULNERABILITY_DENIAL_PREFIX = "image has a fixable critical or high vulnerability "
_VULNERABILITY_DIAGNOSTIC_KEYS = {
    "service",
    "imageId",
    "blockingCount",
    "identifiers",
    "omittedIdentifierCount",
    "unavailableIdentifierCount",
}
_VULNERABILITY_SERVICE = re.compile(r"[a-z][a-z0-9-]{1,63}")
_VULNERABILITY_ID = re.compile(r"CVE-[0-9]{4}-[0-9]{4,10}|GHSA(?:-[23456789cfghjmpqrvwx]{4}){3}")
VULNERABILITY_ID_LIMIT = 32


def _vulnerability_denials(message: str) -> dict[str, str | int] | None:
    """Strictly parse the producer's joined fixable-vulnerability denials, else ``None``."""

    services: list[str] = []
    identifiers: set[str] = set()
    blocking = 0
    for line in message.split("\n"):
        if not line.startswith(_VULNERABILITY_DENIAL_PREFIX):
            return None
        try:
            diagnostic = json.loads(line[len(_VULNERABILITY_DENIAL_PREFIX) :])
        except ValueError:
            return None
        if not isinstance(diagnostic, dict) or set(diagnostic) != _VULNERABILITY_DIAGNOSTIC_KEYS:
            return None
        service, count, ids = (
            diagnostic["service"],
            diagnostic["blockingCount"],
            diagnostic["identifiers"],
        )
        if (
            not isinstance(service, str)
            or _VULNERABILITY_SERVICE.fullmatch(service) is None
            or type(count) is not int
            or count < 1
            or not isinstance(ids, list)
            or not all(isinstance(i, str) and _VULNERABILITY_ID.fullmatch(i) for i in ids)
        ):
            return None
        services.append(service)
        identifiers.update(ids)
        blocking += count
    return {
        "category": "fixable_vulnerability",
        "vulnerableServices": ",".join(sorted(set(services))),
        "vulnerabilityIds": ",".join(sorted(identifiers)[:VULNERABILITY_ID_LIMIT]),
        "blockingCount": blocking,
    }


def rejection_message_digest(message: str) -> str:
    """Stable short identity of a rejection message, resolvable against source literals."""

    return hashlib.sha256(message.encode("utf-8")).hexdigest()[:16]


def _rejection_detail(error: BaseException) -> dict[str, str | int | None]:
    """Typed cause for the controller log that never echoes exception text.

    Only the exception class, the fields of the fixed release-stage template, the
    strictly patterned services and public advisory IDs of a fixable-vulnerability
    denial, and a digest of the message leave the process.
    ``scripts/explain_controller_rejection.py`` maps a digest back to the literal
    ``_reject`` message in the source tree.
    """

    detail: dict[str, str | int | None] = {
        "errorClass": type(error).__name__,
        "stage": None,
        "category": None,
        "exitCode": None,
        "substep": None,
        "cause": None,
        "errno": None,
        "vulnerableServices": None,
        "vulnerabilityIds": None,
        "blockingCount": None,
        "messageDigest": None,
    }
    if isinstance(error, OSError):
        detail["errno"] = errno.errorcode.get(error.errno or -1)
        return detail
    if isinstance(error, ImportError):
        return detail
    message = str(error)
    detail["messageDigest"] = rejection_message_digest(message)
    match = _REJECTION_STAGE_TEMPLATE.fullmatch(message)
    if match:
        for key in ("stage", "category", "substep", "cause"):
            detail[key] = match.group(key)
        if match.group("exitCode") is not None:
            detail["exitCode"] = int(match.group("exitCode"))
        return detail
    vulnerabilities = _vulnerability_denials(message)
    if vulnerabilities is not None:
        detail.update(vulnerabilities)
    return detail


def main(argv: list[str] | None = None) -> int:
    parser = _ClosedParser(description=__doc__)
    parser.add_argument("--build-id", required=True)
    args = parser.parse_args(argv)
    _enter("admission")
    try:
        contract.canonical_build_id(args.build_id)
        result = run(args.build_id)
    except (contract.ArtifactRejected, producer.BuildRejected, OSError, ImportError) as error:
        # The reason stays the fixed catch-all the controller expects; the detail
        # names the typed, redacted cause without upstream output or credentials.
        print(
            json.dumps(
                {
                    "status": "rejected",
                    "reason": "controller_candidate_validation_failed",
                    "stage": _current_stage,
                    "detail": _rejection_detail(error),
                }
            )
        )
        return 1
    print(json.dumps(result, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
