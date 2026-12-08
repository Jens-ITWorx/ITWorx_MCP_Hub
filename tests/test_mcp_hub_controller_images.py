"""Controller v2 ABI and negative tests; no real Docker daemon is contacted."""

from __future__ import annotations

import copy
import hashlib
import io
import json
import os
import stat
import subprocess
import tarfile
import traceback
from datetime import UTC, datetime, timedelta
from pathlib import Path
from types import SimpleNamespace

import pytest

from scripts import build_mcp_hub_controller_images as controller
from scripts import build_mcp_hub_release_images as producer
from scripts import package_mcp_hub_controller_artifact as contract
from scripts import prepare_release_security_bases as security

REVISION = "a" * 40
TREE = "b" * 40
BUILD_ID = "11111111-2222-4333-8444-555555555555"
ENGINE = "fixture-engine-identity-12345"


def context(phase="core"):
    return {
        "schema": contract.CONTEXT_SCHEMA,
        "producerKind": "deployment-controller",
        "phase": phase,
        "buildId": BUILD_ID,
        "repository": "jens/itworx_mcp_hub",
        "sourceRevision": REVISION,
        "sourceTree": TREE,
        "builtAt": datetime.now(UTC).isoformat(timespec="milliseconds").replace("+00:00", "Z"),
        "sourceDateEpoch": "1700000000",
        "controllerArtifactSha256": "c" * 64,
        "expectedEngineId": ENGINE,
    }


@pytest.fixture
def cache_attempt(tmp_path, monkeypatch):
    state = tmp_path / "state" / "mcp-hub-controller-builds"
    cache = tmp_path / "cache" / "mcp-hub-controller-builds"
    work = state / REVISION / BUILD_ID
    bulk = cache / REVISION / BUILD_ID
    for directory in (state, work.parent, work, cache, bulk.parent, bulk):
        directory.mkdir(parents=True, exist_ok=True)
        directory.chmod(0o700)
    marker = work / "workspace.json"
    marker.write_bytes(
        (
            json.dumps(
                {"schema": controller.WORKSPACE_SCHEMA, "revision": REVISION, "buildId": BUILD_ID},
                sort_keys=True,
                separators=(",", ":"),
            )
            + "\n"
        ).encode()
    )
    marker.chmod(0o600)
    monkeypatch.setattr(controller, "WORK_ROOT", state)
    monkeypatch.setattr(controller, "BULK_WORK_ROOT", cache)
    return work, bulk


@pytest.mark.skipif(
    os.name != "nt" and getattr(os, "geteuid", lambda: -1)() != 0,
    reason="cache contract binds the native Root group; Windows uses an isolated metadata port",
)
def test_fixed_cache_resolution_keeps_metadata_and_bulk_separate(cache_attempt, monkeypatch):
    work, bulk = cache_attempt
    before = (work / "workspace.json").read_bytes()
    checked = []
    # Portable path/schema boundary; actual native ownership/open checks below.
    monkeypatch.setattr(controller, "_private_path", lambda p, **kw: checked.append(p))
    monkeypatch.setattr(controller, "_read_private_json", lambda p: p.read_bytes())
    assert controller._bulk_workspace(work) == bulk
    assert not bulk.is_relative_to(controller.WORK_ROOT)
    assert checked == [
        controller.WORK_ROOT,
        work.parent,
        work,
        controller.BULK_WORK_ROOT,
        bulk.parent,
        bulk,
    ]
    assert list(work.iterdir()) == [work / "workspace.json"]
    assert (work / "workspace.json").read_bytes() == before
    assert list(bulk.iterdir()) == []


@pytest.mark.parametrize(
    "fault",
    [
        "missing",
        "schema",
        "revision",
        "build",
        "path",
        "duplicate",
        "noncanonical",
        "newline",
    ],
)
def test_cache_resolver_rejects_unsigned_location_or_ambiguous_marker(
    cache_attempt, monkeypatch, fault
):
    work, bulk = cache_attempt
    marker = work / "workspace.json"
    value = json.loads(marker.read_bytes())
    if fault in {"schema", "revision", "build", "path"}:
        if fault == "schema":
            value["schema"] = "foreign/v1"
        elif fault == "revision":
            value["revision"] = "b" * 40
        elif fault == "build":
            value["buildId"] = "22222222-2222-4222-8222-222222222222"
        else:
            value["path"] = str(bulk)
        marker.write_bytes(
            (json.dumps(value, sort_keys=True, separators=(",", ":")) + "\n").encode()
        )
    elif fault == "duplicate":
        marker.write_bytes(marker.read_bytes().replace(b"{", b'{"schema":"foreign",', 1))
    elif fault == "noncanonical":
        marker.write_text(json.dumps(value, indent=2))
    elif fault == "newline":
        marker.write_bytes(marker.read_bytes().rstrip(b"\n"))
    else:
        marker.unlink()
    monkeypatch.setattr(controller, "_private_path", lambda *a, **kw: None)
    monkeypatch.setattr(controller, "_read_private_json", lambda p: p.read_bytes())
    with pytest.raises((contract.ArtifactRejected, FileNotFoundError)):
        controller._bulk_workspace(work)
    assert list(bulk.iterdir()) == []


@pytest.mark.parametrize("path", ["foreign", "revision", "uuid", "nested"])
def test_cache_resolver_denies_noncanonical_metadata_before_any_read(
    cache_attempt, monkeypatch, path
):
    work, _ = cache_attempt
    work = {
        "foreign": work.parent.parent.parent / "foreign",
        "revision": work.parent.parent / ("A" * 40) / BUILD_ID,
        "uuid": work.parent / "not-a-build-id",
        "nested": work / "extra",
    }[path]
    monkeypatch.setattr(
        controller, "_private_path", lambda *a, **kw: pytest.fail("no filesystem read")
    )
    with pytest.raises(contract.ArtifactRejected):
        controller._bulk_workspace(work)


@pytest.mark.skipif(
    os.name != "posix" or getattr(os, "geteuid", lambda: -1)() != 0,
    reason="requires an isolated Linux Root filesystem fixture",
)
@pytest.mark.parametrize("fault", [None, "symlink", "hardlink", "mode", "owner", "cache_alias"])
def test_native_cache_workspace_preserves_state_and_denies_metadata_drift(cache_attempt, fault):
    work, bulk = cache_attempt
    marker = work / "workspace.json"
    if fault == "symlink":
        target = work / "saved.json"
        marker.rename(target)
        marker.symlink_to(target)
    elif fault == "hardlink":
        os.link(marker, work / "alias.json")
    elif fault == "mode":
        marker.chmod(0o644)
    elif fault == "owner":
        os.chown(marker, 10001, 10001)
    elif fault == "cache_alias":
        target = bulk.with_name("saved")
        bulk.rename(target)
        bulk.symlink_to(target, target_is_directory=True)
    if fault:
        with pytest.raises(contract.ArtifactRejected):
            controller._bulk_workspace(work)
        return
    config = work / "docker-config"
    config.mkdir(mode=0o700)
    document = config / "config.json"
    document.write_text(json.dumps({"auths": {producer.REGISTRY: {"auth": "fixture-only"}}}))
    document.chmod(0o600)
    before = {
        p.relative_to(work): (p.read_bytes(), p.stat().st_ino)
        for p in work.rglob("*")
        if p.is_file()
    }
    environment = controller.private_environment(work)
    assert environment["HOME"] == str(bulk / "build")
    assert environment["BUILDX_CONFIG"] == str(bulk / "buildx")
    assert environment["DOCKER_CONFIG"] == str(config)
    assert (bulk / "buildx").is_dir()
    assert not any((work / leaf).exists() for leaf in ("build", "buildx", "output"))
    assert {
        p.relative_to(work): (p.read_bytes(), p.stat().st_ino)
        for p in work.rglob("*")
        if p.is_file()
    } == before


def inventory(ctx):
    result = {}
    for index, service in enumerate(contract.PHASE_SERVICES[ctx["phase"]], start=1):
        if ctx["phase"] == "core" and service in producer.LOCAL_BUILD_SERVICES:
            ref = archive = f"{producer.IMAGE_REPOSITORIES[service]}:{REVISION}"
        elif ctx["phase"] == "core" and service == "contextforge":
            ref = archive = f"itworx-mcp-hub/contextforge-schema:{REVISION}"
        elif ctx["phase"] == "core" and service in producer.EXTERNAL_IMAGES:
            ref, archive = producer.EXTERNAL_IMAGES[service]
        else:
            archive = contract.controller_tag(service, REVISION, BUILD_ID)
            ref = archive + "@sha256:" + "d" * 64
        result[service] = {
            "imageRef": ref,
            "archiveRef": archive,
            "imageId": f"sha256:{index:064x}",
        }
    return result


def report_fixture(tmp_path, ctx, images):
    reports = tmp_path / "reports"
    reports.mkdir()
    stamp = ctx["builtAt"]
    for service, image in images.items():
        vuln = {
            "SchemaVersion": 2,
            "CreatedAt": stamp,
            "Trivy": {"Version": "0.73.0"},
            "Metadata": {
                "ImageID": image["imageId"],
                "ImageConfig": {"os": "linux", "architecture": "amd64"},
            },
            "Results": [{"Packages": [{"Name": "fixture", "Version": "1"}], "Vulnerabilities": []}],
        }
        secret = {
            "ImageID": image["imageId"],
            "CreatedAt": stamp,
            "TrivyVersion": "0.73.0",
            "FindingCount": 0,
            "SensitiveFindingDetailsPersisted": False,
            "Results": [{"FindingCount": 0}],
        }
        for kind, value in (("vulnerability", vuln), ("secret", secret)):
            (reports / f"{kind}-{service}.json").write_text(json.dumps(value))
    (reports / "trivy-db-metadata.json").write_text(
        json.dumps({"UpdatedAt": stamp, "DownloadedAt": stamp})
    )
    return reports


@pytest.mark.parametrize(
    "field,value",
    [
        ("workflowRunId", 12),
        ("registryToken", "fixture-secret"),
        ("phase", "unknown"),
        ("producerKind", "actions"),
        ("repository", "jens/other"),
        ("sourceRevision", "A" * 40),
        ("controllerArtifactSha256", "bad"),
        ("sourceDateEpoch", 123),
        ("expectedEngineId", "../../var/run/docker.sock"),
        ("buildId", "11111111-2222-1333-8444-555555555555"),
        ("buildId", BUILD_ID.upper().replace("5555", "AAAA")),
        ("builtAt", "2026-01-01T00:00:00.000Z"),
    ],
)
def test_context_rejects_unknown_fields_identity_and_stale_time(field, value):
    ctx = context()
    ctx[field] = value
    with pytest.raises(contract.ArtifactRejected) as error:
        contract.validate_context(json.dumps(ctx).encode())
    assert "fixture-secret" not in str(error.value)


def test_context_rejects_duplicate_keys_future_time_and_missing_identity():
    ctx = context()
    raw = json.dumps(ctx).encode()
    assert contract.validate_context(raw) == ctx
    with pytest.raises(contract.ArtifactRejected):
        contract.validate_context(raw[:-1] + b',"buildId":"secret"}')
    ctx["builtAt"] = (
        (datetime.now(UTC) + timedelta(hours=1))
        .isoformat(timespec="milliseconds")
        .replace("+00:00", "Z")
    )
    with pytest.raises(contract.ArtifactRejected):
        contract.validate_context(json.dumps(ctx).encode())
    del ctx["expectedEngineId"]
    with pytest.raises(contract.ArtifactRejected):
        contract.validate_context(json.dumps(ctx).encode())


@pytest.mark.parametrize(
    "phase,count,reports_count", [("core", 17, 35), ("rombuilder", 1, 3), ("security-bases", 2, 5)]
)
def test_exact_phase_artifact_is_flat_bound_and_has_no_ci_identity(
    tmp_path, phase, count, reports_count
):
    ctx = context(phase)
    images = inventory(ctx)
    reports = report_fixture(tmp_path, ctx, images)
    archive = tmp_path / "images.tar"
    archive.write_bytes(b"fixture-normalized-archive")
    output = tmp_path / "output"
    manifest = contract.package_controller_artifact(
        output_dir=output, context=ctx, images=images, image_tar_path=archive, report_dir=reports
    )
    assert len(manifest["images"]) == count
    assert len(manifest["reports"]) == reports_count
    assert {p.name for p in output.iterdir()} == {
        "manifest.json",
        "images.tar",
        *contract.report_names(phase),
    }
    assert len(list(output.iterdir())) == reports_count + 2
    assert set(manifest) == {
        "schema",
        "producerKind",
        "buildId",
        "controllerArtifactSha256",
        "phase",
        "repository",
        "sourceRevision",
        "sourceTree",
        "builtAt",
        "build",
        "sourceDateEpoch",
        "dockerTarBytes",
        "dockerTarSha256",
        "images",
        "reports",
    }
    assert manifest["build"] == {
        "id": REVISION[:12],
        "repository": "jens/itworx_mcp_hub",
        "revision": REVISION,
        "tree": TREE,
        "treeDigest": hashlib.sha256(f"git-tree:{TREE}".encode()).hexdigest(),
        "builtAt": ctx["builtAt"],
    }
    assert manifest["buildId"] == BUILD_ID
    assert manifest["dockerTarSha256"] == hashlib.sha256(archive.read_bytes()).hexdigest()
    for name, row in manifest["reports"].items():
        assert row == {
            "sha256": hashlib.sha256((output / name).read_bytes()).hexdigest(),
            "bytes": (output / name).stat().st_size,
        }
    assert ENGINE not in (output / "manifest.json").read_text()
    with pytest.raises(contract.ArtifactRejected):
        contract.package_controller_artifact(
            output_dir=output,
            context=ctx,
            images=images,
            image_tar_path=archive,
            report_dir=reports,
        )


@pytest.mark.parametrize(
    "mutation",
    [
        "missing",
        "extra",
        "wrong_service",
        "foreign_tag",
        "wrong_digest",
        "wrong_attempt",
        "extra_field",
    ],
)
def test_inventory_rejects_same_count_substitution_and_unbound_references(mutation):
    ctx = context()
    images = inventory(ctx)
    if mutation == "missing":
        del images["web"]
    elif mutation == "extra":
        images["foreign"] = images["web"]
    elif mutation == "wrong_service":
        images["foreign"] = images.pop("web")
    elif mutation == "foreign_tag":
        images["connector-ingestion"]["imageRef"] = "foreign.invalid/image@sha256:" + "d" * 64
    elif mutation == "wrong_digest":
        images["connector-ingestion"]["imageId"] = "not-a-config-digest"
    elif mutation == "wrong_attempt":
        images["connector-ingestion"]["imageRef"] = images["connector-ingestion"][
            "imageRef"
        ].replace(BUILD_ID, "22222222-2222-4333-8444-555555555555")
    else:
        images["web"]["token"] = "fixture-secret"  # noqa: S105 -- deliberate redaction fixture.
    with pytest.raises(contract.ArtifactRejected) as error:
        contract.validate_images(ctx, images)
    assert "fixture-secret" not in str(error.value)


@pytest.mark.parametrize(
    "mutation",
    [
        "missing_report",
        "extra_report",
        "raw_secret",
        "foreign_image",
        "no_packages",
        "unfixed_high",
        "stale_db",
        "duplicate_json",
    ],
)
def test_bad_evidence_never_publishes_output(tmp_path, mutation):
    ctx = context()
    images = inventory(ctx)
    reports = report_fixture(tmp_path, ctx, images)
    vuln = reports / "vulnerability-web.json"
    if mutation == "missing_report":
        vuln.unlink()
    elif mutation == "extra_report":
        (reports / "extra.json").write_text("{}")
    elif mutation == "raw_secret":
        target = reports / "secret-web.json"
        value = json.loads(target.read_text())
        value["Results"] = [{"Secrets": [{"Match": "fixture-secret"}]}]
        target.write_text(json.dumps(value))
    elif mutation == "stale_db":
        (reports / "trivy-db-metadata.json").write_text(
            json.dumps({"UpdatedAt": "2020-01-01T00:00:00Z", "DownloadedAt": ctx["builtAt"]})
        )
    elif mutation == "duplicate_json":
        vuln.write_text('{"Metadata":{},"Metadata":{}}')
    else:
        value = json.loads(vuln.read_text())
        if mutation == "foreign_image":
            value["Metadata"]["ImageID"] = "sha256:" + "0" * 64
        elif mutation == "no_packages":
            value["Results"][0]["Packages"] = []
        else:
            value["Results"][0]["Vulnerabilities"] = [{"Severity": "HIGH", "FixedVersion": ""}]
        vuln.write_text(json.dumps(value))
    archive = tmp_path / "images.tar"
    archive.write_bytes(b"fixture")
    with pytest.raises(contract.ArtifactRejected) as error:
        contract.package_controller_artifact(
            output_dir=tmp_path / "output",
            context=ctx,
            images=images,
            image_tar_path=archive,
            report_dir=reports,
        )
    assert not (tmp_path / "output").exists()
    assert not list(tmp_path.glob(".controller-artifact-*"))
    assert "fixture-secret" not in str(error.value)


@pytest.mark.parametrize(
    "mode,uid,links",
    [
        (stat.S_IFREG | 0o644, 0, 1),
        (stat.S_IFREG | 0o600, 1000, 1),
        (stat.S_IFLNK | 0o600, 0, 1),
        (stat.S_IFREG | 0o600, 0, 2),
    ],
)
def test_root_context_requires_private_regular_single_link(mode, uid, links):
    info = os.stat_result((mode, 1, 1, links, uid, 0, 100, 0, 0, 0))
    with pytest.raises(contract.ArtifactRejected):
        controller.validate_file_identity(info, directory=False)


def test_fixed_paths_and_cli_do_not_accept_caller_output_or_revision():
    revision, work = controller.fixed_paths(controller.SOURCE_PARENT / REVISION, BUILD_ID)
    assert revision == REVISION
    assert work == controller.WORK_ROOT / REVISION / BUILD_ID
    with pytest.raises(contract.ArtifactRejected):
        controller.fixed_paths(Path("/foreign") / REVISION, BUILD_ID)
    for extra in (
        ("--output", "/foreign"),
        ("--revision", REVISION),
        ("--docker-host", "tcp://foreign"),
    ):
        with pytest.raises(SystemExit):
            controller.main(["--build-id", BUILD_ID, *extra])


def test_toolchain_checks_exact_actual_profile_and_never_echoes_engine():
    info = {"ID": ENGINE, "Driver": "btrfs", "OSType": "linux", "Architecture": "x86_64"}
    version = {
        "Client": {"Version": "29.7.2-1", "ApiVersion": "1.47"},
        "Server": {"Version": "27.5.1", "ApiVersion": "1.47"},
    }
    controller.validate_toolchain(info, version, controller.BUILDX_VERSION, "5.4.0-2", ENGINE)
    for field, replacement in (
        ("ID", "foreign-engine-secret"),
        ("Driver", "overlay2"),
        ("OSType", "windows"),
    ):
        altered = {**info, field: replacement}
        with pytest.raises(contract.ArtifactRejected) as error:
            controller.validate_toolchain(
                altered, version, controller.BUILDX_VERSION, "5.4.0-2", ENGINE
            )
        assert ENGINE not in str(error.value) and "foreign-engine-secret" not in str(error.value)
    for section in ("Client", "Server"):
        altered = copy.deepcopy(version)
        altered[section]["ApiVersion"] = "1.46"
        with pytest.raises(contract.ArtifactRejected):
            controller.validate_toolchain(
                info, altered, controller.BUILDX_VERSION, "5.4.0-2", ENGINE
            )


def test_controller_environment_keeps_real_source_aliases_without_actions_identity(tmp_path):
    env = producer._compose_env(
        {"HOME": str(tmp_path), "GITHUB_RUN_ID": "111", "GITEA_ACTIONS": "true"},
        revision=REVISION,
        tree=TREE,
        epoch="1700000000",
        built_at=context()["builtAt"],
        ingestion_ref="fixture",
        ci_environment=False,
    )
    assert env["GITEA_COMMIT_SHA"] == env["APPOPS_SOURCE_REVISION"] == REVISION
    assert not any(k.startswith("GITHUB_") for k in env)
    assert "GITEA_ACTIONS" not in env


def test_controller_contextforge_uses_explicit_mode(tmp_path):
    env = producer._compose_env(
        {"HOME": str(tmp_path)},
        revision=REVISION,
        tree=TREE,
        epoch="1700000000",
        built_at=context()["builtAt"],
        ingestion_ref="fixture",
        ci_environment=False,
    )
    calls = []

    def runner(command, **kwargs):
        calls.append(command)
        assert "GITHUB_SHA" not in kwargs["env"]
        return subprocess.CompletedProcess(command, 0)

    producer._build_contextforge(tmp_path, env, runner=runner, ci_environment=False)
    assert calls == [
        ["bash", "scripts/build_contextforge_compat_image.sh", "--controller-candidate"]
    ]


def test_postgres_security_recipe_uses_exact_new_parent_and_lifecycle_stays_exact():
    root = Path(__file__).resolve().parents[1]
    recipe = (root / "infrastructure/images/security-bases/postgres/Dockerfile").read_text()
    assert "FROM " + security.PARENT_IMAGES["postgres"] in recipe
    assert "18.6-alpine3.24@sha256:77f585" in security.PARENT_IMAGES["postgres"]
    parent = {"config": {field: f"fixture-{field}" for field in security.LIFECYCLE_FIELDS}}
    security.verify_lifecycle(parent, copy.deepcopy(parent))
    for field in security.LIFECYCLE_FIELDS:
        mutated = copy.deepcopy(parent)
        mutated["config"][field] = "changed"
        with pytest.raises(producer.BuildRejected):
            security.verify_lifecycle(parent, mutated)


def test_offline_scanner_uses_individual_archive_full_inventory_and_no_daemon_or_auth_env(
    tmp_path, monkeypatch
):
    ctx = context("rombuilder")
    images = inventory(ctx)
    fixtures = tmp_path / "fixtures"
    fixtures.mkdir()
    evidence = report_fixture(fixtures, ctx, images)
    temp = tmp_path / "build"
    temp.mkdir()
    archive = temp / "scan-connector-rombuilder.tar"
    archive.write_bytes(b"fixture-individual-save")
    calls = []

    def runner(command, **kwargs):
        assert "--download-db-only" in command
        assert set(kwargs["env"]) == {"PATH", "HOME"}
        db = temp / "trivy-cache" / "db"
        db.mkdir()
        (db / "metadata.json").write_bytes((evidence / "trivy-db-metadata.json").read_bytes())
        return subprocess.CompletedProcess(command, 0)

    def capture(command, **kwargs):
        calls.append(command)
        assert set(kwargs["env"]) == {"PATH", "HOME"}
        assert command[-3:] == ["--offline-scan", "--input", str(archive)]
        assert (temp / "empty-trivyignore").read_bytes() == b""
        assert "--skip-db-update" in command
        # One analyzer goroutine bounds Trivy's peak memory on the shared host.
        assert command[command.index("--parallel") + 1] == "1"
        if command[command.index("--scanners") + 1] == "vuln":
            assert "--ignore-unfixed=false" in command and "--list-all-pkgs" in command
            assert kwargs["maximum"] == producer.MAX_REPORT_BYTES
            return (evidence / "vulnerability-connector-rombuilder.json").read_bytes()
        return json.dumps(
            {"Metadata": {"ImageID": images["connector-rombuilder"]["imageId"]}, "Results": []}
        ).encode()

    # Pure scanner port test: external process and Linux-only cache chmod are replaced.
    monkeypatch.setattr(producer, "_private_db_metadata", lambda cache: None)
    monkeypatch.setattr(producer, "_run_scanner_capture", capture)
    reports = producer._install_and_scan(
        images=images,
        temp_root=temp,
        env={
            "PATH": "fixed",
            "HOME": str(temp),
            "DOCKER_HOST": "fixture-daemon",
            "DOCKER_CONFIG": "fixture-credential-path",
        },
        cwd=tmp_path,
        runner=runner,
        scanner_override=tmp_path / "trivy",
        services=producer.ROMBUILDER_SERVICES,
        archive_inputs={"connector-rombuilder": archive},
    )
    assert len(calls) == 2
    assert not archive.exists()
    assert {p.name for p in reports.iterdir()} == contract.report_names("rombuilder")
    assert (
        json.loads((reports / "secret-connector-rombuilder.json").read_text())[
            "SensitiveFindingDetailsPersisted"
        ]
        is False
    )


@pytest.mark.parametrize("bad_path", ["missing", "foreign", "linked"])
def test_offline_scanner_denies_bad_archives_before_download_or_execution(tmp_path, bad_path):
    ctx = context("rombuilder")
    path = tmp_path / "scan-connector-rombuilder.tar"
    if bad_path == "foreign":
        path = tmp_path / "other.tar"
        path.write_bytes(b"fixture")
    elif bad_path == "linked":
        original = tmp_path / "original.tar"
        original.write_bytes(b"fixture")
        os.link(original, path)
    with pytest.raises((producer.BuildRejected, contract.ArtifactRejected)):
        producer._install_and_scan(
            images=inventory(ctx),
            temp_root=tmp_path,
            env={},
            cwd=tmp_path,
            runner=lambda *args, **kwargs: pytest.fail("archive rejection must precede execution"),
            services=producer.ROMBUILDER_SERVICES,
            archive_inputs={"connector-rombuilder": path},
        )


def test_controller_registry_auth_failure_does_not_build_or_echo_upstream(tmp_path):
    calls = []

    def runner(command, **kwargs):
        calls.append(command)
        return subprocess.CompletedProcess(command, 1, "", "unauthorized fixture-sensitive-value")

    with pytest.raises(producer.BuildRejected) as error:
        producer._build_and_publish_connector(
            root=tmp_path,
            revision=REVISION,
            tree=TREE,
            epoch="1700000000",
            built_at=context()["builtAt"],
            tag=contract.controller_tag("connector-ingestion", REVISION, BUILD_ID),
            service="connector-ingestion",
            env={},
            cwd=tmp_path,
            runner=runner,
        )
    assert len(calls) == 1 and "imagetools" in calls[0]
    assert "fixture-sensitive-value" not in str(error.value)


def test_entrypoint_errors_are_static_and_do_not_echo_private_inputs(monkeypatch, capsys):
    def rejected(build_id):
        raise producer.BuildRejected("fixture-sensitive-value")

    monkeypatch.setattr(controller, "run", rejected)
    assert controller.main(["--build-id", BUILD_ID]) == 1
    output = capsys.readouterr().out
    assert "fixture-sensitive-value" not in output
    result = json.loads(output)
    assert result["status"] == "rejected"
    assert result["reason"] == "controller_candidate_validation_failed"
    assert set(result) == {"status", "reason", "stage", "detail"}
    with pytest.raises(SystemExit):
        controller.main(["--build-id", BUILD_ID, "--registry-token", "fixture-sensitive-value"])
    assert capsys.readouterr().err == "controller_arguments_invalid\n"


@pytest.mark.parametrize("bad_config", [False, True])
def test_fixed_credential_port_never_inherits_or_returns_secret(tmp_path, monkeypatch, bad_config):
    monkeypatch.setattr(controller, "_bulk_workspace", lambda _work: tmp_path)
    config = tmp_path / "docker-config"
    config.mkdir()
    (config / "config.json").write_text("fixture")
    monkeypatch.setenv("DOCKER_HOST", "tcp://foreign")
    monkeypatch.setenv("DOCKER_CONFIG", "foreign-config")
    monkeypatch.setenv("GITHUB_RUN_ID", "fake-run")
    value = {"auths": {"gitea.example.com": {"auth": "fixture-sensitive-value"}}}
    if bad_config:
        value["credsStore"] = "foreign-executable"
    monkeypatch.setattr(controller, "_private_path", lambda *args, **kwargs: None)
    monkeypatch.setattr(
        controller, "_docker_credential_document", lambda *args: json.dumps(value).encode()
    )
    monkeypatch.setattr(
        controller,
        "_create_buildx_workspace",
        lambda work: pytest.fail("invalid credentials must precede directory mutation")
        if bad_config
        else work / "buildx",
    )
    if bad_config:
        with pytest.raises(contract.ArtifactRejected) as error:
            controller.private_environment(tmp_path)
        assert "fixture-sensitive-value" not in str(error.value)
    else:
        env = controller.private_environment(tmp_path)
        assert env["DOCKER_HOST"] == "unix:///var/run/docker.sock"
        assert env["DOCKER_CONFIG"] == str(config)
        assert env["BUILDX_CONFIG"] == str(tmp_path / "buildx")
        assert env["PATH"] == "/usr/bin:/bin"
        assert env["PYTHONDONTWRITEBYTECODE"] == "1"
        assert "GITHUB_RUN_ID" not in env
        assert "fixture-sensitive-value" not in json.dumps(env)


class _CredentialSyscalls:
    """Bounded descriptor port; real fixture files, no global OS monkeypatch."""

    O_RDONLY = 0
    O_NOFOLLOW = 0x10000
    O_DIRECTORY = 0x20000
    O_NONBLOCK = 0x40000

    def __init__(self, config, fault=None):
        self.config = config
        self.fault = fault
        self.descriptors = {}
        self.opened = []
        self.closed = []
        self.read_names = []
        self.offsets = {}
        self.after_read = False
        self.list_calls = 0
        if fault == "missing_nofollow":
            self.O_NOFOLLOW = None

    def _info(self, path, *, descriptor=False):
        actual = path.lstat()
        fields = {
            name: getattr(actual, name)
            for name in (
                "st_dev",
                "st_ino",
                "st_mode",
                "st_uid",
                "st_gid",
                "st_nlink",
                "st_size",
                "st_mtime_ns",
                "st_ctime_ns",
            )
        }
        fields.update(st_uid=0, st_gid=0)
        fields["st_mode"] = (
            (stat.S_IFDIR | 0o700) if path == self.config else (stat.S_IFREG | 0o600)
        )
        if path.name == ".token_seed":
            if self.fault == "permission":
                fields["st_mode"] = stat.S_IFREG | 0o644
            elif self.fault == "owner":
                fields["st_uid"] = 10001
            elif self.fault == "symlink":
                fields["st_mode"] = stat.S_IFLNK | 0o600
            elif self.fault == "hardlink":
                fields["st_nlink"] = 2
            elif self.fault == "oversize":
                fields["st_size"] = 16 * 1024 + 1
            elif self.fault == "empty_seed":
                fields["st_size"] = 0
            elif self.fault == "leaf_open_race" and descriptor:
                fields["st_ino"] += 1
        if path.name == ".token_seed.lock" and self.fault == "nonempty_lock":
            fields["st_size"] = 1
        if (
            self.after_read
            and self.fault
            and self.fault.startswith("leaf_race_")
            and path.name == ".token_seed"
        ):
            fields[self.fault.removeprefix("leaf_race_")] += 1
        if (
            self.after_read
            and self.fault
            and self.fault.startswith("parent_race_")
            and path == self.config
        ):
            fields[self.fault.removeprefix("parent_race_")] += 1
        return SimpleNamespace(**fields)

    def lstat(self, path):
        return self._info(Path(path))

    def fstat(self, descriptor):
        return self._info(self.descriptors[descriptor], descriptor=True)

    def open(self, target, flags, *, dir_fd=None):
        if dir_fd is None:
            assert target == self.config
            assert flags == self.O_DIRECTORY | self.O_NOFOLLOW
            path = target
        else:
            assert flags == self.O_NOFOLLOW | self.O_NONBLOCK
            assert self.descriptors[dir_fd] == self.config
            path = self.config / target
        descriptor = 100 + len(self.opened)
        self.opened.append(descriptor)
        self.descriptors[descriptor] = path
        self.offsets[descriptor] = 0
        return descriptor

    def listxattr(self, descriptor):
        path = self.descriptors[descriptor]
        if (self.fault == "parent_acl" and path == self.config) or (
            path.name == ".token_seed"
            and (self.fault == "leaf_acl" or (self.fault == "late_acl" and self.after_read))
        ):
            return ["system.posix_acl_access"]
        return []

    def listdir(self, descriptor):
        assert self.descriptors[descriptor] == self.config
        self.list_calls += 1
        names = [path.name for path in self.config.iterdir()]
        if self.fault == "unknown_leaf" or (
            self.fault == "late_unknown_leaf" and self.list_calls > 1
        ):
            names.append("foreign-helper")
        return names

    def stat(self, name, *, dir_fd, follow_symlinks):
        assert self.descriptors[dir_fd] == self.config and follow_symlinks is False
        return self._info(self.config / name)

    def read(self, descriptor, count):
        path = self.descriptors[descriptor]
        assert path.name == "config.json", "seed and lock contents must never be read"
        if self.fault == "read_error":
            raise OSError("fixture-sensitive-value")
        self.read_names.append(path.name)
        data = path.read_bytes()
        position = self.offsets[descriptor]
        self.offsets[descriptor] += count
        self.after_read = True
        return data[position : position + count]

    def close(self, descriptor):
        self.closed.append(descriptor)
        del self.descriptors[descriptor]
        if self.fault == "close_error":
            raise OSError("fixture-sensitive-value")


def _native_credential_fixture(work, companions=(".token_seed", ".token_seed.lock")):
    config = work / "docker-config"
    config.mkdir(mode=0o700)
    value = {"auths": {producer.REGISTRY: {"auth": "fixture-sensitive-value"}}}
    (config / "config.json").write_text(json.dumps(value), encoding="utf-8")
    for name in companions:
        (config / name).write_bytes(b"x" * 74 if name == ".token_seed" else b"")
    for path in config.iterdir():
        path.chmod(0o600)
    return config


@pytest.mark.parametrize(
    "companions", [(), (".token_seed",), (".token_seed.lock",), (".token_seed", ".token_seed.lock")]
)
def test_native_docker_companions_validate_without_reading_contents(
    tmp_path, monkeypatch, companions
):
    config = _native_credential_fixture(tmp_path, companions)
    port = _CredentialSyscalls(config)
    monkeypatch.setattr(controller, "_credential_os", port)
    controller._validate_docker_credentials(tmp_path)
    assert port.read_names and set(port.read_names) == {"config.json"}
    assert not port.descriptors and sorted(port.opened) == sorted(port.closed)
    assert set(path.name for path in config.iterdir()) == {"config.json", *companions}
    assert not (tmp_path / "buildx").exists()


@pytest.mark.parametrize("size", [1, 16 * 1024])
def test_native_seed_supports_bounded_registry_growth(tmp_path, monkeypatch, size):
    config = _native_credential_fixture(tmp_path)
    (config / ".token_seed").write_bytes(b"x" * size)
    port = _CredentialSyscalls(config)
    monkeypatch.setattr(controller, "_credential_os", port)
    controller._validate_docker_credentials(tmp_path)
    assert set(port.read_names) == {"config.json"}


@pytest.mark.parametrize("fault", ["read_error", "close_error"])
def test_native_credential_syscall_errors_are_redacted_in_tracebacks(tmp_path, monkeypatch, fault):
    config = _native_credential_fixture(tmp_path)
    port = _CredentialSyscalls(config, fault)
    monkeypatch.setattr(controller, "_credential_os", port)
    with pytest.raises(contract.ArtifactRejected) as error:
        controller._validate_docker_credentials(tmp_path)
    assert "fixture-sensitive-value" not in "".join(traceback.format_exception(error.value))
    assert not port.descriptors and sorted(port.opened) == sorted(port.closed)


@pytest.mark.parametrize(
    "fault",
    [
        "permission",
        "owner",
        "symlink",
        "hardlink",
        "oversize",
        "empty_seed",
        "nonempty_lock",
        "parent_acl",
        "leaf_acl",
        "late_acl",
        "unknown_leaf",
        "late_unknown_leaf",
        "leaf_open_race",
        "missing_nofollow",
        *[
            f"leaf_race_{field}"
            for field in (
                "st_dev",
                "st_ino",
                "st_mode",
                "st_uid",
                "st_gid",
                "st_nlink",
                "st_size",
                "st_mtime_ns",
                "st_ctime_ns",
            )
        ],
        *[
            f"parent_race_{field}"
            for field in ("st_dev", "st_ino", "st_mode", "st_size", "st_mtime_ns", "st_ctime_ns")
        ],
    ],
)
def test_native_docker_companion_metadata_races_and_unknown_files_deny(
    tmp_path, monkeypatch, fault
):
    config = _native_credential_fixture(tmp_path)
    port = _CredentialSyscalls(config, fault)
    monkeypatch.setattr(controller, "_credential_os", port)
    monkeypatch.setattr(
        controller, "_create_buildx_workspace", lambda *args: pytest.fail("reject before mutation")
    )
    with pytest.raises(contract.ArtifactRejected) as error:
        controller.private_environment(tmp_path)
    assert "fixture-sensitive-value" not in str(error.value)
    assert not port.descriptors and sorted(port.opened) == sorted(port.closed)
    assert not (tmp_path / "buildx").exists()


@pytest.mark.parametrize("invalid_after_toolchain", [False, True])
def test_recheck_validates_native_files_after_toolchain_without_recreating_buildx(
    tmp_path, monkeypatch, invalid_after_toolchain
):
    monkeypatch.setattr(controller, "_bulk_workspace", lambda _work: tmp_path)
    ctx = context()
    config = _native_credential_fixture(tmp_path, ())
    (tmp_path / "buildx").mkdir()
    port = _CredentialSyscalls(config)
    monkeypatch.setattr(controller, "_credential_os", port)
    monkeypatch.setattr(
        controller,
        "_create_buildx_workspace",
        lambda *args: pytest.fail("recheck must be readonly"),
    )
    monkeypatch.setattr(controller, "_validate_source", lambda *args: None)
    monkeypatch.setattr(controller, "_read_private_json", lambda *args: json.dumps(ctx).encode())
    calls = []

    def toolchain(*args, **kwargs):
        calls.append("toolchain")
        (config / ".token_seed").write_bytes(b"x" * 74)
        (config / ".token_seed.lock").write_bytes(b"unsafe" if invalid_after_toolchain else b"")

    monkeypatch.setattr(controller, "_check_toolchain", toolchain)
    if invalid_after_toolchain:
        with pytest.raises(contract.ArtifactRejected):
            controller._recheck(ctx, tmp_path, tmp_path, {}, runner=None)
    else:
        controller._recheck(ctx, tmp_path, tmp_path, {}, runner=None)
        controller._recheck(ctx, tmp_path, tmp_path, {}, runner=None)
    assert calls and not port.descriptors
    assert set(port.read_names) == {"config.json"}
    assert (tmp_path / "buildx").is_dir()


def test_recheck_rejects_unsafe_credentials_before_toolchain(tmp_path, monkeypatch):
    config = _native_credential_fixture(tmp_path)
    monkeypatch.setattr(controller, "_credential_os", _CredentialSyscalls(config, "leaf_acl"))
    monkeypatch.setattr(
        controller,
        "_check_toolchain",
        lambda *args, **kwargs: pytest.fail("unsafe credentials must precede external calls"),
    )
    with pytest.raises(contract.ArtifactRejected):
        controller._recheck(context(), tmp_path, tmp_path, {}, runner=None)


@pytest.mark.skipif(
    os.name != "posix", reason="requires native root POSIX directory FDs and ACL inspection"
)
@pytest.mark.parametrize("mutation", [None, "symlink", "hardlink", "mode", "nonempty_lock"])
def test_native_root_posix_docker_credential_companions(tmp_path, mutation):
    if os.geteuid() != 0 or not hasattr(os, "listxattr"):
        pytest.skip("requires native root POSIX directory FDs and ACL inspection")
    config = _native_credential_fixture(tmp_path)
    seed = config / ".token_seed"
    if mutation == "symlink":
        seed.unlink()
        seed.symlink_to(config / "config.json")
    elif mutation == "hardlink":
        seed.unlink()
        os.link(config / "config.json", seed)
    elif mutation == "mode":
        seed.chmod(0o644)
    elif mutation == "nonempty_lock":
        (config / ".token_seed.lock").write_bytes(b"x")
    if mutation:
        with pytest.raises(contract.ArtifactRejected):
            controller._validate_docker_credentials(tmp_path)
    else:
        controller._validate_docker_credentials(tmp_path)


class _BuildxSyscalls:
    """Only the new directory port is simulated; mkdir operates on a fresh tmp_path."""

    O_RDONLY = 0
    O_NOFOLLOW = 0x10000
    O_DIRECTORY = 0x20000

    def __init__(self, work, fault=None):
        self.work = work
        self.fault = fault
        self.descriptors = {}
        self.opened = []
        self.closed = []
        self.created = False
        self.replaced = False
        if fault == "missing_nofollow":
            self.O_NOFOLLOW = None
        if fault == "missing_directory":
            self.O_DIRECTORY = None
        if fault == "missing_acl":
            self.listxattr = None

    def lstat(self, path):
        path = Path(path)
        values = list(path.lstat())
        values[0] = stat.S_IFDIR | 0o700
        values[4] = 0
        if path == self.work and self.fault == "parent_mode":
            values[0] = stat.S_IFDIR | 0o755
        if path == self.work and self.fault == "parent_owner":
            values[4] = 10001
        if self.replaced and (
            path == self.work or (path.name == "buildx" and self.fault == "child_replacement")
        ):
            values[1] += 1
        return os.stat_result(values)

    def fstat(self, descriptor):
        return self.descriptors[descriptor][1]

    def listxattr(self, target, **kwargs):
        path = self.descriptors[target][0] if isinstance(target, int) else Path(target)
        if self.fault == "parent_fd_acl" and isinstance(target, int) and path == self.work:
            return ["system.posix_acl_access"]
        if self.fault == "parent_acl" and path == self.work:
            return ["system.posix_acl_default"]
        if self.fault == "child_acl" and path.name == "buildx":
            return ["system.posix_acl_access"]
        return []

    def open(self, target, flags, *, dir_fd=None):
        assert flags == self.O_RDONLY | self.O_NOFOLLOW | self.O_DIRECTORY
        if dir_fd is not None:
            assert target == "buildx" and dir_fd in self.descriptors
            path = self.descriptors[dir_fd][0] / target
            if self.fault == "child_open":
                raise OSError("fixture-sensitive-value")
        else:
            assert target == self.work
            path = target
        descriptor = 100 + len(self.opened)
        self.descriptors[descriptor] = (path, self.lstat(path))
        self.opened.append(descriptor)
        if self.fault == "parent_replacement_before_mkdir" or (
            self.fault == "child_replacement" and dir_fd is not None
        ):
            self.replaced = True
        return descriptor

    def mkdir(self, name, mode, *, dir_fd):
        assert name == "buildx" and mode == 0o700
        assert dir_fd in self.descriptors
        if self.fault in {"existing_directory", "existing_symlink", "mkdir_failure"}:
            raise OSError("fixture-sensitive-value")
        (self.descriptors[dir_fd][0] / name).mkdir(mode=mode)
        self.created = True
        if self.fault == "parent_replacement_after_mkdir":
            self.replaced = True

    def stat(self, name, *, dir_fd, follow_symlinks):
        assert name == "buildx" and follow_symlinks is False
        return self.lstat(self.descriptors[dir_fd][0] / name)

    def close(self, descriptor):
        self.closed.append(descriptor)
        del self.descriptors[descriptor]
        if self.fault == "close_failure":
            raise OSError("fixture-sensitive-value")


def test_buildx_workspace_creates_fresh_child_after_valid_credentials(tmp_path, monkeypatch):
    monkeypatch.setattr(controller, "_bulk_workspace", lambda _work: tmp_path)
    config = tmp_path / "docker-config"
    config.mkdir()
    (config / "config.json").write_text("fixture")
    value = {"auths": {producer.REGISTRY: {"auth": "fixture-sensitive-value"}}}
    port = _BuildxSyscalls(tmp_path)
    monkeypatch.setattr(controller, "_buildx_os", port)
    monkeypatch.setattr(controller, "_private_path", lambda *args, **kwargs: None)
    monkeypatch.setattr(
        controller, "_docker_credential_document", lambda *args: json.dumps(value).encode()
    )
    assert not (tmp_path / "buildx").exists()
    environment = controller.private_environment(tmp_path)
    assert (tmp_path / "buildx").is_dir() and port.created
    assert environment["BUILDX_CONFIG"] == str(tmp_path / "buildx")
    assert set(config.iterdir()) == {config / "config.json"}
    assert not port.descriptors and port.closed == list(reversed(port.opened))
    with pytest.raises(contract.ArtifactRejected):
        controller.private_environment(tmp_path)
    assert not port.descriptors


@pytest.mark.parametrize(
    "fault",
    [
        "existing_directory",
        "existing_symlink",
        "parent_mode",
        "parent_owner",
        "parent_acl",
        "parent_fd_acl",
        "child_acl",
        "parent_replacement_before_mkdir",
        "parent_replacement_after_mkdir",
        "child_replacement",
        "missing_nofollow",
        "missing_directory",
        "missing_acl",
        "mkdir_failure",
        "child_open",
        "close_failure",
    ],
)
def test_buildx_workspace_denies_unsafe_inputs_and_closes_descriptors(tmp_path, monkeypatch, fault):
    port = _BuildxSyscalls(tmp_path, fault)
    monkeypatch.setattr(controller, "_buildx_os", port)
    monkeypatch.setattr(
        controller,
        "_check_toolchain",
        lambda *args, **kwargs: pytest.fail("no external calls before reject"),
    )
    with pytest.raises(contract.ArtifactRejected) as error:
        controller._create_buildx_workspace(tmp_path)
    assert "fixture-sensitive-value" not in str(error.value)
    assert not port.descriptors
    assert sorted(port.closed) == sorted(port.opened)
    if fault in {
        "existing_directory",
        "existing_symlink",
        "parent_mode",
        "parent_owner",
        "parent_acl",
        "parent_fd_acl",
        "parent_replacement_before_mkdir",
        "missing_nofollow",
        "missing_directory",
        "missing_acl",
        "mkdir_failure",
    }:
        assert not port.created


@pytest.mark.skipif(
    os.name != "posix" or not hasattr(os, "geteuid"),
    reason="requires native root POSIX directory FDs and ACL inspection",
)
def test_native_root_posix_buildx_creation_and_existing_symlink_denial(tmp_path):
    if os.geteuid() != 0 or not hasattr(os, "listxattr"):
        pytest.skip("requires native root POSIX directory FDs and ACL inspection")
    tmp_path.chmod(0o700)
    child = controller._create_buildx_workspace(tmp_path)
    assert child == tmp_path / "buildx" and stat.S_IMODE(child.stat().st_mode) == 0o700
    with pytest.raises(contract.ArtifactRejected):
        controller._create_buildx_workspace(tmp_path)
    linked_attempt = tmp_path / "linked-attempt"
    linked_attempt.mkdir(mode=0o700)
    (linked_attempt / "buildx").symlink_to(child, target_is_directory=True)
    with pytest.raises(contract.ArtifactRejected):
        controller._create_buildx_workspace(linked_attempt)


def _pin_controller_security_bases(monkeypatch):
    for service in producer.SECURITY_BASE_SERVICES:
        tag = contract.controller_tag(service, REVISION, BUILD_ID)
        monkeypatch.setitem(producer.EXTERNAL_IMAGES, service, (tag + "@sha256:" + "e" * 64, tag))


def test_core_historical_security_pins_deny_before_work_or_external_calls(tmp_path, monkeypatch):
    publication = json.loads(
        (
            Path(__file__).resolve().parents[1] / "evidence/WP-400/SECURITY_BASE_PUBLICATION.json"
        ).read_text(encoding="utf-8")
    )
    historical = {row["service"]: row for row in publication["preparedImages"]}
    assert set(historical) == set(producer.SECURITY_BASE_SERVICES)
    for service in producer.SECURITY_BASE_SERVICES:
        row = historical[service]
        monkeypatch.setitem(producer.EXTERNAL_IMAGES, service, (row["imageRef"], row["archiveRef"]))
    with pytest.raises(contract.ArtifactRejected):
        controller.build_core(
            context(),
            tmp_path,
            tmp_path,
            {},
            runner=lambda *args, **kwargs: pytest.fail("no Docker before pin rejection"),
        )
    assert list(tmp_path.iterdir()) == []


@pytest.mark.parametrize(
    "failure",
    [
        "foreign",
        "wrong_service",
        "uuid_version",
        "uuid_uppercase",
        "digest",
        "revision",
        "archive",
        "missing",
        "mixed_build",
        "mixed_source",
    ],
)
@pytest.mark.parametrize("service", producer.SECURITY_BASE_SERVICES)
def test_core_security_pin_identity_gate_is_exact(tmp_path, monkeypatch, failure, service):
    _pin_controller_security_bases(monkeypatch)
    reference, archive = producer.EXTERNAL_IMAGES[service]
    if failure == "foreign":
        reference = reference.replace(producer.REGISTRY, "foreign.invalid")
    elif failure == "wrong_service":
        reference = reference.replace(f"/{service}:", "/other:")
    elif failure == "uuid_version":
        reference = reference.replace(BUILD_ID, BUILD_ID.replace("4333", "1333"))
    elif failure == "uuid_uppercase":
        reference = reference.replace(BUILD_ID, "AAAAAAAA-2222-4333-8444-555555555555")
    elif failure == "digest":
        reference = reference[:-1]
    elif failure == "revision":
        reference = reference.replace(REVISION, "a" * 39)
    elif failure == "mixed_build":
        other_build = "66666666-2222-4333-8444-555555555555"
        reference = reference.replace(BUILD_ID, other_build)
        archive = archive.replace(BUILD_ID, other_build)
    elif failure == "mixed_source":
        reference = reference.replace(REVISION, "f" * 40)
        archive = archive.replace(REVISION, "f" * 40)
    elif failure == "archive":
        archive += "@sha256:" + "e" * 64
    elif failure == "missing":
        monkeypatch.delitem(producer.EXTERNAL_IMAGES, service)
    if failure != "missing":
        monkeypatch.setitem(producer.EXTERNAL_IMAGES, service, (reference, archive))
    with pytest.raises(contract.ArtifactRejected):
        controller.build_core(
            context(),
            tmp_path,
            tmp_path,
            {},
            runner=lambda *args, **kwargs: pytest.fail("no Docker before pin rejection"),
        )
    assert list(tmp_path.iterdir()) == []


@pytest.mark.parametrize(
    "failure",
    [
        None,
        "scanner",
        "context_changed",
        "toolchain_changed",
        "ingestion_high",
        "ingestion_unfixed_high",
        "ingestion_secret",
        "ingestion_stale_db",
        "runtime",
    ],
)
def test_core_orchestration_publishes_only_after_all_fixed_ports_verify(
    tmp_path, monkeypatch, failure
):
    _pin_controller_security_bases(monkeypatch)
    ctx = context()
    images = inventory(ctx)
    evidence_root = tmp_path / "evidence"
    evidence_root.mkdir()
    reports = report_fixture(evidence_root, ctx, images)
    events = []
    work = tmp_path / "attempt"
    work.mkdir()
    bulk = tmp_path / "bulk"
    bulk.mkdir()
    monkeypatch.setattr(
        controller,
        "_bulk_workspace",
        lambda path: bulk if path == work else pytest.fail("unexpected metadata workspace"),
    )

    def profile(*args, **kwargs):
        events.append("profile")
        if failure == "toolchain_changed" and events.count("profile") == 2:
            raise contract.ArtifactRejected("fixture engine changed")

    def scan(**kwargs):
        if kwargs["services"] == producer.INGESTION_SCAN_SERVICES:
            events.append("scan_ingestion")
            assert kwargs["temp_root"] == bulk / "build" / "prepublish-ingestion"
            assert set(kwargs["archive_inputs"]) == {"connector-ingestion"}
            evidence = report_fixture(kwargs["temp_root"], ctx, kwargs["images"])
            if failure in {"ingestion_high", "ingestion_unfixed_high"}:
                path = evidence / "vulnerability-connector-ingestion.json"
                value = json.loads(path.read_text())
                value["Results"][0]["Vulnerabilities"] = [
                    {
                        "Severity": "HIGH",
                        "FixedVersion": "" if failure == "ingestion_unfixed_high" else "fixed",
                    }
                ]
                path.write_text(json.dumps(value))
            elif failure == "ingestion_secret":
                path = evidence / "secret-connector-ingestion.json"
                value = json.loads(path.read_text())
                value["FindingCount"] = 1
                path.write_text(json.dumps(value))
            elif failure == "ingestion_stale_db":
                (evidence / "trivy-db-metadata.json").write_text(
                    json.dumps(
                        {"UpdatedAt": "2020-01-01T00:00:00Z", "DownloadedAt": ctx["builtAt"]}
                    )
                )
            return evidence
        events.append("scan")
        assert set(kwargs["archive_inputs"]) == set(images)
        if failure == "scanner":
            raise producer.BuildRejected("fixture scanner denial")
        return reports

    def publish(**kwargs):
        kwargs["before_publish"]({"imageId": images["connector-ingestion"]["imageId"]})
        events.append("publish_ingestion")
        assert kwargs["tag"] == contract.controller_tag("connector-ingestion", REVISION, BUILD_ID)
        return images["connector-ingestion"]["imageRef"], images["connector-ingestion"][
            "archiveRef"
        ]

    def export(images, path, *args, **kwargs):
        events.append("archive")
        assert kwargs["metadata"]["buildId"] == REVISION[:12]
        path.write_bytes(b"fixture normalized archive")

    built: list[str] = []

    def execute(command, **kwargs):
        if kwargs["stage"] == "controller_python_runtime_verify":
            events.append("python_runtime")
            if failure == "runtime":
                raise producer.BuildRejected("fixture runtime failure")
            return
        events.append("compose_build")
        # One service per BuildKit run bounds the producer's peak memory.
        assert command[:-1] == ["docker", "compose", "build", "--pull", "--progress", "plain"]
        built.append(command[-1])
        assert kwargs["stage"] == "compose_local_build"
        assert not any(name.startswith("GITHUB_") for name in kwargs["env"])

    monkeypatch.setattr(controller, "_check_toolchain", profile)
    monkeypatch.setattr(controller, "_validate_docker_credentials", lambda *args: None)
    monkeypatch.setattr(
        controller, "_validate_source", lambda *args: events.append("source_recheck")
    )
    final_context = (
        {**ctx, "controllerArtifactSha256": "f" * 64} if failure == "context_changed" else ctx
    )
    monkeypatch.setattr(
        controller, "_read_private_json", lambda *args: json.dumps(final_context).encode()
    )
    monkeypatch.setattr(
        controller,
        "_scan_archives",
        lambda selected, temp, *args, **kwargs: {
            service: temp / f"scan-{service}.tar" for service in selected
        },
    )
    monkeypatch.setattr(producer, "_render_compose", lambda *args, **kwargs: {})
    monkeypatch.setattr(
        producer,
        "_validate_local_refs",
        lambda *args: {s: images[s]["imageRef"] for s in producer.LOCAL_BUILD_SERVICES},
    )
    monkeypatch.setattr(producer, "_compose_base", lambda *args: ["docker", "compose"])
    monkeypatch.setattr(producer, "_execute", execute)
    monkeypatch.setattr(producer, "_inspect_image", lambda *args, **kwargs: {})
    monkeypatch.setattr(producer, "_validate_owned_image", lambda *args: None)
    monkeypatch.setattr(
        producer, "_build_contextforge", lambda *args, **kwargs: events.append("contextforge")
    )
    monkeypatch.setattr(producer, "_build_and_publish_connector", publish)
    monkeypatch.setattr(producer, "_collect_images", lambda *args, **kwargs: images)
    monkeypatch.setattr(producer, "_images_tar", export)
    monkeypatch.setattr(producer, "_install_and_scan", scan)
    if failure:
        with pytest.raises((contract.ArtifactRejected, producer.BuildRejected)):
            controller.build_core(ctx, tmp_path, work, {"HOME": str(bulk / "build")})
        assert not (bulk / "output").exists()
        if failure != "scanner":
            assert "publish_ingestion" not in events
        else:
            assert controller._current_stage == "scan_gate"
    else:
        manifest = controller.build_core(ctx, tmp_path, work, {"HOME": str(bulk / "build")})
        assert len(manifest["images"]) == 17 and len(manifest["reports"]) == 35
        assert len(list((bulk / "output").iterdir())) == 37
        assert built == list(producer.LOCAL_BUILD_SERVICES)
        assert controller._current_stage == "publish"
        assert events == [
            "profile",
            *["compose_build"] * len(producer.LOCAL_BUILD_SERVICES),
            "python_runtime",
            "contextforge",
            "scan_ingestion",
            "profile",
            "source_recheck",
            "publish_ingestion",
            "archive",
            "scan",
            "profile",
            "source_recheck",
        ]

    assert not any((work / leaf).exists() for leaf in ("build", "buildx", "output"))


@pytest.mark.parametrize("phase", ["security-bases", "rombuilder"])
@pytest.mark.parametrize("failure", [None, "scan", "unfixed_high", "runtime", "context", "pull"])
def test_security_and_rom_phases_use_real_helpers_and_gate_publication(
    tmp_path, monkeypatch, phase, failure
):
    ctx = context(phase)
    root = Path(__file__).resolve().parents[1]
    work = tmp_path / "attempt"
    work.mkdir()
    bulk = tmp_path / "bulk"
    bulk.mkdir()
    monkeypatch.setattr(
        controller,
        "_bulk_workspace",
        lambda path: bulk if path == work else pytest.fail("unexpected metadata workspace"),
    )
    events = []
    built = {}
    parent = {
        "config": {"User": "", "Entrypoint": ["fixture"], "Cmd": [], "Env": []},
        "imageId": "sha256:" + "a" * 64,
    }

    def runner(command, **kwargs):
        assert "GITHUB_RUN_ID" not in kwargs.get("env", {})
        if "--raw" in command:
            return subprocess.CompletedProcess(command, 1, "", f"ERROR: {command[-1]}: not found")
        if "imagetools" in command:
            service = next(s for s in contract.PHASE_SERVICES[phase] if f"/{s}:" in command[-1])
            digest = hashlib.sha256(("registry-manifest-" + service).encode()).hexdigest()
            return subprocess.CompletedProcess(
                command,
                0,
                json.dumps(
                    {
                        "digest": "sha256:" + digest,
                        "mediaType": "application/vnd.oci.image.manifest.v1+json",
                        "size": 100,
                    }
                ),
                "",
            )
        if command[1] == "build":
            tag = command[command.index("--tag") + 1]
            service = next(s for s in contract.PHASE_SERVICES[phase] if f"/{s}:" in tag)
            events.append("build:" + service)
            labels = dict(
                command[i + 1].split("=", 1)
                for i, value in enumerate(command)
                if value == "--label"
            )
            if phase == "security-bases":
                row = copy.deepcopy(parent)
                assert labels["org.itworx.security-base.parent"] == security.PARENT_IMAGES[service]
                row["config"]["Labels"] = labels
            else:
                metadata = {
                    "revision": REVISION,
                    "tree": TREE,
                    "buildId": REVISION[:12],
                    "builtAt": ctx["builtAt"],
                    "sourceDateEpoch": ctx["sourceDateEpoch"],
                }
                labels = {
                    key: metadata.get(value, value) for key, value in producer.OCI_LABELS.items()
                }
                labels["org.opencontainers.image.title"] = "itworx-mcp-hub-connector-rombuilder"
                row = {
                    "config": {
                        "User": "10001:10001",
                        "Entrypoint": ["python", "-m", "services.runtime"],
                        "Env": ["SERVICE_NAME=connector-rombuilder"],
                        "Labels": labels,
                    }
                }
            row["imageId"] = "sha256:" + hashlib.sha256(("config-" + service).encode()).hexdigest()
            built[tag] = row
        elif command[1] == "run":
            assert "--network" in command and command[command.index("--network") + 1] == "none"
            assert not any(
                flag in command for flag in ("--volume", "-v", "--mount", "--publish", "-p")
            )
            events.append("runtime")
            if failure == "runtime":
                return subprocess.CompletedProcess(command, 1, "fixture-secret", "fixture-secret")
        elif command[1:3] == ["image", "push"]:
            events.append("push")
        return subprocess.CompletedProcess(command, 0, "", "")

    def inspect(reference, *args, **kwargs):
        if reference in security.PARENT_IMAGES.values():
            return copy.deepcopy(parent)
        row = copy.deepcopy(built[reference.split("@", 1)[0]])
        if "@" in reference and failure == "pull":
            row["imageId"] = "sha256:" + "0" * 64
        return row

    def scan(**kwargs):
        events.append("scan")
        assert kwargs["services"] == contract.PHASE_SERVICES[phase]
        assert set(kwargs["archive_inputs"]) == set(contract.PHASE_SERVICES[phase])
        if failure == "scan":
            raise producer.BuildRejected("fixture-secret")
        reports = report_fixture(kwargs["temp_root"], ctx, kwargs["images"])
        if failure == "unfixed_high":
            service = contract.PHASE_SERVICES[phase][0]
            path = reports / f"vulnerability-{service}.json"
            report = json.loads(path.read_text())
            report["Results"][0]["Vulnerabilities"] = [{"Severity": "HIGH", "FixedVersion": ""}]
            path.write_text(json.dumps(report))
        return reports

    def export(images, path, *args, **kwargs):
        assert kwargs["services"] == contract.PHASE_SERVICES[phase]
        contract.validate_images(ctx, images)
        path.write_bytes(b"fixture normalized archive")

    def profile(*args, **kwargs):
        events.append("profile")

    monkeypatch.setattr(producer, "_inspect_image", inspect)
    monkeypatch.setattr(producer, "_install_and_scan", scan)
    monkeypatch.setattr(producer, "_images_tar", export)
    monkeypatch.setattr(security, "download_asset", lambda *args: None)
    monkeypatch.setattr(controller, "_check_toolchain", profile)
    monkeypatch.setattr(controller, "_validate_docker_credentials", lambda *args: None)
    monkeypatch.setattr(controller, "_validate_source", lambda *args: events.append("source"))
    changed = {**ctx, "controllerArtifactSha256": "d" * 64} if failure == "context" else ctx
    monkeypatch.setattr(
        controller, "_read_private_json", lambda *args: json.dumps(changed).encode()
    )
    monkeypatch.setattr(
        controller,
        "_scan_archives",
        lambda images, temp, *args, **kwargs: {s: temp / f"scan-{s}.tar" for s in images},
    )
    build = (
        controller.build_security_bases
        if phase == "security-bases"
        else controller.build_rombuilder
    )
    if failure:
        with pytest.raises((producer.BuildRejected, contract.ArtifactRejected)):
            build(ctx, root, work, {"HOME": str(bulk / "build")}, runner=runner)
        assert not (bulk / "output").exists()
        if failure != "pull":
            assert "push" not in events
    else:
        result = build(ctx, root, work, {"HOME": str(bulk / "build")}, runner=runner)
        count = len(contract.PHASE_SERVICES[phase])
        assert len(result["images"]) == count
        assert len(list((bulk / "output").iterdir())) == 2 * count + 3
        assert events.count("push") == count
        assert events.index("scan") < events.index("push")
        assert events.index("source") < events.index("push")
        for service, image in result["images"].items():
            assert image["imageRef"].endswith(
                "@sha256:" + hashlib.sha256(("registry-manifest-" + service).encode()).hexdigest()
            )
            assert image["imageId"] != image["imageRef"].split("@", 1)[1]
        assert not any(key.startswith("run") for key in result)

    assert not any((work / leaf).exists() for leaf in ("build", "buildx", "output"))


@pytest.mark.parametrize("mutation", ["foreign_parent", "alias_final", "dynamic_parent"])
def test_security_final_from_gate_precedes_every_external_operation(tmp_path, mutation):
    for service in producer.SECURITY_BASE_SERVICES:
        directory = tmp_path / security.RECIPE_ROOT / service
        directory.mkdir(parents=True)
        recipe = "FROM " + security.PARENT_IMAGES[service] + "\n"
        if service == "postgres":
            recipe = {
                "foreign_parent": "FROM foreign.invalid/postgres@sha256:" + "0" * 64 + "\n",
                "alias_final": recipe + "FROM previous-stage\n",
                "dynamic_parent": "ARG PARENT\nFROM ${PARENT}\n",
            }[mutation]
        (directory / "Dockerfile").write_text(recipe)
    with pytest.raises(producer.BuildRejected, match="final FROM"):
        security.prepare(
            root=tmp_path,
            temp_root=tmp_path,
            output=tmp_path / "output",
            env={},
            revision=REVISION,
            tree=TREE,
            epoch="1700000000",
            built_at=context()["builtAt"],
            controller_build_id=BUILD_ID,
            controller_scan=lambda images: pytest.fail("scan must not run"),
            before_publish=lambda: pytest.fail("publish must not run"),
            runner=lambda *args, **kwargs: pytest.fail("external operation must not run"),
        )


@pytest.mark.parametrize("mode", ["core", "security-bases", "rombuilder"])
def test_phase_entrypoints_reject_cross_phase_scope_before_work(tmp_path, mode):
    funcs = {
        "core": controller.build_core,
        "security-bases": controller.build_security_bases,
        "rombuilder": controller.build_rombuilder,
    }
    ctx = context("rombuilder" if mode == "core" else "core")
    with pytest.raises(contract.ArtifactRejected):
        funcs[mode](
            ctx,
            tmp_path,
            tmp_path,
            {},
            runner=lambda *args, **kwargs: pytest.fail("must not execute"),
        )
    assert not (tmp_path / "build").exists()


def test_controller_security_mode_cannot_mix_actions_identity(tmp_path):
    with pytest.raises(producer.BuildRejected, match="controller preparation mode"):
        security.prepare(
            root=tmp_path,
            temp_root=tmp_path,
            output=tmp_path / "output",
            env={},
            revision=REVISION,
            tree=TREE,
            epoch="1700000000",
            built_at=context()["builtAt"],
            run_id=42,
            attempt=1,
            controller_build_id=BUILD_ID,
            controller_scan=lambda images: tmp_path,
            before_publish=lambda: None,
            runner=lambda *args, **kwargs: pytest.fail("must not execute"),
        )


def test_python_runtime_probe_is_fixed_isolated_and_bounded(tmp_path):
    commands = []

    def runner(command, **kwargs):
        commands.append(command)
        assert kwargs["timeout"] == 90
        assert kwargs["stdout"] == kwargs["stderr"] == subprocess.DEVNULL
        return subprocess.CompletedProcess(command, 0)

    controller._verify_python_runtime(
        "connector-gitea", f"itworx-mcp-hub/connector-gitea:{REVISION}", {}, tmp_path, runner=runner
    )
    command = commands[0]
    assert command == [
        "docker",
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
        "/tmp:rw,noexec,nosuid,size=16m",  # noqa: S108 -- expected isolated container tmpfs.
        "--entrypoint",
        "python",
        f"itworx-mcp-hub/connector-gitea:{REVISION}",
        "-B",
        "-m",
        "scripts.verify_python_image_runtime",
    ]
    with pytest.raises(contract.ArtifactRejected):
        controller._verify_python_runtime(
            "connector-gitea", "foreign/image", {}, tmp_path, runner=runner
        )
    assert len(commands) == 1


@pytest.mark.parametrize("wrong_parent", [False, True])
def test_security_two_image_archive_normalizes_only_exact_parent_provenance(tmp_path, wrong_parent):
    ctx = context("security-bases")
    layer_stream = io.BytesIO()
    with tarfile.open(fileobj=layer_stream, mode="w:", format=tarfile.USTAR_FORMAT) as layer_tar:
        member = tarfile.TarInfo("fixture.txt")
        member.size = 7
        layer_tar.addfile(member, io.BytesIO(b"fixture"))
    layer = layer_stream.getvalue()
    layer_sha = hashlib.sha256(layer).hexdigest()
    members = {layer_sha: None, layer_sha + "/layer.tar": layer}
    manifest = []
    images = {}
    for service in producer.SECURITY_BASE_SERVICES:
        labels = {
            "org.itworx.security-base.repository": producer.REPOSITORY,
            "org.itworx.security-base.revision": REVISION,
            "org.itworx.security-base.tree": TREE,
            "org.itworx.security-base.built-at": ctx["builtAt"],
            "org.itworx.security-base.parent": "foreign"
            if wrong_parent
            else security.PARENT_IMAGES[service],
        }
        config = json.dumps(
            {
                "os": "linux",
                "architecture": "amd64",
                "config": {"User": "", "Labels": labels},
                "rootfs": {"type": "layers", "diff_ids": ["sha256:" + layer_sha]},
            }
        ).encode()
        image_id = "sha256:" + hashlib.sha256(config).hexdigest()
        config_name = image_id.split(":", 1)[1] + ".json"
        members[config_name] = config
        tag = contract.controller_tag(service, REVISION, BUILD_ID)
        images[service] = {
            "imageRef": tag + "@sha256:" + "d" * 64,
            "imageId": image_id,
            "archiveRef": tag,
        }
        manifest.append(
            {"Config": config_name, "RepoTags": [tag], "Layers": [layer_sha + "/layer.tar"]}
        )
    members["manifest.json"] = json.dumps(manifest).encode()
    raw = tmp_path / "raw.tar"
    with tarfile.open(raw, mode="w:", format=tarfile.USTAR_FORMAT) as archive:
        for name, data in members.items():
            member = tarfile.TarInfo(name)
            if data is None:
                member.type = tarfile.DIRTYPE
                archive.addfile(member)
            else:
                member.size = len(data)
                archive.addfile(member, io.BytesIO(data))
    output = tmp_path / "images.tar"
    metadata = {
        "revision": REVISION,
        "tree": TREE,
        "builtAt": ctx["builtAt"],
        "buildId": REVISION[:12],
        "sourceDateEpoch": ctx["sourceDateEpoch"],
    }
    if wrong_parent:
        with pytest.raises(producer.BuildRejected, match="parent provenance"):
            producer._normalize_docker_archive(
                raw, output, images, metadata=metadata, services=producer.SECURITY_BASE_SERVICES
            )
        assert not output.exists()
    else:
        producer._normalize_docker_archive(
            raw, output, images, metadata=metadata, services=producer.SECURITY_BASE_SERVICES
        )
        with tarfile.open(output, "r:") as archive:
            result = json.load(archive.extractfile("manifest.json"))
            assert len(result) == 2
            assert {row["RepoTags"][0] for row in result} == {
                image["archiveRef"] for image in images.values()
            }


@pytest.mark.parametrize("finding", [None, "fixed_high", "unfixed_high", "secret", "stale_db"])
def test_real_ingestion_publisher_cannot_push_until_individual_scan_passes(
    tmp_path, monkeypatch, finding
):
    ctx = context()
    root = Path(__file__).resolve().parents[1]
    tag = contract.controller_tag("connector-ingestion", REVISION, BUILD_ID)
    image_id = "sha256:" + "b" * 64
    local_images = {
        "connector-ingestion": {"imageRef": tag, "imageId": image_id, "archiveRef": tag}
    }
    evidence = report_fixture(tmp_path, ctx, local_images)
    if finding in {"fixed_high", "unfixed_high"}:
        path = evidence / "vulnerability-connector-ingestion.json"
        report = json.loads(path.read_text())
        report["Results"][0]["Vulnerabilities"] = [
            {
                "Severity": "HIGH",
                "FixedVersion": "1.2.3" if finding == "fixed_high" else "",
                "Description": "fixture-sensitive-output",
            }
        ]
        path.write_text(json.dumps(report))
    elif finding == "secret":
        path = evidence / "secret-connector-ingestion.json"
        report = json.loads(path.read_text())
        report["FindingCount"] = 1
        report["Results"] = [{"Secrets": [{"Match": "fixture-sensitive-output"}]}]
        path.write_text(json.dumps(report))
    elif finding == "stale_db":
        (evidence / "trivy-db-metadata.json").write_text(
            json.dumps({"UpdatedAt": "2020-01-01T00:00:00Z", "DownloadedAt": ctx["builtAt"]})
        )
    metadata = {
        "revision": REVISION,
        "tree": TREE,
        "buildId": REVISION[:12],
        "builtAt": ctx["builtAt"],
        "sourceDateEpoch": ctx["sourceDateEpoch"],
    }
    inspected = {
        "imageId": image_id,
        "config": {
            "User": "10001:10001",
            "Labels": {
                key: metadata.get(value, value) for key, value in producer.OCI_LABELS.items()
            },
        },
    }
    events = []

    def runner(command, **kwargs):
        if "--raw" in command:
            return subprocess.CompletedProcess(command, 1, "", f"ERROR: {command[-1]}: not found")
        if "imagetools" in command:
            return subprocess.CompletedProcess(
                command,
                0,
                json.dumps(
                    {
                        "digest": "sha256:" + "d" * 64,
                        "mediaType": "application/vnd.oci.image.manifest.v1+json",
                        "size": 123,
                    }
                ),
                "",
            )
        if command[1:3] == ["image", "push"]:
            events.append("push")
        return subprocess.CompletedProcess(command, 0, "", "")

    def scan(**kwargs):
        events.append("offline_scan")
        assert kwargs["services"] == ("connector-ingestion",)
        assert set(kwargs["archive_inputs"]) == {"connector-ingestion"}
        return evidence

    monkeypatch.setattr(producer, "_inspect_image", lambda *args, **kwargs: inspected)
    monkeypatch.setattr(producer, "_install_and_scan", scan)
    monkeypatch.setattr(
        controller,
        "_scan_archives",
        lambda *args, **kwargs: {"connector-ingestion": tmp_path / "scan-connector-ingestion.tar"},
    )

    def before_publish(built):
        controller._scan_connector_before_publish(
            ctx, "connector-ingestion", built, tmp_path, {}, root, runner=runner
        )
        events.append("scan_verified")

    arguments = dict(
        root=root,
        revision=REVISION,
        tree=TREE,
        epoch=ctx["sourceDateEpoch"],
        built_at=ctx["builtAt"],
        tag=tag,
        service="connector-ingestion",
        env={},
        cwd=root,
        runner=runner,
        before_publish=before_publish,
    )
    if finding:
        with pytest.raises(contract.ArtifactRejected) as error:
            producer._build_and_publish_connector(**arguments)
        assert events == ["offline_scan"]
        assert "fixture-sensitive-output" not in str(error.value)
    else:
        reference, _tag = producer._build_and_publish_connector(**arguments)
        assert reference == tag + "@sha256:" + "d" * 64
        assert events == ["offline_scan", "scan_verified", "push"]
    assert not (tmp_path / "output").exists()


@pytest.mark.parametrize(
    "phase,service",
    [
        ("security-bases", "connector-ingestion"),
        ("core", "connector-rombuilder"),
        ("core", "postgres"),
        ("rombuilder", "connector-ingestion"),
    ],
)
def test_prepublication_connector_scan_cannot_broaden_phase_scope(tmp_path, phase, service):
    with pytest.raises(contract.ArtifactRejected, match="connector scope"):
        controller._scan_connector_before_publish(
            context(phase),
            service,
            {"imageId": "sha256:" + "b" * 64},
            tmp_path,
            {},
            tmp_path,
            runner=lambda *args, **kwargs: pytest.fail("must not execute"),
        )
    assert set(contract.PHASE_SERVICES) == {"core", "security-bases", "rombuilder"}
