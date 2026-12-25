#!/usr/bin/env python3
"""Run the bounded, cross-platform repository verification gate."""

from __future__ import annotations

import argparse
import datetime as dt
import json
import os
import shutil
import subprocess
import sys
import sysconfig
import tomllib
from collections.abc import Callable, Mapping
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


OFFLINE = False
# The controller pre-merge profile has no network: package managers must use
# their pre-provisioned caches and fail instead of fetching anything.
OFFLINE_ENVIRONMENT = {
    "UV_OFFLINE": "1",
    "COREPACK_ENABLE_NETWORK": "0",
    "npm_config_offline": "true",
}


def child_environment(base: Mapping[str, str], *, offline: bool) -> dict[str, str]:
    env = dict(base)
    if offline:
        env.update(OFFLINE_ENVIRONMENT)
    return env


def run(label: str, command: list[str]) -> None:
    print(f"== {label} ==")
    result = subprocess.run(  # noqa: S603
        command, cwd=ROOT, check=False, env=child_environment(os.environ, offline=OFFLINE)
    )
    if result.returncode:
        raise SystemExit(result.returncode)


# Records of a passed run; keep the location and format stable for readers.
VERIFY_RECORD_DIR = "itworx-verify"


def _git_output(root: Path, *args: str) -> str | None:
    result = subprocess.run(  # noqa: S603 - fixed git argv
        ["git", *args],  # noqa: S607
        cwd=root,
        capture_output=True,
        text=True,
        check=False,
    )
    return result.stdout.strip() if result.returncode == 0 else None


def clean_tree(root: Path) -> str | None:
    """The committed tree the gate checks, or None while the checkout has local changes."""
    if _git_output(root, "status", "--porcelain", "--untracked-files=all") != "":
        return None
    return _git_output(root, "rev-parse", "HEAD^{tree}")


def record_pass(root: Path, tree: str | None) -> Path | None:
    """Record a pass for ``tree`` when the checkout still holds exactly that tree."""
    if tree is None or clean_tree(root) != tree:
        return None
    common = _git_output(root, "rev-parse", "--git-common-dir")
    commit = _git_output(root, "rev-parse", "HEAD")
    if common is None or commit is None:
        return None
    directory = (root / common).resolve() / VERIFY_RECORD_DIR
    directory.mkdir(parents=True, exist_ok=True)
    path = directory / f"{tree}.json"
    record = {
        "tree": tree,
        "commit": commit,
        "result": "pass",
        "offline": OFFLINE,
        "python": sys.version.split()[0],
        "verified_at": dt.datetime.now(dt.UTC).isoformat(timespec="seconds"),
    }
    path.write_text(json.dumps(record, indent=2) + "\n", encoding="utf-8")
    return path


def offline_preflight(
    root: Path,
    *,
    uv: str | None,
    pnpm: str | None,
    runner: Callable[..., subprocess.CompletedProcess[str]] = subprocess.run,
) -> list[str]:
    """Report every missing pre-provisioned input instead of letting a step fetch it."""

    errors: list[str] = []
    if uv is None:
        errors.append("offline verification requires the uv executable")
    if pnpm is None:
        errors.append("offline verification requires the pnpm executable")
    else:
        manager = json.loads((root / "package.json").read_text(encoding="utf-8"))
        expected = str(manager.get("packageManager", "")).removeprefix("pnpm@")
        result = runner(
            [pnpm, "--version"],
            cwd=root,
            check=False,
            capture_output=True,
            text=True,
            env=child_environment(os.environ, offline=True),
        )
        if result.returncode or result.stdout.strip() != expected:
            errors.append(f"offline verification requires pnpm {expected} already installed")
    if not (root / "node_modules" / ".modules.yaml").is_file():
        errors.append("offline verification requires a pre-installed workspace node_modules")
    if not (root / "apps" / "web" / "node_modules").is_dir():
        errors.append("offline verification requires a pre-installed apps/web/node_modules")
    return errors


def uv_command() -> str | None:
    resolved = shutil.which("uv")
    if resolved:
        return resolved
    candidates = [
        Path(sysconfig.get_path("scripts")) / "uv.exe",
        Path(sysconfig.get_path("scripts")) / "uv",
        Path.home()
        / "AppData"
        / "Roaming"
        / "Python"
        / f"Python{sys.version_info.major}{sys.version_info.minor}"
        / "Scripts"
        / "uv.exe",
    ]
    return next((str(path) for path in candidates if path.is_file()), None)


def validate_metadata() -> None:
    pyproject = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    package = json.loads((ROOT / "package.json").read_text(encoding="utf-8"))
    project = pyproject["project"]
    assert project["requires-python"] == ">=3.13,<3.14"
    assert "mcp==2.2.0" in project["dependencies"]
    assert package["private"] is True
    assert package["packageManager"] == "pnpm@10.33.0"
    assert package["workspaces"] == ["apps/*", "packages/*"]
    for relative in (
        "apps",
        "services",
        "connectors",
        "packages",
        "tests",
        "infrastructure",
        "evidence",
        "docs",
    ):
        assert (ROOT / relative).is_dir(), f"missing repository root: {relative}"
    for lockfile in ("uv.lock", "pnpm-lock.yaml"):
        assert (ROOT / lockfile).is_file(), f"missing lockfile: {lockfile}"
    print("Workspace metadata and lockfiles: PASS")


def main(argv: list[str] | None = None) -> int:
    global OFFLINE
    parser = argparse.ArgumentParser(description="Run the repository verification gate.")
    parser.add_argument(
        "--offline",
        action="store_true",
        help="never fetch packages or toolchains; fail if pre-provisioned inputs are missing",
    )
    OFFLINE = parser.parse_args(argv).offline
    if OFFLINE:
        errors = offline_preflight(ROOT, uv=uv_command(), pnpm=shutil.which("pnpm"))
        if errors:
            for error in errors:
                print(f"Offline preflight: {error}", file=sys.stderr)
            return 2
    tree = clean_tree(ROOT)
    validate_metadata()
    python_quality_files = [
        "packages/hub_policy/scope.py",
        "services/runtime/catalog_contracts.py",
        "services/runtime/component_health.py",
        "tests/test_auth_provider_outage.py",
        "tests/test_catalog_removal.py",
        "tests/test_connector_contracts.py",
        "tests/test_connector_output_contracts.py",
        "tests/test_control_api_signals.py",
        "tests/test_login_binding.py",
        "tests/test_policy_catalog_scope.py",
        "tests/test_service_logging.py",
        "tests/test_unraid_output_contract.py",
        "tests/test_web_security_headers.py",
        "services/runtime/project_reconcile.py",
        "services/runtime/reconcile_lock.py",
        "tests/test_project_reconcile.py",
        "tests/test_reconcile_lock.py",
        "scripts/check_regression_coverage.py",
        "services/runtime/platform_readiness.py",
        "services/runtime/platform_operations.py",
        "services/runtime/release_progress.py",
        "tests/test_platform_readiness.py",
        "tests/test_platform_operations.py",
        "tests/test_platform_release_progress.py",
        "tests/test_regression_coverage.py",
        "scripts/audit_projectbrain_contracts.py",
        "tests/test_projectbrain_contract_audit.py",
        "scripts/check_boundaries.py",
        "scripts/check_build_reproducibility.py",
        "scripts/verify.py",
        "services/docker_read_broker/broker.py",
        "services/docker_read_broker/server.py",
        "packages/hub_operations/backup.py",
        "scripts/create_manifest.py",
        "scripts/validate_pack.py",
        "tests/test_manifest_not_committed.py",
        "scripts/security_scan.py",
        "scripts/generate_sbom.py",
        "scripts/generate_image_sboms.py",
        "scripts/discover_unraid.py",
        "scripts/backup_state.py",
        "scripts/write_backup_status.py",
        "scripts/restore_state.py",
        "scripts/compose_release_check.py",
        "scripts/promotion_preflight.py",
        "scripts/publish_mcp_hub_ingestion.py",
        "scripts/build_mcp_hub_release_images.py",
        "scripts/build_mcp_hub_controller_images.py",
        "scripts/package_mcp_hub_controller_artifact.py",
        "scripts/verify_python_image_runtime.py",
        "tests/test_python_image_runtime.py",
        "scripts/prepare_release_security_bases.py",
        "scripts/postgres_candidate_restore_acceptance.py",
        "tests/test_verify_offline.py",
        "tests/test_verify_record.py",
        "scripts/package_mcp_hub_release_artifact.py",
        "scripts/export_release.py",
        "scripts/render_release_record.py",
        "scripts/verify_demo_token_flow.py",
        "scripts/draft_cve_exceptions.py",
        "scripts/check_cve_exceptions.py",
        "infrastructure/images/python-service/health_server.py",
        "infrastructure/images/observability/collector.py",
        "infrastructure/database/alembic/versions/0002_knowledge_search.py",
        "infrastructure/database/alembic/versions/0003_policy_trace.py",
        "infrastructure/database/alembic/versions/0004_audit_retention.py",
        "infrastructure/database/alembic/versions/0005_rombuilder_activation_checkpoint.py",
        "tests/test_auth.py",
        "tests/test_catalog.py",
        "tests/test_catalog_write_validation.py",
        "tests/test_rombuilder_activation_policy.py",
        "tests/test_rombuilder_activation_receipt.py",
        "tests/test_rombuilder_activation_receipt_v2.py",
        "tests/test_rombuilder_activation_guard_v2.py",
        "tests/test_rombuilder_managed_inputs.py",
        "tests/test_rombuilder_activation_runtime.py",
        "tests/test_rombuilder_activation_admission.py",
        "tests/test_rombuilder_activation_context.py",
        "tests/test_rombuilder_publication_hooks.py",
        "tests/test_rombuilder_dataplane_activation.py",
        "tests/test_rombuilder_activation_compose.py",
        "tests/test_rombuilder_connector.py",
        "tests/test_dataplane_router.py",
        "tests/test_knowledge_connector.py",
        "tests/test_gitea_connector.py",
        "tests/test_appops_connector.py",
        "tests/test_docker_read_broker.py",
        "tests/test_servicemap_inventory_broker.py",
        "tests/test_unraid_connector.py",
        "tests/test_wp110_governance.py",
        "tests/test_contextforge.py",
        "tests/test_contextforge_integration.py",
        "tests/test_bootstrap.py",
        "tests/test_compose.py",
        "tests/test_database_candidate_provenance.py",
        "tests/test_mcp_hub_ingestion_publisher.py",
        "tests/test_release_images_workflow.py",
        "tests/test_domain.py",
        "tests/test_migrations.py",
        "tests/test_rombuilder_activation_checkpoint.py",
        "tests/test_rombuilder_activation_checkpoint_postgres.py",
        "tests/test_persistence.py",
        "tests/test_postgres_acceptance.py",
        "tests/test_wp160_security.py",
        "tests/test_wp220_manifest.py",
        "tests/test_wp220_release_record.py",
        "tests/test_wp220_cve_exceptions.py",
        "tests/test_wp140_clients.py",
        "tests/test_wp230_authz.py",
        "tests/test_wp230_rbac.py",
        "tests/test_wp230_policy_simulate.py",
        "tests/test_wp230_ui_completion.py",
        "tests/test_wp270_functional_operations.py",
        "tests/test_backup_status_publisher.py",
        "tests/test_wp280_runtime_quality.py",
        "tests/test_operator_workspaces.py",
        "tests/test_operator_search.py",
        "tests/test_machine_client_provisioning.py",
        "tests/test_client_lifecycle_audit.py",
        "tests/test_e2e_harness.py",
        "tests/e2e/harness.py",
        "tests/e2e/tls.py",
        "tests/test_promotion_preflight.py",
        "tests/test_production_runtime.py",
        "packages/hub_runtime/__init__.py",
        "packages/hub_runtime/secret_files.py",
        "packages/hub_runtime/supervisor.py",
        "packages/hub_runtime/rombuilder_activation.py",
        "packages/hub_runtime/rombuilder_activation_guard.py",
        "packages/hub_runtime/rombuilder_managed_inputs.py",
        "packages/__init__.py",
        "packages/hub_core/__init__.py",
        "packages/hub_observability/__init__.py",
        "packages/hub_observability/telemetry.py",
        "packages/hub_operations/__init__.py",
        "packages/hub_operations/backup.py",
        "packages/hub_operations/recovery.py",
        "packages/hub_core/domain.py",
        "packages/hub_core/errors.py",
        "packages/hub_core/state_machines.py",
        "packages/hub_contracts/__init__.py",
        "packages/hub_contracts/dataplane.py",
        "packages/hub_policy/__init__.py",
        "packages/hub_policy/audit.py",
        "packages/hub_policy/engine.py",
        "packages/hub_policy/governance.py",
        "packages/hub_policy/rate_limit.py",
        "packages/connector_kit/__init__.py",
        "packages/connector_kit/contracts.py",
        "packages/connector_kit/knowledge.py",
        "packages/connector_kit/pagination.py",
        "packages/connector_kit/redaction.py",
        "packages/connector_kit/gitea.py",
        "packages/connector_kit/mobilityops.py",
        "packages/connector_kit/rombuilder_schemas.py",
        "packages/connector_kit/rombuilder.py",
        "services/__init__.py",
        "services/control_api/__init__.py",
        "services/control_api/authz.py",
        "services/control_api/clients/__init__.py",
        "services/control_api/clients/router.py",
        "services/control_api/clients/service.py",
        "services/observability/__init__.py",
        "services/observability/health.py",
        "services/control_api/policy/__init__.py",
        "services/control_api/policy/router.py",
        "services/control_api/policy/service.py",
        "services/dataplane_router/__init__.py",
        "services/dataplane_router/authz.py",
        "services/dataplane_router/errors.py",
        "services/dataplane_router/models.py",
        "services/dataplane_router/proxy.py",
        "services/dataplane_router/registry.py",
        "services/dataplane_router/router.py",
        "connectors/__init__.py",
        "connectors/knowledge/__init__.py",
        "connectors/knowledge/server.py",
        "connectors/gitea/__init__.py",
        "connectors/gitea/changesets.py",
        "connectors/gitea/fake.py",
        "connectors/gitea/merge_policy.py",
        "tests/test_gitea_protected_source_merge.py",
        "connectors/gitea/heavy_job_guard.py",
        "tests/test_gitea_heavy_job_guard.py",
        "tests/test_python_runtime_base_guard.py",
        "scripts/controller_source_tree.py",
        "tests/test_controller_source_tree.py",
        "connectors/gitea/server.py",
        "connectors/unraid/__init__.py",
        "connectors/unraid/client.py",
        "connectors/unraid/fake.py",
        "connectors/unraid/server.py",
        "connectors/mobilityops/__init__.py",
        "connectors/mobilityops/fake.py",
        "connectors/mobilityops/server.py",
        "connectors/rombuilder/__init__.py",
        "connectors/rombuilder/server.py",
        "services/control_api/persistence/__init__.py",
        "services/control_api/persistence/dataplane_source.py",
        "services/control_api/persistence/db.py",
        "services/control_api/persistence/models.py",
        "services/control_api/persistence/activation_checkpoints.py",
        "services/control_api/persistence/repositories.py",
        "services/control_api/persistence/seed.py",
        "services/control_api/knowledge/__init__.py",
        "services/control_api/knowledge/jobs.py",
        "services/control_api/knowledge/store.py",
        "services/control_api/gitea/__init__.py",
        "services/control_api/gitea/registry.py",
        "services/docker_read_broker/__init__.py",
        "services/docker_read_broker/broker.py",
        "services/docker_read_broker/server.py",
        "services/docker_read_broker/servicemap_issuer.py",
        "services/control_api/catalog/__init__.py",
        "services/control_api/catalog/loader.py",
        "services/control_api/catalog/models.py",
        "services/control_api/catalog/planner.py",
        "services/control_api/catalog/reconciler.py",
        "services/control_api/catalog/router.py",
        "services/control_api/catalog/store.py",
        "services/control_api/auth/__init__.py",
        "services/control_api/auth/bff.py",
        "services/control_api/auth/config.py",
        "services/control_api/auth/errors.py",
        "services/control_api/auth/fake_provider.py",
        "services/control_api/auth/machine.py",
        "services/control_api/auth/models.py",
        "services/control_api/auth/provider.py",
        "services/control_api/auth/router.py",
        "services/control_api/contextforge/__init__.py",
        "services/control_api/contextforge/client.py",
        "services/control_api/contextforge/errors.py",
        "services/control_api/contextforge/fake.py",
        "services/control_api/contextforge/models.py",
        "services/control_api/persistence/services.py",
        "services/runtime/__init__.py",
        "services/runtime/__main__.py",
        "services/runtime/common.py",
        "services/runtime/connector_gitea.py",
        "services/runtime/connector_appops.py",
        "services/runtime/gitea_operations_widget.py",
        "services/runtime/gitea_review_widget.py",
        "services/runtime/mcp_skills.py",
        "services/runtime/synthetic_monitor.py",
        "services/runtime/connector_knowledge.py",
        "services/runtime/connector_unraid.py",
        "services/runtime/connector_mobilityops.py",
        "services/runtime/connector_rombuilder.py",
        "services/runtime/rombuilder_activation_runtime.py",
        "services/runtime/rombuilder_activation_admission.py",
        "services/runtime/audit.py",
        "services/runtime/client_service.py",
        "services/runtime/control_api.py",
        "services/runtime/dataplane.py",
        "services/runtime/dispatch.py",
        "services/runtime/mcp_server.py",
        "services/runtime/workflow_prompts.py",
        "services/runtime/migrate.py",
        "services/runtime/state_sync.py",
        "services/runtime/web.py",
        "services/runtime/worker.py",
        "services/runtime/reconcile_cycle.py",
        "services/runtime/native_cycle.py",
        "services/runtime/native_launch.py",
        "tests/test_reconcile_cycle.py",
        "services/runtime/analytics_rollups.py",
        "services/runtime/audit_purge.py",
        "services/runtime/work_outcomes.py",
        "services/runtime/analytics_jobs.py",
        "services/runtime/analytics_export.py",
        "infrastructure/database/alembic/versions/0007_work_outcomes_rollups.py",
        "tests/test_audit_retention.py",
        "tests/test_analytics_postgres.py",
        "tests/test_analytics_rollups.py",
        "tests/test_audit_purge.py",
        "tests/test_work_outcomes.py",
        "tests/test_analytics_jobs.py",
        "tests/test_analytics_export.py",
    ]
    # Catalog, contracts and secret patterns first, before the slower gates.
    # PACK_MANIFEST.json is not committed (every PR conflicted on it); release
    # exports generate and verify their own (scripts/export_release.py).
    run(
        "Catalog, contracts and secret patterns",
        [sys.executable, "scripts/validate_pack.py"],
    )
    resolved_uv = uv_command()
    skipped: list[str] = []
    if resolved_uv:
        run("Python lockfile", [resolved_uv, "lock", "--check"])
    else:
        skipped = ["Python lockfile", "Python format", "Python lint", "Python types"]
        for label in skipped:
            print(f"{label}: SKIPPED (uv executable is not installed)")
    if resolved_uv:
        run(
            "Python format",
            [resolved_uv, "run", "--locked", "ruff", "format", "--check", *python_quality_files],
        )
        run("Python lint", [resolved_uv, "run", "--locked", "ruff", "check", "."])
        run(
            "Python types",
            [
                resolved_uv,
                "run",
                "--locked",
                "mypy",
                "--explicit-package-bases",
                "packages",
                "connectors",
                "services/control_api",
                "services/dataplane_router",
                "services/docker_read_broker",
                "services/observability",
                "services/runtime",
                "scripts/audit_projectbrain_contracts.py",
                "scripts/check_regression_coverage.py",
                "scripts/check_boundaries.py",
                "scripts/controller_source_tree.py",
                "scripts/check_build_reproducibility.py",
                "scripts/verify.py",
                "scripts/security_scan.py",
                "scripts/generate_sbom.py",
                "scripts/generate_image_sboms.py",
                "scripts/backup_state.py",
                "scripts/write_backup_status.py",
                "scripts/restore_state.py",
                "scripts/compose_release_check.py",
                "scripts/promotion_preflight.py",
                "scripts/publish_mcp_hub_ingestion.py",
                "scripts/build_mcp_hub_release_images.py",
                "scripts/build_mcp_hub_controller_images.py",
                "scripts/package_mcp_hub_controller_artifact.py",
                "scripts/verify_python_image_runtime.py",
                "scripts/prepare_release_security_bases.py",
                "scripts/postgres_candidate_restore_acceptance.py",
                "scripts/package_mcp_hub_release_artifact.py",
                "scripts/discover_unraid.py",
                "scripts/revoke_demo_token.py",
                "scripts/verify_demo_token_runtime.py",
                "scripts/verify_demo_token_flow.py",
                "scripts/export_release.py",
                "scripts/render_release_record.py",
                "scripts/draft_cve_exceptions.py",
                "scripts/check_cve_exceptions.py",
                "infrastructure/database/alembic/versions/0005_rombuilder_activation_checkpoint.py",
                "scripts/mcp_stdio_bridge.py",
            ],
        )
    run("Import boundaries", [sys.executable, "scripts/check_boundaries.py"])
    python_test_command = (
        [resolved_uv, "run", "--locked", "python", "-m", "pytest", "tests", "-q"]
        if resolved_uv
        else [sys.executable, "-m", "pytest", "tests", "-q"]
    )
    run("Python unit tests", python_test_command)
    run("Frontend typecheck", ["pnpm", "--filter", "@itworx-mcp-hub/web", "typecheck"])
    run("Frontend lint", ["pnpm", "--filter", "@itworx-mcp-hub/web", "lint"])
    run("Frontend unit tests", ["pnpm", "--filter", "@itworx-mcp-hub/web", "test"])
    run("Frontend build", ["pnpm", "--filter", "@itworx-mcp-hub/web", "build"])
    if skipped:
        print(f"Repository verification: INCOMPLETE, skipped {', '.join(skipped)}")
        print(
            "No verify record: a record needs a run of the whole gate; install uv and "
            "run again to deploy."
        )
        return 0
    print("Repository verification: PASS")
    recorded = record_pass(ROOT, tree)
    if recorded is None:
        print(
            "No verify record: the checkout had uncommitted changes, so a release will not "
            "accept this run; commit and run again to deploy."
        )
    else:
        print(f"Verify record for tree {tree}: {recorded}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
