"""Explicit operator policy replaces CI only for exact registered identities."""

from __future__ import annotations

import copy
import json
from uuid import uuid4

import pytest
from pydantic import ValidationError

from connectors.gitea import FakeGiteaServer, GiteaConnector
from connectors.gitea.merge_policy import (
    DRIFT_FIELDS,
    GiteaMergePolicy,
    MergePolicyRegistry,
    parse_merge_policies,
    policy_drift,
)
from packages.connector_kit import GiteaError
from tests.test_gitea_connector import OTHER_PROJECT_ID, connector, context


def policy(**changes):
    return GiteaMergePolicy.model_validate(
        {
            "owner": "acme",
            "name": "hub",
            "repository_id": 501,
            "default_branch": "main",
            "validation_mode": "protected_source",
            **changes,
        }
    )


def protected_connector(*, policies=None):
    original, fixture = connector(FakeGiteaServer(gitea_version="28.1.0"))
    fixture._repos["acme/hub"]["id"] = 501
    fixture._branch_protections["acme/hub"][0].update(
        branch_name="main",
        enable_status_check=False,
        status_check_contexts=[],
        enable_push=False,
        enable_force_push=False,
    )
    fixture._statuses = []
    fixture._action_run.update(conclusion="failure")
    result = GiteaConnector(
        original.client,
        original.registry,
        write_client=original.write_client,
        merge_policies=tuple(policies if policies is not None else [policy()]),
    )
    return result, fixture


def assert_no_merge(fixture):
    assert not any(path.endswith("/merge") for path in fixture.recorded_paths)
    assert fixture._pulls[0].get("merged") is not True


def test_protected_source_merges_without_actions_or_fabricated_success():
    instance, fixture = protected_connector()
    try:
        result = instance.pull_request_merge(context(), "hub-repository", 7, "e" * 40)["data"]
        assert result["merged"] is True
        assert result["validationRunId"] is None
        assert result["validationMode"] == "protected_source"
        evidence = result["auditEvidence"]
        assert evidence["validationMode"] == "protected_source"
        assert len(evidence["validationPolicyDigest"]) == 64
        assert evidence["validationRunId"] is None
        assert evidence["validationEvent"] is None
        assert evidence["validationConclusion"] is None
        assert evidence["requiredContext"] is None
        assert not any("/actions" in path for path in fixture.recorded_paths)
        body = next(body for body in fixture.recorded_bodies if "head_commit_id" in body)
        assert body["head_commit_id"] == "e" * 40
        assert body["force_merge"] is False
        assert body["delete_branch_after_merge"] is False
    finally:
        instance.client.close()


def test_missing_explicit_policy_keeps_the_existing_ci_gate():
    instance, fixture = protected_connector(policies=[])
    try:
        with pytest.raises(GiteaError) as captured:
            instance.pull_request_merge(context(), "hub-repository", 7, "e" * 40)
        assert captured.value.code == "GITEA_PROTECTION_DRIFT"
        assert_no_merge(fixture)
    finally:
        instance.client.close()


@pytest.mark.parametrize(
    "change",
    [
        {"id": 502},
        {"id": True},
        {"id": "501"},
        {"full_name": "other/hub"},
        {"default_branch": "production"},
    ],
)
def test_policy_requires_the_actual_repository_identity(change):
    instance, fixture = protected_connector()
    fixture._repos["acme/hub"].update(change)
    try:
        with pytest.raises(GiteaError) as captured:
            instance.pull_request_merge(context(), "hub-repository", 7, "e" * 40)
        assert captured.value.code == "GITEA_MERGE_POLICY_MISMATCH"
        assert_no_merge(fixture)
    finally:
        instance.client.close()


@pytest.mark.parametrize(
    "change",
    [
        {"branch_name": "*"},
        {"branch_name": "production"},
        {"enable_push": True},
        {"enable_force_push": True},
        {"enable_push": None},
        {"enable_force_push": None},
        {"enable_status_check": True},
        {"status_check_contexts": ["required"]},
        {"enable_push_whitelist": True},
        {"enable_force_push_allowlist": True},
        {"enable_bypass_allowlist": True},
        {"required_approvals": 1},
    ],
)
def test_protected_source_preserves_real_branch_and_review_requirements(change):
    instance, fixture = protected_connector()
    fixture._branch_protections["acme/hub"][0].update(change)
    try:
        with pytest.raises(GiteaError):
            instance.pull_request_merge(context(), "hub-repository", 7, "e" * 40)
        assert_no_merge(fixture)
    finally:
        instance.client.close()


def test_protected_source_preserves_blocking_review():
    instance, fixture = protected_connector()
    fixture._reviews.append({"id": 12, "state": "REQUEST_CHANGES", "user": {"login": "reviewer"}})
    try:
        with pytest.raises(GiteaError) as captured:
            instance.pull_request_merge(context(), "hub-repository", 7, "e" * 40)
        assert captured.value.code == "GITEA_BLOCKING_REVIEW"
        assert_no_merge(fixture)
    finally:
        instance.client.close()


@pytest.mark.parametrize("commit_id", [None, "d" * 40, "e" * 40])
def test_required_source_approval_is_bound_to_the_current_head(commit_id):
    instance, fixture = protected_connector()
    fixture._branch_protections["acme/hub"][0]["required_approvals"] = 1
    fixture._reviews.append(
        {
            "id": 12,
            "state": "APPROVED",
            "commit_id": commit_id,
            "user": {"login": "reviewer"},
        }
    )
    try:
        if commit_id == "e" * 40:
            result = instance.pull_request_merge(context(), "hub-repository", 7, "e" * 40)
            assert result["data"]["merged"] is True
        else:
            with pytest.raises(GiteaError) as captured:
                instance.pull_request_merge(context(), "hub-repository", 7, "e" * 40)
            assert captured.value.code == "GITEA_APPROVAL_REQUIRED"
            assert_no_merge(fixture)
    finally:
        instance.client.close()


def test_later_stale_review_does_not_reuse_an_older_current_head_approval():
    instance, fixture = protected_connector()
    fixture._branch_protections["acme/hub"][0]["required_approvals"] = 1
    fixture._reviews.extend(
        [
            {"id": 12, "state": "APPROVED", "commit_id": "e" * 40, "user": {"login": "reviewer"}},
            {"id": 13, "state": "APPROVED", "commit_id": "d" * 40, "user": {"login": "reviewer"}},
        ]
    )
    try:
        with pytest.raises(GiteaError) as captured:
            instance.pull_request_merge(context(), "hub-repository", 7, "e" * 40)
        assert captured.value.code == "GITEA_APPROVAL_REQUIRED"
        assert_no_merge(fixture)
    finally:
        instance.client.close()


@pytest.mark.parametrize("moving_ref", ["head", "base"])
def test_protected_source_retains_the_second_head_and_base_check(moving_ref):
    instance, fixture = protected_connector()
    original = instance.client.pull_request
    calls = 0

    def moving_pull(repository, number):
        nonlocal calls
        calls += 1
        value = copy.deepcopy(original(repository, number))
        if calls == 2:
            value[moving_ref]["sha"] = "f" * 40
        return value

    instance.client.pull_request = moving_pull
    try:
        with pytest.raises(GiteaError) as captured:
            instance.pull_request_merge(context(), "hub-repository", 7, "e" * 40)
        assert captured.value.code == "GITEA_CONCURRENT_MODIFICATION"
        assert_no_merge(fixture)
    finally:
        instance.client.close()


def test_policy_does_not_grant_a_foreign_project_access():
    instance, fixture = protected_connector()
    try:
        with pytest.raises(GiteaError):
            instance.pull_request_merge(context(OTHER_PROJECT_ID), "hub-repository", 7, "e" * 40)
        assert_no_merge(fixture)
    finally:
        instance.client.close()


@pytest.mark.parametrize(
    "change",
    [
        {"owner": "*"},
        {"name": "*"},
        {"repository_id": True},
        {"repository_id": "501"},
        {"repository_id": 1.0},
        {"repository_id": 0},
        {"default_branch": "../main"},
        {"default_branch": "refs//main"},
        {"validation_mode": "disabled"},
        {"force": True},
    ],
)
def test_operator_policy_has_a_closed_strict_schema(change):
    with pytest.raises(ValidationError):
        policy(**change)


def test_operator_policy_rejects_duplicate_or_conflicting_identities():
    with pytest.raises(ValueError):
        MergePolicyRegistry((policy(), policy(owner="ACME")))
    with pytest.raises(ValueError):
        MergePolicyRegistry((policy(), policy(name="renamed")))


def test_explicit_ci_policy_preserves_existing_ci_evidence():
    original, fixture = connector()
    fixture._repos["acme/hub"]["id"] = 501
    instance = GiteaConnector(
        original.client,
        original.registry,
        write_client=original.write_client,
        merge_policies=(policy(validation_mode="ci_v1"),),
    )
    try:
        result = instance.pull_request_merge(context(), "hub-repository", 7, "e" * 40)["data"]
        assert result["validationRunId"] == 42
        assert result["auditEvidence"]["validationConclusion"] == "success"
        assert result["auditEvidence"]["validationEvent"] == "pull_request"
    finally:
        instance.client.close()


@pytest.mark.parametrize("blocked", [False, True])
def test_protected_source_status_never_suggests_or_reads_actions(blocked):
    instance, fixture = protected_connector()
    fixture._branches.append({"name": "automation/workflows", "commit": {"id": "e" * 40}})
    if blocked:
        fixture._branch_protections["acme/hub"][0]["required_approvals"] = 1
    try:
        status = instance.change_status(context(), "hub-repository", "automation/workflows")["data"]
        assert status["validationState"] == "not-required"
        assert status["requiredPrValidationState"] == "not-required"
        assert status["validationMode"] == "protected_source"
        assert status["readyToMerge"] is not blocked
        assert status["terminal"] is True and status["pollAfterMs"] == 0
        assert status["validationRuns"] == []
        assert not any("validation" in action for action in status["nextActions"])
        assert not any("/actions" in path for path in fixture.recorded_paths)
        assert_no_merge(fixture)
    finally:
        instance.client.close()


@pytest.mark.parametrize("operation", ["dispatch", "ensure", "workspace", "governance"])
def test_protected_source_cannot_reintroduce_ci_through_other_tools(operation):
    instance, fixture = protected_connector()
    try:
        with pytest.raises(GiteaError) as captured:
            if operation == "dispatch":
                instance.validation_run(context(), "hub-repository", "automation/workflows", "full")
            elif operation == "ensure":
                instance.pull_request_validation_ensure(context(), "hub-repository", 7, "e" * 40)
            elif operation == "workspace":
                instance.workspace_run(context(), "hub-repository", "automation/workflows", "full")
            else:
                instance.branch_protection_ensure(context(), "hub-repository", "a" * 64)
        assert captured.value.code == "GITEA_CI_RETIRED"
        assert not any("/actions" in path for path in fixture.recorded_paths)
        assert fixture.recorded_bodies == []
        assert_no_merge(fixture)
    finally:
        instance.client.close()


_INVALID_CONFIG_CANARY = f"config-test-{uuid4()}"


@pytest.mark.parametrize(
    "raw",
    [
        json.dumps({"token": _INVALID_CONFIG_CANARY}),
        json.dumps([{"owner": _INVALID_CONFIG_CANARY}]),
        '[{"owner":"acme","owner":"other"}]',
        "[NaN]",
        "[]" + " " * 65536,
    ],
    ids=["wrong-shape", "missing-fields", "duplicate-key", "non-finite", "oversized"],
)
def test_managed_configuration_errors_do_not_echo_input(raw):
    with pytest.raises(ValueError) as captured:
        parse_merge_policies(raw)
    assert str(captured.value) == "GITEA_MERGE_VALIDATION_POLICIES_JSON is invalid"
    assert captured.value.__suppress_context__ is True
    assert _INVALID_CONFIG_CANARY not in str(captured.value)


def test_managed_configuration_is_optional_and_identity_bound():
    assert parse_merge_policies("[]") == ()
    parsed = parse_merge_policies(json.dumps([policy().model_dump()]))
    assert parsed == (policy(),)
    with pytest.raises(ValueError):
        parse_merge_policies(json.dumps([policy().model_dump()] * 2))


def test_policy_must_name_configured_write_owner():
    instance, _ = connector()
    try:
        with pytest.raises(ValueError, match="configured write owner"):
            GiteaConnector(
                instance.client,
                instance.registry,
                write_client=instance.write_client,
                write_owner="other",
                merge_policies=(policy(),),
            )
    finally:
        instance.client.close()


def test_runtime_rejects_bad_managed_policy_before_loading_other_configuration(monkeypatch):
    from services.runtime.connector_gitea import build_connector

    monkeypatch.setenv("GITEA_MERGE_VALIDATION_POLICIES_JSON", '{"secret":"never-leak-fixture"}')
    monkeypatch.delenv("GITEA_REPOSITORIES_JSON", raising=False)
    with pytest.raises(ValueError) as captured:
        build_connector()
    assert str(captured.value) == "GITEA_MERGE_VALIDATION_POLICIES_JSON is invalid"


def test_protected_source_health_does_not_report_retired_workflow_as_missing():
    instance, fixture = protected_connector()
    try:
        health = instance.repository_health(context(), "hub-repository")["data"]
        assert health["validationMode"] == "protected_source"
        assert health["validationWorkflowRequired"] is False
        assert health["validationWorkflowAvailable"] is None
        assert "validation-workflow-missing" not in health["findings"]
        assert not any("/actions" in path for path in fixture.recorded_paths)
    finally:
        instance.client.close()


def test_protected_source_workspace_and_reconcile_expose_actual_execution_boundary():
    instance, fixture = protected_connector()
    fixture._branches.append({"name": "automation/workflows", "commit": {"id": "e" * 40}})
    try:
        workspace = instance.workspace_status(context(), "hub-repository", "automation/workflows")[
            "data"
        ]
        assert workspace["execution"]["mode"] == "not-provided"
        assert workspace["execution"]["profiles"] == []
        assert workspace["execution"]["timeoutMinutes"] is None
        result = instance.change_reconcile(context(), "hub-repository", "automation/workflows")["data"]
        assert result["validationMode"] == "protected_source"
        assert result["recommendedNextAction"] == "review-and-merge"
        assert not any("/actions" in path for path in fixture.recorded_paths)
        assert_no_merge(fixture)
    finally:
        instance.client.close()


VERIFY_CONTEXT = "AppOps verify / pr"


def verify_status(state, *, status_id=1, created_at="2026-10-22T10:00:00Z", sha="e" * 40):
    return {
        "id": status_id,
        "status": state,
        "context": VERIFY_CONTEXT,
        "target_url": "",
        "description": f"{state} · receipt 0123456789ab",
        "created_at": created_at,
        "sha": sha,
    }


def test_policy_digest_is_unchanged_when_no_status_is_required():
    # Existing configured policies keep their recorded digest.
    assert policy().digest == policy(required_status_context=None).digest
    assert policy(required_status_context=VERIFY_CONTEXT).digest != policy().digest


@pytest.mark.parametrize("value", ["", "Managed validation / full (pull_request)", "any"])
def test_required_status_context_is_a_closed_allowlist(value):
    with pytest.raises(ValidationError):
        policy(required_status_context=value)


def test_required_verify_status_success_on_exact_head_allows_merge():
    instance, fixture = protected_connector(
        policies=[policy(required_status_context=VERIFY_CONTEXT)]
    )
    fixture._statuses = [verify_status("pending"), verify_status("success", status_id=2)]
    try:
        result = instance.pull_request_merge(context(), "hub-repository", 7, "e" * 40)["data"]
        assert result["merged"] is True
        assert result["auditEvidence"]["requiredContext"] == VERIFY_CONTEXT
        assert result["validationRunId"] is None
    finally:
        instance.client.close()


@pytest.mark.parametrize(
    ("statuses", "code"),
    [
        ([], "GITEA_PR_CHECK_MISSING"),
        ([verify_status("pending")], "GITEA_PR_CHECK_PENDING"),
        ([verify_status("failure")], "GITEA_PR_CHECK_FAILED"),
        ([verify_status("error")], "GITEA_PR_CHECK_FAILED"),
        (
            [verify_status("success"), verify_status("pending", status_id=2)],
            "GITEA_PR_CHECK_PENDING",
        ),
    ],
)
def test_required_verify_status_blocks_merge_unless_newest_is_success(statuses, code):
    instance, fixture = protected_connector(
        policies=[policy(required_status_context=VERIFY_CONTEXT)]
    )
    fixture._statuses = statuses
    try:
        with pytest.raises(GiteaError) as captured:
            instance.pull_request_merge(context(), "hub-repository", 7, "e" * 40)
        assert captured.value.code == code
        assert_no_merge(fixture)
    finally:
        instance.client.close()


def test_required_verify_status_is_reported_by_change_status():
    instance, fixture = protected_connector(
        policies=[policy(required_status_context=VERIFY_CONTEXT)]
    )
    fixture._branches.append({"name": "automation/workflows", "commit": {"id": "e" * 40}})
    fixture._statuses = [verify_status("pending")]
    try:
        status = instance.change_status(context(), "hub-repository", "automation/workflows")["data"]
        assert status["readyToMerge"] is False
        assert status["mergeEligibility"]["reason"] == "GITEA_PR_CHECK_PENDING"
        assert_no_merge(fixture)
    finally:
        instance.client.close()


@pytest.mark.parametrize(
    ("change", "fields"),
    [
        ({"default_branch": "master"}, ["default_branch"]),
        ({"id": 502}, ["repository_id"]),
        ({"full_name": "other/hub"}, ["full_name"]),
        ({"owner": {"login": "other"}}, ["owner"]),
        ({"id": 502, "default_branch": "master"}, ["repository_id", "default_branch"]),
    ],
)
def test_refusal_names_only_the_drifted_fields(change, fields):
    instance, fixture = protected_connector()
    fixture._repos["acme/hub"].update(change)
    try:
        with pytest.raises(GiteaError) as captured:
            instance.pull_request_merge(context(), "hub-repository", 7, "e" * 40)
        error = captured.value
        assert error.code == "GITEA_MERGE_POLICY_MISMATCH"
        assert str(error) == (
            "operator merge policy identity changed; drifted field(s): " + ", ".join(fields)
        )
        assert error.actual_state == "drifted:" + ",".join(fields)
        # Field names only: no pinned or live values (ids, owners, branches) leak.
        for value in ("502", "501", "master", "other", "acme"):
            assert value not in str(error)
            assert value not in error.actual_state
        if fields == ["default_branch"]:
            assert "correct default_branch" in error.recovery_hint
        else:
            assert "never auto-trusted" in error.recovery_hint
        assert_no_merge(fixture)
    finally:
        instance.client.close()


def test_changed_identity_is_never_auto_trusted_after_drift_check():
    instance, fixture = protected_connector()
    fixture._repos["acme/hub"].update(id=999, default_branch="master")
    try:
        report = instance.merge_policy_drift()
        assert report["status"] == "DRIFT"
        # The read-only check never re-pins: a merge is still refused afterwards.
        with pytest.raises(GiteaError) as captured:
            instance.pull_request_merge(context(), "hub-repository", 7, "e" * 40)
        assert captured.value.code == "GITEA_MERGE_POLICY_MISMATCH"
        assert instance.merge_policies.policies == (policy(),)
        assert_no_merge(fixture)
    finally:
        instance.client.close()


def test_policy_drift_lists_field_names_per_policy():
    metadata = {
        "id": 501,
        "full_name": "acme/hub",
        "name": "hub",
        "owner": {"login": "acme"},
        "default_branch": "main",
    }
    assert policy_drift(policy(), metadata) == ()
    assert policy_drift(policy(), {**metadata, "default_branch": "master"}) == ("default_branch",)
    assert policy_drift(policy(), {**metadata, "id": True}) == ("repository_id",)
    assert policy_drift(policy(), {**metadata, "owner": "acme"}) == ("owner",)
    assert set(policy_drift(policy(), {})) == set(DRIFT_FIELDS)


def test_drift_report_names_repositories_and_fields_without_values():
    pinned = (
        policy(),
        policy(name="ludarium", repository_id=502, default_branch="master"),
        policy(name="gone", repository_id=503),
        policy(name="flaky", repository_id=504),
    )
    live = {
        "hub": {"id": 501, "default_branch": "main"},
        "ludarium": {"id": 502, "default_branch": "main"},
    }

    def fetch(item):
        if item.name == "gone":
            raise GiteaError("GITEA_NOT_FOUND", "secret-upstream-detail-never-leak")
        if item.name == "flaky":
            raise RuntimeError("raw-exception-never-leak")
        return {
            **live[item.name],
            "full_name": f"acme/{item.name}",
            "name": item.name,
            "owner": {"login": "acme"},
        }

    report = MergePolicyRegistry(pinned).drift_report(fetch)
    assert report["status"] == "DRIFT"
    assert report["checkedPolicies"] == 4
    assert report["driftedRepositories"] == [
        {"repository": "acme/ludarium", "fields": ["default_branch"]}
    ]
    assert report["unverifiedRepositories"] == [
        {"repository": "acme/gone", "code": "GITEA_NOT_FOUND"},
        {"repository": "acme/flaky", "code": "GITEA_UNAVAILABLE"},
    ]
    rendered = json.dumps(report)
    assert "never-leak" not in rendered
    assert "master" not in rendered and '"main"' not in rendered
    assert MergePolicyRegistry().drift_report(fetch)["status"] == "NOT_CONFIGURED"


def test_drift_check_is_read_only_and_cached():
    instance, fixture = protected_connector()
    fixture._repos["acme/hub"]["default_branch"] = "master"
    try:
        first = instance.merge_policy_drift()
        assert first["status"] == "DRIFT"
        assert first["driftedRepositories"] == [
            {"repository": "acme/hub", "fields": ["default_branch"]}
        ]
        probes = fixture.recorded_paths.count("/api/v1/repos/acme/hub")
        assert probes == 1
        assert instance.merge_policy_drift() == first
        assert fixture.recorded_paths.count("/api/v1/repos/acme/hub") == probes
        assert fixture.recorded_bodies == []
    finally:
        instance.client.close()


def test_readiness_reports_drift_as_degraded_but_ready():
    instance, fixture = protected_connector()
    fixture._repos["acme/hub"]["default_branch"] = "master"
    try:
        pending = instance.readiness()
        assert pending["status"] == "ready"
        assert pending["mergePolicyDrift"]["status"] in {"PENDING", "DRIFT"}
        refresh = instance._policy_drift_refresh
        assert refresh is not None
        refresh.join(timeout=10)
        instance._readiness_cache = None
        snapshot = instance.readiness()
        assert snapshot["status"] == "ready"
        assert snapshot["subsystems"]["merge_policy"] == "DEGRADED"
        assert snapshot["mergePolicyDrift"]["driftedRepositories"] == [
            {"repository": "acme/hub", "fields": ["default_branch"]}
        ]
    finally:
        instance.client.close()


def test_readiness_and_selftest_without_policies_are_unchanged():
    instance, _ = protected_connector(policies=[])
    try:
        snapshot = instance.readiness()
        assert snapshot["subsystems"]["merge_policy"] == "NOT_CONFIGURED"
        assert instance._policy_drift_refresh is None
        names = {item["name"] for item in instance.selftest_run(context())["data"]["checks"]}
        assert "merge-policy-drift" not in names
    finally:
        instance.client.close()


@pytest.mark.parametrize(("branch", "status"), [("main", "PASS"), ("master", "FAIL")])
def test_selftest_surfaces_merge_policy_drift(branch, status):
    instance, fixture = protected_connector()
    fixture._repos["acme/hub"]["default_branch"] = branch
    try:
        result = instance.selftest_run(context())["data"]
        check = next(item for item in result["checks"] if item["name"] == "merge-policy-drift")
        assert check["status"] == status
        assert check["checkedPolicies"] == 1
        if status == "FAIL":
            assert "merge-policy-drift" in result["failedChecks"]
            assert check["driftedRepositories"] == [
                {"repository": "acme/hub", "fields": ["default_branch"]}
            ]
    finally:
        instance.client.close()
