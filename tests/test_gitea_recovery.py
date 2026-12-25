"""Governance floors, ambiguous merges, validation recovery and transport failures."""

from __future__ import annotations

import asyncio
import copy
import os
from typing import Any
from unittest.mock import PropertyMock, patch

import httpx
import pytest
from mcp.server.mcpserver.context import Context
from mcp.shared.exceptions import MCPError

from connectors.gitea import FakeGiteaServer, GiteaConnector
from packages.connector_kit import (
    GiteaClient,
    GiteaError,
    GiteaSettings,
    RegisteredRepository,
    StaticTokenProvider,
)
from tests.test_gitea_connector import PROJECT_ID, connector, context

HEAD = "e" * 40
REPOSITORY = RegisteredRepository(
    repository_ref="hub",
    project_id=PROJECT_ID,
    owner="acme",
    name="hub",
    source_uri="itworx-git://hub/hub",
    private=True,
)


@pytest.fixture(autouse=True)
def no_waiting(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("time.sleep", lambda _seconds: None)


def _client(handle: Any) -> GiteaClient:
    return GiteaClient(
        GiteaSettings(
            base_url="http://gitea.test",
            token_reference="docker-secret://gitea_mcp_token",  # noqa: S106
            allow_insecure_http_for_tests=True,
        ),
        StaticTokenProvider("fixture-token"),
        transport=httpx.MockTransport(handle),
    )


# --- Governance never weakens protection ------------------------------------------------------


STRONGER = {
    "required_approvals": 1,
    "enable_approvals_whitelist": True,
    "approvals_whitelist_username": ["jens"],
    "enable_merge_whitelist": True,
    "merge_whitelist_usernames": ["jens"],
    "merge_whitelist_teams": ["owners"],
    "block_on_official_review_requests": True,
    "ignore_stale_approvals": True,
    "require_signed_commits": True,
    "protected_file_patterns": "deploy/**",
    "priority": 4,
}


def _existing_repository(fixture: FakeGiteaServer, rules: list[dict[str, Any]]) -> None:
    fixture._repos["acme/strict"] = {
        "owner": {"login": "acme"},
        "name": "strict",
        "full_name": "acme/strict",
        "private": True,
        "default_branch": "main",
    }
    fixture._branch_protections["acme/strict"] = rules


@pytest.mark.parametrize("pushes_open", [False, True])
def test_repository_create_keeps_every_stricter_rule_of_an_existing_repository(
    pushes_open: bool,
) -> None:
    instance, fixture = connector()
    rule = {**copy.deepcopy(fixture._branch_protections["acme/hub"][0]), **STRONGER}
    rule["status_check_contexts"] = ["Extra check"]
    rule["enable_push"] = pushes_open
    _existing_repository(fixture, [rule])
    try:
        result = instance.repository_create(context(), "strict")["data"]
        assert result["created"] is False
        after = fixture._branch_protections["acme/strict"]
        assert len(after) == 1
        assert {key: after[0][key] for key in STRONGER} == STRONGER
        assert after[0]["enable_push"] is False
        assert "Extra check" in after[0]["status_check_contexts"]
        plan = instance.branch_protection_preview(context(), result["repositoryRef"])["data"]
        assert plan["compliant"] is True
    finally:
        instance.client.close()


def test_new_exact_rule_inherits_the_pattern_rule_it_would_take_over() -> None:
    instance, fixture = connector()
    pattern = {
        **copy.deepcopy(fixture._branch_protections["acme/hub"][0]),
        **STRONGER,
        "rule_name": "ma*",
        "branch_name": "ma*",
    }
    _existing_repository(fixture, [pattern])
    fixture._branches[0]["effective_branch_protection_name"] = "ma*"
    try:
        instance.repository_create(context(), "strict")
        created = fixture._branch_protections["acme/strict"][1]
        assert created["rule_name"] == "main"
        for key, value in STRONGER.items():
            if key != "priority":
                assert created[key] == value, key
        assert fixture._branch_protections["acme/strict"][0] == pattern
    finally:
        instance.client.close()


# --- Merge accepted, result unknown -------------------------------------------------------------


def _merge(instance: GiteaConnector) -> dict[str, Any]:
    return instance.pull_request_merge(context(), "hub-repository", 7, HEAD, "squash")


def test_failed_read_after_an_accepted_merge_is_not_reported_as_retryable() -> None:
    instance, fixture = connector()
    original = instance.client.pull_request

    def pull_request(repository: Any, number: int) -> dict[str, Any]:
        if fixture._pulls[0].get("merged"):
            raise GiteaError("GITEA_UPSTREAM_UNAVAILABLE", "Gitea is temporarily unavailable")
        return original(repository, number)

    try:
        with patch.object(instance.client, "pull_request", side_effect=pull_request):
            with pytest.raises(GiteaError) as raised:
                _merge(instance)
        error = raised.value
        assert error.code == "GITEA_MERGE_RESULT_UNVERIFIED"
        assert (error.retryable, error.safe_to_retry) == (False, False)
        assert "accepted" in str(error)
        assert HEAD in str(error)
    finally:
        instance.client.close()


def test_unverified_merge_names_the_merge_commit_once_known() -> None:
    instance, fixture = connector()
    original = instance.client.branch

    def branch(repository: Any, name: str) -> dict[str, Any]:
        if fixture._pulls[0].get("merged"):
            raise GiteaError("GITEA_UNAVAILABLE", "Gitea target is unavailable")
        return original(repository, name)

    try:
        with patch.object(instance.client, "branch", side_effect=branch):
            with pytest.raises(GiteaError) as raised:
                _merge(instance)
        assert raised.value.code == "GITEA_MERGE_RESULT_UNVERIFIED"
        assert raised.value.retryable is False
        assert raised.value.actual_state == "6" * 40
        assert "6" * 40 in str(raised.value)
    finally:
        instance.client.close()


@pytest.mark.parametrize("merged_upstream", [True, False])
def test_lost_merge_answer_is_checked_and_never_offered_for_retry(merged_upstream: bool) -> None:
    instance, fixture = connector()

    def lost(*_args: Any, **_kwargs: Any) -> dict[str, Any]:
        if merged_upstream:
            fixture._pulls[0].update(state="closed", merged=True, merge_commit_sha="6" * 40)
            fixture._branches[0]["commit"]["id"] = "6" * 40
        raise GiteaError("GITEA_UNAVAILABLE", "Gitea target is unavailable")

    try:
        with patch.object(instance.write_client, "merge_pull_request", side_effect=lost):
            if merged_upstream:
                assert _merge(instance)["data"]["resultingMainSha"] == "6" * 40
            else:
                with pytest.raises(GiteaError) as raised:
                    _merge(instance)
                assert raised.value.code == "GITEA_MERGE_RESULT_UNVERIFIED"
                assert (raised.value.retryable, raised.value.safe_to_retry) == (False, False)
    finally:
        instance.client.close()


# --- validation.ensure ---------------------------------------------------------------------------


def _ensure(instance: GiteaConnector) -> dict[str, Any]:
    return instance.pull_request_validation_ensure(context(), "hub-repository", 7, HEAD)["data"]


def test_ensure_without_a_workflow_leaves_the_pull_request_open() -> None:
    instance, fixture = connector()
    fixture._managed_workflows.clear()
    try:
        with pytest.raises(GiteaError) as raised:
            _ensure(instance)
        assert raised.value.code == "GITEA_VALIDATION_UNAVAILABLE"
        assert "PATCH" not in fixture.recorded_methods
        assert fixture._pulls[0]["state"] == "open"
    finally:
        instance.client.close()


def test_ensure_checks_that_the_head_has_the_workflow_before_closing() -> None:
    instance, fixture = connector()
    fixture._action_run["event"] = "workflow_dispatch"
    original = instance.client.file

    def file(repository: Any, path: tuple[str, ...], ref: str | None = None) -> dict[str, Any]:
        if ref == HEAD:
            raise GiteaError("GITEA_NOT_FOUND", "Gitea resource was not found")
        return original(repository, path, ref)

    try:
        with patch.object(instance.client, "file", side_effect=file):
            with pytest.raises(GiteaError) as raised:
                _ensure(instance)
        assert raised.value.code == "GITEA_VALIDATION_UNAVAILABLE"
        assert "PATCH" not in fixture.recorded_methods
    finally:
        instance.client.close()


def test_ensure_reopens_a_closed_unmerged_pull_request_on_the_exact_head() -> None:
    instance, fixture = connector()
    fixture._pulls[0]["state"] = "closed"
    try:
        result = _ensure(instance)
        assert result["state"] == "pending"
        assert result["triggerMethod"] == "reopen_pull_request"
        assert fixture._pulls[0]["state"] == "open"
        assert fixture.recorded_methods.count("PATCH") == 1

        fixture._pulls[0].update(state="closed", merged=True)
        with pytest.raises(GiteaError) as raised:
            _ensure(instance)
        assert raised.value.code == "GITEA_TARGET_INVALID"
        assert fixture._pulls[0]["state"] == "closed"

        fixture._pulls[0].update(merged=False)
        with pytest.raises(GiteaError) as raised:
            instance.pull_request_validation_ensure(context(), "hub-repository", 7, "d" * 40)
        assert raised.value.code == "GITEA_CONFLICT"
        assert fixture._pulls[0]["state"] == "closed"
    finally:
        instance.client.close()


def test_ensure_waits_for_a_new_run_instead_of_reporting_the_finished_one() -> None:
    instance, fixture = connector()
    fixture._pulls[0]["state"] = "closed"
    finished = copy.deepcopy(fixture._action_run)
    reads = 0

    def runs(*_args: Any, **_kwargs: Any) -> list[dict[str, Any]]:
        nonlocal reads
        reads += 1
        started = {**finished, "id": 50, "status": "queued", "conclusion": ""}
        return [started, finished] if reads > 3 else [finished]

    try:
        with patch.object(instance.client, "exact_head_action_runs", side_effect=runs):
            assert _ensure(instance)["runId"] == 50
    finally:
        instance.client.close()


def test_failed_reopen_is_repeated_and_then_explained() -> None:
    instance, fixture = connector()
    fixture._action_run["event"] = "workflow_dispatch"
    writer = instance.write_client
    assert writer is not None
    original = writer.reopen_pull_request
    attempts = 0

    def flaky(repository: Any, number: int) -> dict[str, Any]:
        nonlocal attempts
        attempts += 1
        if attempts < 3:
            raise GiteaError("GITEA_UPSTREAM_UNAVAILABLE", "Gitea is temporarily unavailable")
        return original(repository, number)

    try:
        with patch.object(writer, "reopen_pull_request", side_effect=flaky):
            assert _ensure(instance)["triggerMethod"] == "reopen_pull_request"
        fixture._action_run["event"] = "workflow_dispatch"
        down = GiteaError("GITEA_UNAVAILABLE", "Gitea target is unavailable")
        with patch.object(writer, "reopen_pull_request", side_effect=down):
            with pytest.raises(GiteaError) as raised:
                _ensure(instance)
        assert raised.value.code == "GITEA_PR_REOPEN_FAILED"
        assert raised.value.retryable is True
        assert "gitea.pullrequest.validation.ensure" in str(raised.value)
        assert fixture._pulls[0]["state"] == "closed"
        # Doing what the message says restores the pull request.
        assert _ensure(instance)["state"] == "pending"
        assert fixture._pulls[0]["state"] == "open"
    finally:
        instance.client.close()


# --- Logs and transport ---------------------------------------------------------------------------


def test_job_logs_can_be_read_from_the_end_within_the_budget() -> None:
    text = "".join(f"line {index} é\n" for index in range(50_000))

    def handle(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, content=text.encode(), request=request)

    client = _client(handle)
    try:
        head, head_truncated = client.action_job_logs(REPOSITORY, 1, max_bytes=1_000)
        tail, tail_truncated = client.action_job_logs(REPOSITORY, 1, max_bytes=1_000, tail=True)
        assert head_truncated and tail_truncated
        assert head.startswith("line 0 ")
        assert tail.startswith("line ") and tail.endswith("line 49999 é\n")
        assert len(tail.encode()) <= 1_000
        assert client.action_job_logs(REPOSITORY, 1, max_bytes=10_000_000, tail=True) == (
            text,
            False,
        )
    finally:
        client.close()


def test_failure_excerpt_comes_from_the_end_of_a_long_log() -> None:
    instance, fixture = connector()
    fixture._action_run.update(status="completed", conclusion="failure")
    fixture._action_job.update(status="completed", conclusion="failure", steps=[])
    noise = "".join(f"0 error handlers registered {index}\n" for index in range(20_000))
    fixture._action_job_logs = f"{noise}Run pytest\nFAILED tests/test_real.py\nexit code 3\n"
    try:
        result = instance.validation_failure_get(context(), "hub-repository", 42)
        failure = result["data"]["failures"][0]
        assert failure["exitCode"] == 3
        assert "FAILED tests/test_real.py" in failure["relevantLogs"]
        assert failure["logsTruncated"] is True

        fixture._action_job_logs = "step one\nstep two\nkilled\n"
        result = instance.validation_failure_get(context(), "hub-repository", 42)
        assert result["data"]["failures"][0]["relevantLogs"][-1] == "killed"
    finally:
        instance.client.close()


def test_failure_without_a_stored_log_is_still_reported() -> None:
    instance, fixture = connector()
    fixture._action_run.update(status="completed", conclusion="failure")
    fixture._action_job.update(status="completed", conclusion="cancelled", steps=[])
    missing = GiteaError("GITEA_NOT_FOUND", "Gitea resource was not found")
    try:
        with patch.object(instance.client, "action_job_logs", side_effect=missing):
            result = instance.validation_failure_get(context(), "hub-repository", 42)
        failure = result["data"]["failures"][0]
        assert failure["errorCode"] == "VALIDATION_LOG_UNAVAILABLE"
        assert failure["relevantLogs"] == []
    finally:
        instance.client.close()


@pytest.mark.parametrize("status", [302, 307])
def test_job_log_redirects_are_an_error_and_not_a_log(status: int) -> None:
    client = _client(
        lambda request: httpx.Response(
            status, headers={"location": "https://elsewhere.test/"}, text="moved", request=request
        )
    )
    try:
        with pytest.raises(GiteaError) as raised:
            client.action_job_logs(REPOSITORY, 1)
        assert raised.value.code == "GITEA_REDIRECT_DENIED"
    finally:
        client.close()


def test_dropped_connection_is_a_structured_error_on_every_route() -> None:
    calls: list[str] = []

    def handle(request: httpx.Request) -> httpx.Response:
        calls.append(request.method)
        raise httpx.RemoteProtocolError("server disconnected", request=request)

    client = _client(handle)
    try:
        for call in (
            lambda: client.repository(REPOSITORY),
            lambda: client.action_job_logs(REPOSITORY, 1),
        ):
            with pytest.raises(GiteaError) as raised:
                call()
            assert raised.value.code == "GITEA_UNAVAILABLE"
            assert raised.value.safe_to_retry is True
        with pytest.raises(GiteaError) as raised:
            client.create_issue(REPOSITORY, "title", "body")
        assert raised.value.code == "GITEA_UNAVAILABLE"
        assert raised.value.safe_to_retry is False
        assert "may have" in str(raised.value.recovery_hint)
        assert calls == ["GET"] * 6 + ["POST"]
    finally:
        client.close()


@pytest.mark.parametrize(
    "tool", ["gitea.branch.list", "gitea.commit.list", "gitea.release.list", "gitea.issue.list"]
)
def test_list_tools_return_the_structured_error_code(tool: str) -> None:
    from services.runtime import connector_gitea

    instance, _ = connector()
    try:
        with (
            patch.dict(os.environ, {"GITEA_ENABLE_PR_WRITES": "false"}),
            patch.object(connector_gitea, "build_connector", return_value=(instance, {"hub"})),
            patch.object(connector_gitea, "load_connector_identity_key", return_value=b"x" * 32),
            patch.object(Context, "headers", new_callable=PropertyMock, return_value={}),
            patch.object(connector_gitea, "request_headers", return_value={}),
            patch.object(connector_gitea, "connector_context", return_value=context()),
        ):
            server = connector_gitea.build_server()
            with pytest.raises(MCPError) as raised:
                asyncio.run(server.call_tool(tool, {"repositoryRef": "unknown-repository"}))
        assert raised.value.data["code"] == "GITEA_REPOSITORY_NOT_REGISTERED"
        assert raised.value.data["operation"] == tool
    finally:
        instance.client.close()
