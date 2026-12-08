"""Regression tests for issue #235: the newest commit status per context wins."""

from __future__ import annotations

import pytest

from connectors.gitea.managed_validation import MANAGED_VALIDATION_CONTEXT
from packages.connector_kit import GiteaError, latest_commit_status
from tests.test_gitea_connector import connector, context

JOB_URL = "https://gitea.example/acme/hub/actions/runs/42/jobs/7"


def _status(state: str, created_at: str, status_id: int | None = None) -> dict[str, object]:
    item: dict[str, object] = {
        "context": "ci / full (pull_request)",
        "status": state,
        "target_url": JOB_URL,
        "created_at": created_at,
    }
    if status_id is not None:
        item["id"] = status_id
    return item


def test_stale_pending_listed_first_does_not_hide_newer_success() -> None:
    statuses = [
        _status("pending", "2026-10-05T10:00:00Z", 10),
        _status("success", "2026-10-05T10:00:00Z", 11),
    ]
    selected = latest_commit_status(statuses, "ci / full (pull_request)")
    assert selected is not None
    assert selected["status"] == "success"


def test_oldest_first_ordering_still_selects_newest_terminal_status() -> None:
    statuses = [
        _status("pending", "2026-10-05T10:00:00Z", 10),
        _status("success", "2026-10-05T10:02:37Z", 11),
    ]
    selected = latest_commit_status(statuses, "ci / full (pull_request)")
    assert selected is not None
    assert selected["status"] == "success"


def test_genuinely_newer_pending_rerun_still_blocks() -> None:
    statuses = [
        _status("success", "2026-10-05T10:02:37Z", 11),
        _status("pending", "2026-10-05T10:05:00Z", 12),
    ]
    selected = latest_commit_status(statuses, "ci / full (pull_request)")
    assert selected is not None
    assert selected["status"] == "pending"


def test_timestamps_with_offsets_are_compared_as_instants() -> None:
    statuses = [
        _status("success", "2026-10-05T12:00:01+02:00"),
        _status("pending", "2026-10-05T10:00:00Z"),
    ]
    selected = latest_commit_status(statuses, "ci / full (pull_request)")
    assert selected is not None
    assert selected["status"] == "success"


def test_same_instant_without_ids_prefers_the_terminal_state() -> None:
    statuses = [
        _status("pending", "2026-10-05T10:00:00Z"),
        _status("success", "2026-10-05T10:00:00Z"),
    ]
    selected = latest_commit_status(statuses, "ci / full (pull_request)")
    assert selected is not None
    assert selected["status"] == "success"


def test_other_contexts_and_missing_context_are_ignored() -> None:
    statuses = [
        {**_status("success", "2026-10-05T10:00:00Z", 1), "context": "other"},
    ]
    assert latest_commit_status(statuses, "ci / full (pull_request)") is None


def test_exact_head_fallback_uses_newest_status_for_same_job() -> None:
    from tests.test_gitea_pr_status_fallback import _client

    client, repository = _client(
        [
            {**_status("pending", "2026-10-05T10:00:00Z", 10), "context": "required"},
            {**_status("success", "2026-10-05T10:00:00Z", 11), "context": "required"},
        ]
    )
    try:
        runs = client.action_runs(repository, branch="automation/workflows", page=1, limit=25)
    finally:
        client.close()
    assert [run["conclusion"] for run in runs] == ["success"]


def test_merge_gate_uses_newest_status_not_first_listed() -> None:
    connector_instance, fixture = connector()
    fixture._statuses.insert(
        0,
        {
            "id": 1,
            "status": "pending",
            "context": MANAGED_VALIDATION_CONTEXT,
            "target_url": "https://gitea.example/acme/hub/actions/runs/42",
            "created_at": "2026-08-21T20:00:00Z",
        },
    )
    try:
        merged = connector_instance.pull_request_merge(
            context(), "hub-repository", 7, "e" * 40, "squash"
        )["data"]
        assert merged["merged"] is True
        assert merged["validationRunId"] == 42
    finally:
        connector_instance.client.close()


def test_merge_gate_still_blocks_when_newest_status_is_pending() -> None:
    connector_instance, fixture = connector()
    fixture._statuses.append(
        {
            "status": "pending",
            "context": MANAGED_VALIDATION_CONTEXT,
            "target_url": "https://gitea.example/acme/hub/actions/runs/43",
            "created_at": "2026-08-21T20:10:00Z",
        }
    )
    try:
        with pytest.raises(GiteaError) as captured:
            connector_instance.pull_request_merge(
                context(), "hub-repository", 7, "e" * 40, "squash"
            )
        assert captured.value.code == "GITEA_PR_CHECK_PENDING"
        assert fixture._pulls[0].get("merged") is not True
    finally:
        connector_instance.client.close()
