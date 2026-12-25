"""Lists read on past Gitea's page cap, and discovered references stay stable."""

from __future__ import annotations

from typing import Any
from unittest.mock import patch

import pytest

from connectors.gitea import FakeGiteaServer
from packages.connector_kit import GiteaError, GiteaRepositoryRegistry, PageRequest
from packages.connector_kit.gitea import read_all_pages, read_window
from tests.test_gitea_connector import (
    OTHER_PROJECT_ID,
    PROJECT_ID,
    ClampedDiscoveryServer,
    connector,
    context,
)

HEAD = "e" * 40
REF = "hub-repository"


def _pull(number: int, branch: str, **changes: Any) -> dict[str, Any]:
    return {
        "number": number,
        "title": f"Change {number}",
        "state": "closed",
        "draft": False,
        "merged": True,
        "mergeable": True,
        "head": {"ref": branch, "sha": f"{number:040x}"},
        "base": {"ref": "main", "sha": "a" * 40},
        **changes,
    }


def _branch(name: str, sha: str = HEAD) -> dict[str, Any]:
    return {"name": name, "commit": {"id": sha}, "protected": False}


# --- Reading helpers ------------------------------------------------------------------------------


def _loader(count: int, cap: int = 50, budget: int | None = None) -> tuple[Any, list[Any]]:
    calls: list[tuple[int, int]] = []

    def load(page: int, limit: int) -> list[dict[str, Any]]:
        calls.append((page, limit))
        if budget is not None and limit > budget:
            raise GiteaError("GITEA_RESPONSE_TOO_LARGE", "Gitea response exceeds the budget")
        size = min(limit, cap)
        return [{"id": index} for index in range(count)][(page - 1) * size : page * size]

    return load, calls


def test_read_all_pages_reports_whether_the_end_was_reached() -> None:
    load, calls = _loader(120)
    items, truncated = read_all_pages(load)
    assert (len(items), truncated, len(calls)) == (120, False, 3)

    items, truncated = read_all_pages(_loader(120)[0], max_items=100)
    assert (len(items), truncated) == (100, True)

    # A strict read does not depend on the assumed cap of fifty.
    load, _ = _loader(70, cap=30)
    assert len(read_all_pages(load, strict=True)[0]) == 70

    # Large rows only make the pages smaller.
    load, calls = _loader(40, budget=20)
    items, truncated = read_all_pages(load)
    assert ([item["id"] for item in items], truncated) == (list(range(40)), False)

    with pytest.raises(GiteaError):
        read_all_pages(_loader(40, budget=1)[0])


def test_read_window_covers_limits_above_the_page_cap() -> None:
    load, calls = _loader(130)
    seen: list[int] = []
    offset: int | None = 0
    while offset is not None:
        items, more = read_window(load, offset, 60)
        seen.extend(item["id"] for item in items)
        offset = offset + 60 if more else None
    assert seen == list(range(130))

    load, calls = _loader(130)
    assert read_window(load, 25, 25) == ([{"id": index} for index in range(25, 50)], True)
    assert calls == [(2, 25)], "an ordinary page still costs one request"


def test_read_all_pages_stops_on_a_route_that_ignores_paging() -> None:
    assert read_all_pages(lambda page, limit: [{"id": 1}] * 60) == ([{"id": 1}] * 60, False)


# --- Lists ----------------------------------------------------------------------------------------


@pytest.mark.parametrize("limit", [25, 60, 100])
def test_lists_with_a_large_limit_return_every_item(limit: int) -> None:
    instance, fixture = connector()
    fixture._issues = [{"number": index, "title": "t", "state": "open"} for index in range(1, 131)]
    fixture._branches = [_branch(f"b{index}") for index in range(130)]
    try:
        for method, key, expected in (
            (instance.issue_list, "number", list(range(1, 131))),
            (instance.branch_list, "name", [f"b{index}" for index in range(130)]),
        ):
            seen: list[Any] = []
            cursor: str | None = None
            for _ in range(10):
                data = method(context(), REF, page=PageRequest(limit=limit, cursor=cursor))["data"]
                seen.extend(item[key] for item in data["items"])
                cursor = data["nextCursor"]
                assert data["truncated"] is (cursor is not None)
                if cursor is None:
                    break
            assert seen == expected
    finally:
        instance.client.close()


def test_portfolio_issue_search_pages_past_the_cap_with_its_default_limit() -> None:
    instance, fixture = connector()
    fixture._issues = [{"number": index, "title": "t", "state": "open"} for index in range(1, 131)]
    try:
        first = instance.issue_search(context())["data"]
        assert len(first["items"]) == 100
        assert first["truncated"] is True
        second = instance.issue_search(
            context(), page=PageRequest(limit=100, cursor=first["nextCursor"])
        )["data"]
        assert [item["number"] for item in second["items"]] == list(range(101, 131))
        assert second["nextCursor"] is None
    finally:
        instance.client.close()


def test_repository_health_counts_everything_and_says_when_it_cannot() -> None:
    instance, fixture = connector()
    fixture._branches.extend(_branch("codex" f"/b{index}") for index in range(80))
    fixture._pulls = [_pull(1_000 - index, f"done/{index}") for index in range(70)]
    fixture._pulls.extend(
        _pull(100 - index, "codex" f"/b{index}", state="open", merged=False) for index in range(60)
    )
    try:
        health = instance.repository_health(context(), REF)
        assert health["data"]["branchCount"] == 83
        assert health["data"]["openPullRequestCount"] == 60
        assert health["data"]["findings"] == []
        assert health["meta"]["truncated"] is False

        fixture._branches.extend(_branch(f"x{index}") for index in range(1_000))
        health = instance.repository_health(context(), REF)
        assert "branch-inventory-truncated" in health["data"]["findings"]
        assert health["meta"]["truncated"] is True
    finally:
        instance.client.close()


def test_change_status_finds_branches_and_pull_requests_beyond_the_first_page() -> None:
    instance, fixture = connector()
    fixture._branches.extend(_branch(f"zz/{index}") for index in range(80))
    fixture._branches.append(_branch("codex" "/late"))
    fixture._branches.append(_branch("codex" "/open"))
    fixture._branches.append(_branch("codex" "/none"))
    fixture._pulls.extend(_pull(900 - index, f"done/{index}") for index in range(70))
    fixture._pulls.append(_pull(12, "codex" "/late"))
    fixture._pulls.append(_pull(11, "codex" "/open", state="open", merged=False))
    try:
        late = instance.change_status(context(), REF, "codex" "/late")
        assert late["data"]["pullRequest"]["number"] == 12
        assert late["warnings"] == []
        opened = instance.change_status(context(), REF, "codex" "/open")["data"]
        assert opened["pullRequest"]["number"] == 11
        assert "create-pull-request" not in opened["nextActions"]
        missing = instance.change_status(context(), REF, "codex" "/none")
        assert missing["data"]["pullRequest"] is None
        assert missing["warnings"] == []

        fixture._pulls.extend(_pull(10_000 + index, f"old/{index}") for index in range(300))
        missing = instance.change_status(context(), REF, "codex" "/none")
        assert missing["data"]["pullRequest"] is None
        assert "200" in missing["warnings"][0]
        with pytest.raises(GiteaError) as raised:
            instance.change_status(context(), REF, "codex" "/unknown")
        assert raised.value.code == "GITEA_NOT_FOUND"
    finally:
        instance.client.close()


def test_change_status_points_a_ci_change_to_the_web_ui() -> None:
    instance, fixture = connector()
    fixture._branches.append(_branch("codex" "/workflows"))
    fixture._pull_files.append({"filename": ".gitea/workflows/managed-validation.yml"})
    try:
        status = instance.change_status(context(), REF, "codex" "/workflows")["data"]
        assert status["readyToMerge"] is False
        assert status["mergeEligibility"]["reason"] == "GITEA_PR_CI_FILES_CHANGED"
        assert "merge-in-gitea-web-ui" in status["nextActions"]
    finally:
        instance.client.close()


def test_branch_delete_sees_an_open_pull_request_on_a_later_page() -> None:
    instance, fixture = connector()
    fixture._branches.append(_branch("codex" "/busy"))
    fixture._pulls = [_pull(500, "codex" "/busy", head={"ref": "codex" "/busy", "sha": HEAD})]
    fixture._pulls.extend(_pull(400 - index, f"done/{index}") for index in range(70))
    fixture._pulls.append(_pull(3, "codex" "/busy", state="open", merged=False))
    try:
        with pytest.raises(GiteaError, match="open pull request"):
            instance.branch_delete(context(), REF, "codex" "/busy", HEAD)
        fixture._pulls.pop()
        # The merged pull request may itself be on a later page.
        fixture._pulls.append(fixture._pulls.pop(0))
        deleted = instance.branch_delete(context(), REF, "codex" "/busy", HEAD)["data"]
        assert deleted["mergedPullRequest"] == 500
    finally:
        instance.client.close()


def test_branch_delete_refuses_to_decide_on_an_incomplete_history() -> None:
    instance, fixture = connector()
    fixture._branches.append(_branch("codex" "/lost"))
    fixture._pulls = [_pull(index + 1, f"done/{index}") for index in range(2_050)]
    try:
        with pytest.raises(GiteaError) as raised:
            instance.branch_delete(context(), REF, "codex" "/lost", HEAD)
        assert raised.value.code == "GITEA_PULL_REQUESTS_TRUNCATED"
        assert "DELETE" not in fixture.recorded_methods
    finally:
        instance.client.close()


def test_merge_gate_reads_later_review_and_status_pages() -> None:
    instance, fixture = connector()
    fixture._reviews = [
        {"id": index, "state": "COMMENT", "user": {"login": f"bot{index}"}} for index in range(60)
    ]
    fixture._reviews.append({"id": 99, "state": "REQUEST_CHANGES", "user": {"login": "jens"}})
    fixture._statuses.extend({"context": f"c{index}", "status": "success"} for index in range(120))
    try:
        with pytest.raises(GiteaError) as raised:
            instance.pull_request_merge(context(), REF, 7, HEAD, "squash")
        assert raised.value.code == "GITEA_BLOCKING_REVIEW"

        fixture._reviews.pop()
        fixture._statuses.append(
            {
                **fixture._statuses[0],
                "status": "failure",
                "created_at": "2026-08-21T21:00:00Z",
            }
        )
        with pytest.raises(GiteaError) as raised:
            instance.pull_request_merge(context(), REF, 7, HEAD, "squash")
        assert raised.value.code == "GITEA_PR_CHECK_FAILED"

        fixture._statuses = [{"context": f"c{index}", "status": "x"} for index in range(1_001)]
        with pytest.raises(GiteaError) as raised:
            instance.pull_request_merge(context(), REF, 7, HEAD, "squash")
        assert raised.value.code == "GITEA_STATUS_TRUNCATED"
        fixture._reviews = [{"id": index, "user": {"login": "b"}} for index in range(1_001)]
        with pytest.raises(GiteaError) as raised:
            instance.pull_request_merge(context(), REF, 7, HEAD, "squash")
        assert raised.value.code == "GITEA_REVIEW_TRUNCATED"
        assert fixture._pulls[0].get("merged") is not True
    finally:
        instance.client.close()


def test_pull_request_details_report_what_was_left_out() -> None:
    instance, fixture = connector()
    fixture._pull_files = [{"filename": f"f{index}"} for index in range(100)]
    fixture._reviews = [{"id": 0, "body": f"r{index}"} for index in range(100)]
    try:
        details = instance.pull_request_get(context(), REF, 7)
        assert len(details["data"]["changedFiles"]) == 100
        assert details["data"]["filesTruncated"] is False
        feedback = instance.pull_request_feedback(context(), REF, 7)
        assert len(feedback["data"]["reviews"]) == 100
        assert feedback["meta"]["truncated"] is False

        fixture._pull_files.append({"filename": "last"})
        fixture._reviews.append({"id": 0, "body": "last"})
        assert instance.pull_request_get(context(), REF, 7)["data"]["filesTruncated"] is True
        assert instance.pull_request_feedback(context(), REF, 7)["meta"]["truncated"] is True
    finally:
        instance.client.close()


def test_failed_job_beyond_the_first_page_is_reported() -> None:
    instance, fixture = connector()
    fixture._more_action_jobs = [
        {"id": 100 + index, "name": f"ok{index}", "conclusion": "success"} for index in range(60)
    ]
    fixture._more_action_jobs.append({"id": 999, "name": "late", "conclusion": "failure"})
    fixture._action_job_logs = "exit code 4\n"
    try:
        result = instance.validation_failure_get(context(), REF, 42)["data"]
        assert [item["job"] for item in result["failures"]] == ["late"]
    finally:
        instance.client.close()


# --- validation.list ------------------------------------------------------------------------------


@pytest.mark.parametrize("limit", [10, 60])
def test_validation_list_cursor_never_repeats_or_skips_runs(limit: int) -> None:
    instance, fixture = connector()
    fixture._more_action_runs = [
        {
            **fixture._action_run,
            "id": 100 + index,
            # Every third run belongs to another workflow and is filtered from the page.
            "workflow_id": "deploy.yml" if index % 3 == 0 else "managed-validation.yml",
        }
        for index in range(129)
    ]
    expected = [42] + [100 + index for index in range(129) if index % 3]
    seen: list[int] = []
    cursor: str | None = None
    try:
        for _ in range(20):
            data = instance.validation_list(
                context(), REF, "codex" "/workflows", page=PageRequest(limit=limit, cursor=cursor)
            )["data"]
            seen.extend(item["id"] for item in data["items"])
            cursor = data["nextCursor"]
            if cursor is None:
                break
        assert cursor is None
        assert seen == expected
    finally:
        instance.client.close()


def test_validation_list_shows_status_evidence_only_on_the_first_page() -> None:
    instance, fixture = connector()
    evidence = {
        "id": 0,
        "head_branch": "codex" "/workflows",
        "head_sha": HEAD,
        "validation_evidence": "commit-statuses",
    }
    runs = [{**fixture._action_run, "id": 100 + index} for index in range(10)]

    def action_runs(_repository: Any, *, branch: str, page: int, limit: int) -> list[Any]:
        return runs[(page - 1) * limit : page * limit] or [evidence]

    try:
        with patch.object(instance.client, "action_runs", side_effect=action_runs):
            first = instance.validation_list(
                context(), REF, "codex" "/workflows", page=PageRequest(limit=10)
            )["data"]
            second = instance.validation_list(
                context(),
                REF,
                "codex" "/workflows",
                page=PageRequest(limit=10, cursor=first["nextCursor"]),
            )["data"]
        assert len(first["items"]) == 10
        assert (second["items"], second["nextCursor"]) == ([], None)
    finally:
        instance.client.close()


# --- Discovery ------------------------------------------------------------------------------------


def test_discovery_runs_directly_after_boot(monkeypatch: pytest.MonkeyPatch) -> None:
    # Linux counts the monotonic clock from boot, so it can be below the cache time.
    monkeypatch.setattr("connectors.gitea.server.time.monotonic", lambda: 12.0)
    fixture = ClampedDiscoveryServer()
    instance, _ = connector(fixture)
    instance.discovery_projects = {PROJECT_ID: "hub"}
    try:
        instance.repository_list(context())
        assert "/api/v1/repos/search" in fixture.recorded_paths
        requests = len(fixture.recorded_paths)
        instance._refresh_discovered(PROJECT_ID)
        assert len(fixture.recorded_paths) == requests
    finally:
        instance.client.close()


def _repository(identifier: int, owner: str, name: str) -> dict[str, Any]:
    return {"id": identifier, "owner": {"login": owner}, "name": name, "private": True}


def _refs(registry: GiteaRepositoryRegistry) -> dict[str, str]:
    return {item.qualified_name: item.repository_ref for item in registry.list(PROJECT_ID)}


def _discover(*rounds: list[dict[str, Any]]) -> GiteaRepositoryRegistry:
    registry = GiteaRepositoryRegistry()
    for repositories in rounds:
        registry.add_discovered(PROJECT_ID, "hub", repositories)
    return registry


def test_reference_does_not_change_when_a_namesake_appears() -> None:
    old = _repository(1, "zeta", "shared")
    new = _repository(2, "alpha", "shared")
    running = _discover([old], [new, old])
    assert running.resolve(PROJECT_ID, "all-shared").qualified_name == "zeta/shared"

    # After a restart both are found at once; every earlier reference still works.
    restarted = _discover([new, old])
    for registry in (running, restarted):
        for reference, name in (
            ("all-shared", "zeta/shared"),
            ("all-zeta-shared", "zeta/shared"),
            ("all-alpha-shared", "alpha/shared"),
        ):
            assert registry.resolve(PROJECT_ID, reference).qualified_name == name
        with pytest.raises(GiteaError):
            registry.resolve(OTHER_PROJECT_ID, "all-shared")


@pytest.mark.parametrize("order", [1, -1])
def test_colliding_references_never_hide_a_repository(order: int) -> None:
    repositories = [
        _repository(1, "acme", "my.app"),
        _repository(2, "acme", "my-app"),
        _repository(3, "acme", "my_app"),
        _repository(4, "acme", "acme-my-app"),
    ]
    refs = _refs(_discover(repositories[::order]))
    assert len(refs) == 4
    assert len(set(refs.values())) == 4
    # The oldest repository keeps the reference it had before the others existed.
    assert refs["acme/my.app"] == "all-my-app"
    assert refs == _refs(_discover(repositories[:1], repositories))


def test_long_names_stay_within_the_reference_limit() -> None:
    owner = "o" * 60
    repositories = [
        _repository(index, owner, "n" * 110 + suffix) for index, suffix in enumerate((".a", "-a"))
    ]
    refs = _refs(_discover(repositories))
    assert len(set(refs.values())) == 2
    assert all(len(ref) <= 128 for ref in refs.values())


def test_removed_discovery_also_drops_its_other_references() -> None:
    registry = _discover([_repository(1, "zeta", "shared"), _repository(2, "alpha", "shared")])
    registry.remove_discovered(PROJECT_ID, "zeta/shared")
    for reference in ("all-shared", "all-zeta-shared", "zeta/shared"):
        with pytest.raises(GiteaError):
            registry.resolve(PROJECT_ID, reference)
    assert registry.resolve(PROJECT_ID, "all-alpha-shared").qualified_name == "alpha/shared"


def test_created_repository_gets_the_reference_discovery_would_give_it() -> None:
    fixture = FakeGiteaServer()
    instance, _ = connector(fixture)
    instance.discovery_projects = {PROJECT_ID: "hub"}
    fixture._repos["other/tool"] = {
        **_repository(5, "other", "tool"),
        "full_name": "other/tool",
        "default_branch": "main",
    }
    try:
        created = instance.repository_create(context(), "tool")["data"]
        fixture._repos["acme/tool"]["id"] = 9
        restarted, _ = connector(fixture)
        restarted.discovery_projects = {PROJECT_ID: "hub"}
        restarted._refresh_discovered(PROJECT_ID)
        resolved = restarted.registry.resolve(PROJECT_ID, created["repositoryRef"])
        assert resolved.qualified_name == "acme/tool"
    finally:
        instance.client.close()


# --- List filters ---------------------------------------------------------------------------------


def test_issue_list_filters_on_state_and_leaves_pull_requests_out() -> None:
    instance, fixture = connector()
    fixture._issues = [
        {"number": 1, "title": "Open", "state": "open"},
        {"number": 2, "title": "Done", "state": "closed"},
        {"number": 3, "title": "Also open", "state": "open"},
    ]
    assert fixture._pulls, "without a pull request this proves nothing"

    def numbers(**arguments: Any) -> list[int]:
        items = instance.issue_list(context(), REF, **arguments)["data"]["items"]
        return [item["number"] for item in items]

    try:
        assert numbers() == [1, 3]
        assert numbers(state="closed") == [2]
        assert numbers(state="all") == [1, 2, 3]
        first = instance.issue_list(context(), REF, page=PageRequest(limit=1))["data"]
        cursor = first["nextCursor"]
        assert numbers(page=PageRequest(limit=1, cursor=cursor)) == [3]
        # A cursor belongs to the filter it was made with.
        with pytest.raises(ValueError):
            numbers(state="all", page=PageRequest(limit=1, cursor=cursor))
        with pytest.raises(GiteaError, match="state"):
            numbers(state="merged")
    finally:
        instance.client.close()


def test_commit_list_reads_the_requested_branch() -> None:
    instance, fixture = connector()
    fixture._branch_commits["codex" "/work"] = [{"sha": "d" * 40, "commit": {"message": "Work"}}]

    def shas(**arguments: Any) -> list[str]:
        items = instance.commit_list(context(), REF, **arguments)["data"]["items"]
        return [item["sha"] for item in items]

    try:
        assert shas() == [item["sha"] for item in fixture._commits]
        assert shas(branch="codex" "/work") == ["d" * 40]
        with pytest.raises(GiteaError, match="ref"):
            shas(branch="../main")
    finally:
        instance.client.close()
