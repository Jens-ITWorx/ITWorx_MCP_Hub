from __future__ import annotations

from datetime import UTC, date, datetime, timedelta
from pathlib import Path
from typing import Any
from uuid import UUID

import httpx
import pytest
from sqlalchemy import select

from packages.connector_kit import (
    GiteaClient,
    GiteaSettings,
    RegisteredRepository,
    StaticTokenProvider,
)
from services.control_api.persistence.db import Base, create_engine_from_url, session_factory
from services.control_api.persistence.models import (
    AnalyticsRepositoryRow,
    UsageWorkKeyRow,
    WorkOutcomeRow,
)
from services.runtime import work_outcomes
from services.runtime.work_outcomes import (
    link_outcomes,
    refresh_repositories,
    worker_gitea_client,
)

NOW = datetime(2026, 12, 22, 12, tzinfo=UTC)
PROJECT = UUID("11111111-1111-1111-1111-111111111111")
CLIENT = UUID("22222222-2222-2222-2222-222222222222")


class FakeGitea:
    def __init__(self) -> None:
        self.paths: list[str] = []
        self.repositories: list[dict[str, Any]] = []
        self.pulls: dict[str, list[dict[str, Any]]] = {}
        self.statuses: dict[str, dict[str, Any]] = {}
        self.commits: dict[str, list[dict[str, Any]]] = {}
        self.failing: set[str] = set()

    def handle(self, request: httpx.Request) -> httpx.Response:
        path = request.url.path.removeprefix("/api/v1")
        self.paths.append(path)
        parts = path.strip("/").split("/")
        if any(path.startswith(prefix) for prefix in self.failing):
            return httpx.Response(500, json={"message": "boom"}, request=request)
        if path == "/repos/search":
            page = int(request.url.params.get("page", "1"))
            data = self.repositories if page == 1 else []
            return httpx.Response(200, json={"ok": True, "data": data}, request=request)
        if path == "/user/repos":
            return httpx.Response(200, json=[], request=request)
        if parts[0] == "repos" and len(parts) >= 4:
            qualified = f"{parts[1]}/{parts[2]}"
            if parts[3] == "pulls" and len(parts) == 4:
                page = int(request.url.params.get("page", "1"))
                pulls = self.pulls.get(qualified, [])
                return httpx.Response(200, json=pulls if page == 1 else [], request=request)
            if parts[3] == "pulls" and len(parts) == 5:
                for pull in self.pulls.get(qualified, []):
                    if str(pull["number"]) == parts[4]:
                        return httpx.Response(200, json=pull, request=request)
                return httpx.Response(404, json={"message": "missing"}, request=request)
            if parts[3] == "commits" and len(parts) == 6 and parts[5] == "status":
                combined = self.statuses.get(parts[4], {"state": "", "statuses": []})
                return httpx.Response(200, json=combined, request=request)
            if parts[3] == "commits" and len(parts) == 4:
                return httpx.Response(200, json=self.commits.get(qualified, []), request=request)
        return httpx.Response(404, json={"message": f"unexpected {path}"}, request=request)


def _client(fake: FakeGitea) -> GiteaClient:
    settings = GiteaSettings(
        base_url="http://gitea.test",
        token_reference="docker-secret://worker_gitea_token",  # noqa: S106
        allow_insecure_http_for_tests=True,
    )
    return GiteaClient(
        settings, StaticTokenProvider("fixture-token"), transport=httpx.MockTransport(fake.handle)
    )


def _sessions(*repositories: tuple[str, str, str]) -> Any:
    engine = create_engine_from_url("sqlite:///:memory:")
    Base.metadata.create_all(engine)
    sessions = session_factory(engine)
    with sessions() as session, session.begin():
        for ref, owner, name in repositories:
            session.add(
                AnalyticsRepositoryRow(repository_ref=ref, owner=owner, name=name, refreshed_at=NOW)
            )
    return sessions


@pytest.fixture(autouse=True)
def _catalog(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("HUB_CATALOG_ROOT", str(Path(__file__).resolve().parents[1] / "catalog"))


def _work(
    sessions: Any,
    repository: str,
    *,
    branch: str = "",
    pull_request: int = 0,
    tool: str = "gitea.pullrequest.update",
    day: date = date(2026, 12, 21),
) -> None:
    with sessions() as session, session.begin():
        session.add(
            UsageWorkKeyRow(
                day=day,
                project_id=PROJECT,
                repository_ref=repository,
                tool_name=tool,
                client_id=CLIENT,
                branch=branch,
                pull_request=pull_request,
            )
        )


def _outcomes(sessions: Any) -> set[tuple[str, int, str, str, str | None]]:
    with sessions() as session:
        return {
            (row.repository_ref, row.pull_request, row.kind, row.commit_sha, row.detail)
            for row in session.scalars(select(WorkOutcomeRow))
        }


def _pull(number: int, *, state: str, merged: bool, head: str, branch: str) -> dict[str, Any]:
    return {
        "number": number,
        "state": state,
        "merged": merged,
        "merge_commit_sha": f"merge{number}" if merged else None,
        "head": {"ref": branch, "sha": head},
    }


def _repository() -> RegisteredRepository:
    return RegisteredRepository(
        repository_ref="hub",
        project_id=PROJECT,
        owner="acme",
        name="hub",
        source_uri="itworx-git://hub/hub",
    )


def test_combined_status_calls_status_endpoint() -> None:
    fake = FakeGitea()
    fake.statuses["abc"] = {"state": "success", "statuses": []}
    assert _client(fake).combined_status(_repository(), "abc")["state"] == "success"
    assert fake.paths == ["/repos/acme/hub/commits/abc/status"]


def test_discovery_refs_match_connector_naming(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv(
        "GITEA_REPOSITORIES_JSON",
        '[{"project":"hub","owner":"acme","name":"hub","repositoryRef":"hub"}]',
    )
    monkeypatch.setenv("GITEA_AUTO_DISCOVER_PROJECT", "hub")
    fake = FakeGitea()
    fake.repositories = [
        {"full_name": "acme/hub", "name": "hub", "owner": {"login": "acme"}},
        {"full_name": "acme/tools", "name": "tools", "owner": {"login": "acme"}},
        {"full_name": "other/tools", "name": "tools", "owner": {"login": "other"}},
        {"full_name": "acme/Web.App", "name": "Web.App", "owner": {"login": "acme"}},
    ]
    sessions = _sessions()
    assert refresh_repositories(sessions, _client(fake), NOW) == 4
    with sessions() as session:
        rows = {
            row.repository_ref: f"{row.owner}/{row.name}"
            for row in session.scalars(select(AnalyticsRepositoryRow))
        }
    assert rows == {
        "hub": "acme/hub",
        "all-acme-tools": "acme/tools",
        "all-other-tools": "other/tools",
        "all-web-app": "acme/Web.App",
    }


def test_branch_resolves_to_pr_and_records_merge_and_ci() -> None:
    fake = FakeGitea()
    fake.pulls["acme/hub"] = [_pull(8, state="closed", merged=True, head="h8", branch="feature")]
    fake.statuses["h8"] = {"state": "success", "statuses": [{"context": "ci", "status": "success"}]}
    fake.statuses["merge8"] = {
        "state": "failure",
        "statuses": [
            {"context": "ci/test", "status": "failure"},
            {"context": "ci/lint", "status": "success"},
        ],
    }
    sessions = _sessions(("hub", "acme", "hub"))
    _work(sessions, "hub", branch="feature")
    assert link_outcomes(sessions, _client(fake), NOW) == 3
    assert _outcomes(sessions) == {
        ("hub", 8, "pr_merged", "merge8", None),
        ("hub", 8, "ci_passed", "h8", None),
        ("hub", 8, "ci_failed", "merge8", "ci/test"),
    }
    with sessions() as session:
        assert {row.branch for row in session.scalars(select(WorkOutcomeRow))} == {"feature"}


def test_pending_ci_writes_nothing_and_stays_open() -> None:
    fake = FakeGitea()
    fake.pulls["acme/hub"] = [_pull(3, state="open", merged=False, head="h3", branch="wip")]
    fake.statuses["h3"] = {"state": "pending", "statuses": [{"context": "ci", "status": "pending"}]}
    sessions = _sessions(("hub", "acme", "hub"))
    _work(sessions, "hub", pull_request=3)
    assert link_outcomes(sessions, _client(fake), NOW) == 0
    fake.paths.clear()
    link_outcomes(sessions, _client(fake), NOW)
    assert "/repos/acme/hub/commits/h3/status" in fake.paths


def test_revert_detected_by_merge_sha() -> None:
    fake = FakeGitea()
    fake.pulls["acme/hub"] = [_pull(5, state="closed", merged=True, head="h5", branch="fix")]
    fake.commits["acme/hub"] = [
        {"sha": "rev5", "commit": {"message": 'Revert "Fix"\n\nThis reverts commit merge5.\n'}},
        {"sha": "merge5", "commit": {"message": "Merge pull request 'Fix' (#5)"}},
    ]
    sessions = _sessions(("hub", "acme", "hub"))
    _work(sessions, "hub", pull_request=5)
    link_outcomes(sessions, _client(fake), NOW)
    assert ("hub", 5, "reverted", "rev5", None) in _outcomes(sessions)


def test_unknown_ref_makes_no_calls() -> None:
    fake = FakeGitea()
    sessions = _sessions(("hub", "acme", "hub"))
    _work(sessions, "ghost", pull_request=1)
    assert link_outcomes(sessions, _client(fake), NOW) == 0
    assert fake.paths == []


def test_qualified_name_ref_resolves() -> None:
    fake = FakeGitea()
    fake.pulls["acme/hub"] = [_pull(2, state="closed", merged=False, head="h2", branch="x")]
    sessions = _sessions(("hub", "acme", "hub"))
    _work(sessions, "Acme/Hub", pull_request=2)
    link_outcomes(sessions, _client(fake), NOW)
    assert ("Acme/Hub", 2, "pr_closed_unmerged", "h2", None) in _outcomes(sessions)


def test_gitea_error_skips_key_and_continues() -> None:
    fake = FakeGitea()
    fake.failing.add("/repos/acme/broken/")
    fake.pulls["acme/hub"] = [_pull(4, state="closed", merged=False, head="h4", branch="x")]
    sessions = _sessions(("broken", "acme", "broken"), ("hub", "acme", "hub"))
    _work(sessions, "broken", pull_request=1)
    _work(sessions, "hub", pull_request=4)
    assert link_outcomes(sessions, _client(fake), NOW) == 1
    assert _outcomes(sessions) == {("hub", 4, "pr_closed_unmerged", "h4", None)}


def test_missing_token_file_returns_none(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(work_outcomes, "_warned", False)
    monkeypatch.setenv("GITEA_ENDPOINT", "https://gitea.example")
    monkeypatch.setenv("WORKER_GITEA_TOKEN_FILE", "/run/secrets/absent_worker_token")
    assert worker_gitea_client() is None
    monkeypatch.delenv("GITEA_ENDPOINT")
    assert worker_gitea_client() is None


def test_detail_bounded_200() -> None:
    fake = FakeGitea()
    fake.pulls["acme/hub"] = [_pull(6, state="open", merged=False, head="h6", branch="y")]
    fake.statuses["h6"] = {
        "state": "failure",
        "statuses": [{"context": f"check-{index:03d}", "status": "failure"} for index in range(60)],
    }
    sessions = _sessions(("hub", "acme", "hub"))
    _work(sessions, "hub", pull_request=6)
    link_outcomes(sessions, _client(fake), NOW)
    (detail,) = [item[4] for item in _outcomes(sessions)]
    assert detail is not None
    assert len(detail) <= 200
    assert detail.startswith("check-000, check-001")


def test_outcomes_idempotent_and_final_pr_not_requeried() -> None:
    fake = FakeGitea()
    fake.pulls["acme/hub"] = [_pull(7, state="closed", merged=True, head="h7", branch="z")]
    fake.statuses["merge7"] = {
        "state": "success",
        "statuses": [{"context": "ci", "status": "success"}],
    }
    sessions = _sessions(("hub", "acme", "hub"))
    _work(sessions, "hub", branch="z")
    first = link_outcomes(sessions, _client(fake), NOW)
    fake.paths.clear()
    assert link_outcomes(sessions, _client(fake), NOW + timedelta(minutes=15)) == 0
    assert first == 2
    assert fake.paths == ["/repos/acme/hub/commits"]  # only the revert scan


def test_rebase_merge_with_head_sha_as_merge_sha_records_once() -> None:
    fake = FakeGitea()
    pull = _pull(12, state="closed", merged=True, head="same", branch="rebased")
    pull["merge_commit_sha"] = "same"
    fake.pulls["acme/hub"] = [pull]
    fake.statuses["same"] = {"state": "success", "statuses": []}
    sessions = _sessions(("hub", "acme", "hub"))
    _work(sessions, "hub", pull_request=12)
    assert link_outcomes(sessions, _client(fake), NOW) == 2
    assert _outcomes(sessions) == {
        ("hub", 12, "pr_merged", "same", None),
        ("hub", 12, "ci_passed", "same", None),
    }


def test_missing_pull_request_does_not_block_its_repository() -> None:
    fake = FakeGitea()
    fake.pulls["acme/hub"] = [_pull(4, state="closed", merged=False, head="h4", branch="x")]
    sessions = _sessions(("hub", "acme", "hub"))
    _work(sessions, "hub", pull_request=999)
    _work(sessions, "hub", pull_request=4)
    assert link_outcomes(sessions, _client(fake), NOW) == 1
    assert _outcomes(sessions) == {("hub", 4, "pr_closed_unmerged", "h4", None)}


def test_passed_deadline_makes_no_calls() -> None:
    fake = FakeGitea()
    fake.pulls["acme/hub"] = [_pull(4, state="open", merged=False, head="h4", branch="x")]
    sessions = _sessions(("hub", "acme", "hub"))
    _work(sessions, "hub", pull_request=4)
    assert link_outcomes(sessions, _client(fake), NOW, deadline=0.0) == 0
    assert fake.paths == []


def test_unavailable_gitea_stops_the_run(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("packages.connector_kit.gitea.time.sleep", lambda seconds: None)
    fake = FakeGitea()
    attempts: list[str] = []

    def unreachable(request: httpx.Request) -> httpx.Response:
        attempts.append(request.url.path)
        raise httpx.ConnectError("down", request=request)

    settings = GiteaSettings(
        base_url="http://gitea.test",
        token_reference="docker-secret://worker_gitea_token",  # noqa: S106
        allow_insecure_http_for_tests=True,
    )
    client = GiteaClient(
        settings, StaticTokenProvider("fixture-token"), transport=httpx.MockTransport(unreachable)
    )
    sessions = _sessions(("a-repo", "acme", "a"), ("b-repo", "acme", "b"))
    _work(sessions, "a-repo", pull_request=1)
    _work(sessions, "b-repo", pull_request=1)
    assert link_outcomes(sessions, client, NOW) == 0
    assert {path.split("/repos/acme/")[1].split("/")[0] for path in attempts} == {"a"}
    assert fake.paths == []


def test_newest_pull_requests_go_first() -> None:
    fake = FakeGitea()
    fake.pulls["acme/hub"] = [
        _pull(number, state="open", merged=False, head=f"h{number}", branch=f"b{number}")
        for number in (1, 2, 3)
    ]
    sessions = _sessions(("hub", "acme", "hub"))
    for number in (1, 2, 3):
        _work(sessions, "hub", pull_request=number)
    link_outcomes(sessions, _client(fake), NOW, max_pull_requests=2)
    statuses = [path for path in fake.paths if path.endswith("/status")]
    assert statuses == ["/repos/acme/hub/commits/h3/status", "/repos/acme/hub/commits/h2/status"]


def test_worker_client_is_reused(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(work_outcomes, "_cached_client", None)
    monkeypatch.setenv("GITEA_ENDPOINT", "https://gitea.example")
    monkeypatch.setenv("WORKER_GITEA_TOKEN_FILE", "/run/secrets/worker_gitea_token")
    monkeypatch.setattr(work_outcomes.FileTokenProvider, "get_token", lambda self, ref: "token")
    first = worker_gitea_client()
    assert first is not None
    assert worker_gitea_client() is first
    assert first.settings.timeout_seconds == work_outcomes.GITEA_TIMEOUT_SECONDS


def test_repositories_rotate_when_more_have_work_than_one_run_checks() -> None:
    fake = FakeGitea()
    sessions = _sessions(("a-repo", "acme", "a"), ("b-repo", "acme", "b"), ("c-repo", "acme", "c"))
    for name in ("a", "b", "c"):
        fake.pulls[f"acme/{name}"] = [_pull(1, state="open", merged=False, head=name, branch="x")]
        _work(sessions, f"{name}-repo", pull_request=1)
    checked = set()
    for slot in range(3):
        fake.paths.clear()
        link_outcomes(
            sessions, _client(fake), NOW + timedelta(minutes=15 * slot), max_repositories=1
        )
        checked |= {path.split("/")[3] for path in fake.paths if path.endswith("/pulls")}
    assert checked == {"a", "b", "c"}


def _settled(number: int, when: str | None, *, merged: bool = True) -> dict[str, Any]:
    pull = _pull(number, state="closed", merged=merged, head=f"h{number}", branch="feature")
    pull["merged_at" if merged else "closed_at"] = when
    return pull


def _observed(sessions: Any) -> dict[tuple[int, str], datetime]:
    with sessions() as session:
        return {
            (row.pull_request, row.kind): row.observed_at.replace(tzinfo=UTC)
            for row in session.scalars(select(WorkOutcomeRow))
        }


def test_merge_and_close_carry_the_time_gitea_reports() -> None:
    fake = FakeGitea()
    fake.pulls["acme/hub"] = [
        _settled(8, "2026-12-21T09:30:00Z"),
        _settled(9, "2026-12-22T08:00:00+01:00", merged=False),
        _settled(10, None),
        _settled(11, "2027-05-01T00:00:00Z"),
    ]
    sessions = _sessions(("hub", "acme", "hub"))
    for number in (8, 9, 10, 11):
        _work(sessions, "hub", pull_request=number)
    link_outcomes(sessions, _client(fake), NOW)
    assert _observed(sessions) == {
        (8, "pr_merged"): datetime(2026, 12, 21, 9, 30, tzinfo=UTC),
        (9, "pr_closed_unmerged"): datetime(2026, 12, 22, 7, tzinfo=UTC),
        # Without a usable time the moment of observation is all there is.
        (10, "pr_merged"): NOW,
        (11, "pr_merged"): NOW,
    }


def test_pull_request_settled_before_the_work_is_not_its_outcome() -> None:
    fake = FakeGitea()
    fake.pulls["acme/hub"] = [
        _settled(1, "2025-01-05T10:00:00Z"),
        _settled(2, "2026-12-20T23:59:59Z", merged=False),
        _settled(3, "2026-12-21T00:00:01Z"),
    ]
    for number in (1, 2, 3):
        fake.statuses[f"h{number}"] = {"state": "failure", "statuses": []}
    fake.commits["acme/hub"] = [
        {"sha": "rev1", "commit": {"message": "This reverts commit merge1."}}
    ]
    sessions = _sessions(("hub", "acme", "hub"))
    _work(sessions, "hub", pull_request=1)
    # The branch name was used before: only what settled since the work belongs to it.
    _work(sessions, "hub", branch="feature")
    link_outcomes(sessions, _client(fake), NOW)
    assert set(_observed(sessions)) == {(3, "pr_merged"), (3, "ci_failed")}


def test_the_first_work_day_decides_when_there_are_several() -> None:
    fake = FakeGitea()
    fake.pulls["acme/hub"] = [_settled(4, "2026-12-19T10:00:00Z")]
    sessions = _sessions(("hub", "acme", "hub"))
    _work(sessions, "hub", pull_request=4, day=date(2026, 12, 18))
    _work(sessions, "hub", pull_request=4, day=date(2026, 12, 21))
    link_outcomes(sessions, _client(fake), NOW)
    assert set(_observed(sessions)) == {(4, "pr_merged")}


def test_reading_is_not_work() -> None:
    fake = FakeGitea()
    fake.pulls["acme/hub"] = [_settled(5, "2026-12-21T10:00:00Z")]
    sessions = _sessions(("hub", "acme", "hub"))
    _work(sessions, "hub", pull_request=5, tool="gitea.pullrequest.get")
    _work(sessions, "hub", branch="feature", tool="gitea.file.read")
    _work(sessions, "hub", pull_request=5, tool="gitea.tool.no.longer.in.the.catalog")
    assert link_outcomes(sessions, _client(fake), NOW) == 0
    assert fake.paths == []
    _work(sessions, "hub", pull_request=5)
    assert link_outcomes(sessions, _client(fake), NOW) == 1


def test_an_unreadable_catalog_links_nothing(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.setenv("HUB_CATALOG_ROOT", str(tmp_path))
    fake = FakeGitea()
    fake.pulls["acme/hub"] = [_settled(5, "2026-12-21T10:00:00Z")]
    sessions = _sessions(("hub", "acme", "hub"))
    _work(sessions, "hub", pull_request=5)
    assert link_outcomes(sessions, _client(fake), NOW) == 0


@pytest.mark.parametrize(
    ("message", "reverted"),
    [
        ('Revert "Fix"\n\nThis reverts commit merge5.\n', True),
        ("This reverts commit merge5, reversing\nchanges made to abc123.", True),
        ("This reverts commit abc123, reversing\nchanges made to merge5.", False),
        ("Backport of merge5", False),
        ("This reverts commit merge55.", False),
        ("Reapply after merge5\n\nThis reverts commit abc123.", False),
    ],
)
def test_only_a_revert_line_counts_as_a_revert(message: str, reverted: bool) -> None:
    fake = FakeGitea()
    fake.pulls["acme/hub"] = [_settled(5, "2026-12-21T10:00:00Z")]
    fake.commits["acme/hub"] = [{"sha": "later", "commit": {"message": message}}]
    sessions = _sessions(("hub", "acme", "hub"))
    _work(sessions, "hub", pull_request=5)
    link_outcomes(sessions, _client(fake), NOW)
    assert ((5, "reverted") in _observed(sessions)) is reverted


def test_stored_outcomes_are_left_as_they_are() -> None:
    fake = FakeGitea()
    fake.pulls["acme/hub"] = [_settled(8, "2026-12-21T09:30:00Z")]
    sessions = _sessions(("hub", "acme", "hub"))
    _work(sessions, "hub", pull_request=8)
    earlier = NOW - timedelta(hours=1)
    with sessions() as session, session.begin():
        session.add(
            WorkOutcomeRow(
                repository_ref="hub",
                pull_request=8,
                kind="pr_merged",
                commit_sha="merge8",
                observed_at=earlier,
            )
        )
    link_outcomes(sessions, _client(fake), NOW)
    assert _observed(sessions) == {(8, "pr_merged"): earlier}
