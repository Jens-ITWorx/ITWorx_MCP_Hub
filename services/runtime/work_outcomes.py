"""Link attributed work to what happened to it in Gitea: merged, closed, CI result, reverted.

The worker reads Gitea with its own read-only token. These reads are not MCP tool calls
and are not audited as such; each run logs one summary line. Outcome rows are append-only
and written insert-if-absent, so a repeated run never duplicates them and never corrects a
row that is already stored.
"""

from __future__ import annotations

import logging
import os
import re
import time
from collections import defaultdict
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import UTC, date, datetime, timedelta
from pathlib import Path
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from packages.connector_kit import (
    FileTokenProvider,
    GiteaError,
    GiteaRepositoryRegistry,
    GiteaSettings,
    RegisteredRepository,
    discover_repositories,
)

# The plain client: the connector's resilient one raises every timeout to 60 seconds.
from packages.connector_kit.gitea import GiteaClient
from services.control_api.catalog import load_document
from services.control_api.persistence.models import (
    NIL_UUID,
    AnalyticsRepositoryRow,
    UsageWorkKeyRow,
    WorkOutcomeRow,
)
from services.runtime.common import deterministic_id, load_json_environment
from services.runtime.connector_gitea import bootstrap_repositories

LOGGER = logging.getLogger(__name__)
OUTCOME_WINDOW = timedelta(days=30)
# A branch that never got a pull request stops being polled after this long.
BRANCH_WITHOUT_PR_WINDOW = timedelta(days=7)
# Post-merge CI that has not reported by then is not coming.
POST_MERGE_CI_WAIT = timedelta(hours=24)
PULL_REQUEST_PAGES = 3
PAGE_SIZE = 50
DETAIL_LIMIT = 200
_FAILED_STATES = {"failure", "error"}
# The line `git revert` writes. Any other mention of a commit is not a revert; for a merge
# the same line goes on with "reversing changes made to <parent>".
_REVERT = re.compile(r"\bThis reverts commit ([0-9A-Za-z]+)")
# Short: these reads run inside the worker's reconcile cycle.
GITEA_TIMEOUT_SECONDS = 5.0
ROTATION_SECONDS = 900
_warned = False
_cached_client: GiteaClient | None = None

Sessions = Callable[[], Session]


def worker_gitea_client() -> GiteaClient | None:
    """The worker's read-only Gitea client, or None while it is not configured."""
    global _warned, _cached_client
    if _cached_client is not None:
        return _cached_client
    endpoint = os.environ.get("GITEA_ENDPOINT", "").strip()
    reference = os.environ.get("WORKER_GITEA_TOKEN_FILE", "/run/secrets/worker_gitea_token")
    provider = FileTokenProvider()
    try:
        if not endpoint:
            raise GiteaError("GITEA_CONFIGURATION_INVALID", "GITEA_ENDPOINT is not set")
        provider.get_token(reference)
        settings = GiteaSettings(
            base_url=endpoint, token_reference=reference, timeout_seconds=GITEA_TIMEOUT_SECONDS
        )
    except (GiteaError, ValueError) as error:
        if not _warned:
            code = error.code if isinstance(error, GiteaError) else "GITEA_CONFIGURATION_INVALID"
            LOGGER.warning("work outcomes disabled: %s", code)
            _warned = True
        return None
    _cached_client = GiteaClient(settings, provider)
    return _cached_client


def _registered(client: GiteaClient) -> tuple[list[RegisteredRepository], dict[str, str]]:
    repositories, projects = bootstrap_repositories(
        load_json_environment("GITEA_REPOSITORIES_JSON", list)
    )
    registry = GiteaRepositoryRegistry(tuple(repositories))
    default_branches: dict[str, str] = {}
    discovery_project = os.environ.get("GITEA_AUTO_DISCOVER_PROJECT", "").strip().lower()
    if discovery_project:
        projects.add(discovery_project)
        discovered = discover_repositories(client, client)
        default_branches = {
            str(item.get("full_name", "")).casefold(): str(item.get("default_branch") or "")
            for item in discovered
        }
        registry.add_discovered(
            deterministic_id("project", discovery_project), discovery_project, discovered
        )
    listed = [
        item for project in projects for item in registry.list(deterministic_id("project", project))
    ]
    return listed, default_branches


def refresh_repositories(sessions: Sessions, client: GiteaClient, now: datetime) -> int:
    """Store owner/name behind every repository ref the Gitea connector would use."""
    repositories, default_branches = _registered(client)
    with sessions() as session, session.begin():
        for repository in repositories:
            row = session.get(AnalyticsRepositoryRow, repository.repository_ref)
            if row is None:
                row = AnalyticsRepositoryRow(repository_ref=repository.repository_ref)
            row.owner = repository.owner
            row.name = repository.name
            row.default_branch = (
                default_branches.get(repository.qualified_name.casefold()) or row.default_branch
            )
            row.refreshed_at = now
            session.add(row)
    return len(repositories)


@dataclass
class _PullRequestState:
    merged_sha: str | None = None
    merged_at: datetime | None = None
    closed_unmerged: bool = False
    reverted: bool = False
    ci_shas: set[str] = field(default_factory=set)

    def final(self, now: datetime) -> bool:
        if self.closed_unmerged:
            return True
        if self.merged_sha is None or self.merged_at is None:
            return False
        return self.merged_sha in self.ci_shas or self.merged_at + POST_MERGE_CI_WAIT <= now


@dataclass
class _Work:
    """Open work of one audit repository ref: the first (and last) day of each key."""

    pull_requests: dict[int, date] = field(default_factory=dict)
    branches: dict[str, tuple[date, date]] = field(default_factory=dict)


def _aware(value: datetime, like: datetime) -> datetime:
    return value if value.tzinfo else value.replace(tzinfo=like.tzinfo)


def _known_states(
    session: Session, refs: set[str], now: datetime
) -> tuple[dict[tuple[str, int], _PullRequestState], dict[tuple[str, str], set[int]]]:
    states: dict[tuple[str, int], _PullRequestState] = defaultdict(_PullRequestState)
    by_branch: dict[tuple[str, str], set[int]] = defaultdict(set)
    for row in session.scalars(
        select(WorkOutcomeRow).where(WorkOutcomeRow.repository_ref.in_(refs))
    ):
        state = states[(row.repository_ref, row.pull_request)]
        if row.branch:
            by_branch[(row.repository_ref, row.branch)].add(row.pull_request)
        if row.kind == "pr_merged":
            state.merged_sha = row.commit_sha
            state.merged_at = _aware(row.observed_at, now)
        elif row.kind == "pr_closed_unmerged":
            state.closed_unmerged = True
        elif row.kind == "reverted":
            state.reverted = True
        else:
            state.ci_shas.add(row.commit_sha)
    return states, by_branch


def _resolver(session: Session) -> Callable[[str], RegisteredRepository | None]:
    rows = list(session.scalars(select(AnalyticsRepositoryRow)))
    by_ref = {row.repository_ref: row for row in rows}
    by_name = {f"{row.owner}/{row.name}".casefold(): row for row in rows}

    def resolve(ref: str) -> RegisteredRepository | None:
        row = by_ref.get(ref) or by_name.get(ref.casefold())
        if row is None:
            return None
        return RegisteredRepository(
            repository_ref=row.repository_ref,
            project_id=NIL_UUID,
            owner=row.owner,
            name=row.name,
            source_uri=f"itworx-git://analytics/{row.repository_ref}",
        )

    return resolve


def _ci_outcome(combined: dict[str, Any]) -> tuple[str, str | None] | None:
    state = str(combined.get("state") or "")
    if state == "success":
        return "ci_passed", None
    if state not in _FAILED_STATES:
        return None
    failing = sorted(
        str(item.get("context", ""))
        for item in combined.get("statuses") or []
        if isinstance(item, dict) and (item.get("status") or item.get("state")) in _FAILED_STATES
    )
    return "ci_failed", (", ".join(name for name in failing if name)[:DETAIL_LIMIT] or None)


@dataclass(frozen=True)
class _Outcome:
    branch: str | None
    pull_request: int
    kind: str
    commit_sha: str
    detail: str | None = None
    # When it happened, if Gitea says so; otherwise the moment it was observed is stored.
    at: datetime | None = None


def _settled_at(pull: dict[str, Any]) -> datetime | None:
    """When Gitea merged or closed the pull request, if it did and reports a usable time."""
    if pull.get("merged"):
        value = pull.get("merged_at") or pull.get("closed_at")
    elif pull.get("state") == "closed":
        value = pull.get("closed_at")
    else:
        return None
    try:
        settled = datetime.fromisoformat(str(value))
    except ValueError:
        return None
    return settled.astimezone(UTC) if settled.tzinfo else None


def _observe_pull_request(
    client: GiteaClient, repository: RegisteredRepository, pull: dict[str, Any], now: datetime
) -> list[_Outcome]:
    number = int(pull["number"])
    head = pull.get("head") or {}
    branch = str(head.get("ref") or "")[:300] or None
    head_sha = str(head.get("sha") or "")
    merge_sha = str(pull.get("merge_commit_sha") or "")
    settled = _settled_at(pull)
    if settled is not None and settled > now:
        settled = None
    outcomes: list[_Outcome] = []
    if pull.get("merged") and merge_sha:
        outcomes.append(_Outcome(branch, number, "pr_merged", merge_sha, at=settled))
    elif pull.get("state") == "closed":
        outcomes.append(_Outcome(branch, number, "pr_closed_unmerged", head_sha, at=settled))
    # A rebase or fast-forward merge reports the head as the merge commit: ask once.
    for sha in dict.fromkeys((head_sha, merge_sha if pull.get("merged") else "")):
        if not sha:
            continue
        observed = _ci_outcome(client.combined_status(repository, sha))
        if observed is not None:
            outcomes.append(_Outcome(branch, number, observed[0], sha, observed[1]))
    return outcomes


def _record(session: Session, ref: str, outcomes: list[_Outcome], now: datetime) -> int:
    written = 0
    for outcome in dict.fromkeys(outcomes):
        exists = session.scalar(
            select(WorkOutcomeRow.id).where(
                WorkOutcomeRow.repository_ref == ref,
                WorkOutcomeRow.pull_request == outcome.pull_request,
                WorkOutcomeRow.kind == outcome.kind,
                WorkOutcomeRow.commit_sha == outcome.commit_sha[:40],
            )
        )
        if exists is None:
            session.add(
                WorkOutcomeRow(
                    repository_ref=ref,
                    branch=outcome.branch,
                    pull_request=outcome.pull_request,
                    kind=outcome.kind,
                    commit_sha=outcome.commit_sha[:40],
                    observed_at=outcome.at or now,
                    detail=outcome.detail,
                    source="gitea",
                )
            )
            # The session does not autoflush: make the row visible to the next check.
            session.flush()
            written += 1
    return written


def _writing_tools() -> set[str]:
    """Tools the catalog declares as writing. Reading a branch or pull request is not work on it."""
    root = Path(os.environ.get("HUB_CATALOG_ROOT", "/opt/hub/catalog"))
    names: set[str] = set()
    for path in sorted((root / "tools").glob("*.yaml")):
        document = load_document(path)
        spec = document.get("spec") if isinstance(document, dict) else None
        if isinstance(spec, dict) and spec.get("readOnly") is False:
            names.add(str(spec.get("canonicalName", "")))
    if not names:
        LOGGER.warning("work outcomes: the catalog declares no writing tools, nothing to link")
    return names


def _open_work(
    session: Session, now: datetime, writing_tools: set[str]
) -> tuple[
    dict[str, _Work], dict[tuple[str, int], _PullRequestState], dict[tuple[str, str], set[int]]
]:
    since = (now - OUTCOME_WINDOW).date()
    work: dict[str, _Work] = defaultdict(_Work)
    for tool, ref, branch, pull_request, day in session.execute(
        select(
            UsageWorkKeyRow.tool_name,
            UsageWorkKeyRow.repository_ref,
            UsageWorkKeyRow.branch,
            UsageWorkKeyRow.pull_request,
            UsageWorkKeyRow.day,
        ).where(UsageWorkKeyRow.day >= since, UsageWorkKeyRow.repository_ref != "")
    ):
        if tool not in writing_tools:
            continue
        if pull_request:
            pull_requests = work[ref].pull_requests
            pull_requests[pull_request] = min(day, pull_requests.get(pull_request, day))
        elif branch:
            first, last = work[ref].branches.get(branch, (day, day))
            work[ref].branches[branch] = (min(day, first), max(day, last))
    states, by_branch = _known_states(session, set(work), now)
    return work, states, by_branch


def link_outcomes(
    sessions: Sessions,
    client: GiteaClient,
    now: datetime,
    *,
    max_repositories: int = 25,
    max_pull_requests: int = 30,
    deadline: float | None = None,
) -> int:
    """Append new outcomes for open work of the last 30 days; returns rows written.

    ``deadline`` is a ``time.monotonic()`` value: no Gitea call starts after it. An
    unavailable Gitea ends the run; the next one starts where this one stopped.
    """

    def expired() -> bool:
        return deadline is not None and time.monotonic() >= deadline

    writing_tools = _writing_tools()
    with sessions() as session:
        work, states, by_branch = _open_work(session, now, writing_tools)
        resolve = _resolver(session)
    written = 0
    checked = 0
    # Rotate the starting repository every 15 minutes, so that with more repositories
    # with open work than one run checks, each still gets its turn.
    ordered = sorted(work)
    if ordered:
        offset = int(now.timestamp() // ROTATION_SECONDS) % len(ordered)
        ordered = ordered[offset:] + ordered[:offset]
    for ref in ordered:
        if checked >= max_repositories:
            break
        repository = resolve(ref)
        if repository is None:
            continue
        item = work[ref]
        open_prs = {n for n in item.pull_requests if not states[(ref, n)].final(now)}
        open_branches = {
            branch
            for branch, (_, day) in item.branches.items()
            if any(not states[(ref, n)].final(now) for n in by_branch.get((ref, branch), ()))
            or (not by_branch.get((ref, branch)) and day >= (now - BRANCH_WITHOUT_PR_WINDOW).date())
        }
        if not open_prs and not open_branches:
            continue
        if expired():
            break
        checked += 1
        outcomes: list[_Outcome] = []
        try:
            pulls = _recent_pull_requests(client, repository)
            by_head: dict[str, set[int]] = defaultdict(set)
            for number, pull in pulls.items():
                by_head[str((pull.get("head") or {}).get("ref") or "")].add(number)
            # Per pull request the first day it was worked on, by number or by branch.
            targets = {number: item.pull_requests[number] for number in open_prs}
            for branch in open_branches:
                first_day = item.branches[branch][0]
                for number in by_head.get(branch, set()) | {
                    n for n in by_branch.get((ref, branch), ()) if not states[(ref, n)].final(now)
                }:
                    targets[number] = min(first_day, targets.get(number, first_day))
            # Newest first: older pull requests are usually settled already.
            for number in sorted(targets, reverse=True)[:max_pull_requests]:
                if expired():
                    break
                found = pulls.get(number)
                if found is None:
                    try:
                        found = client.pull_request(repository, number)
                    except GiteaError as error:
                        # A tool argument can name a pull request that does not exist.
                        if error.code != "GITEA_NOT_FOUND":
                            raise
                        continue
                settled = _settled_at(found)
                if settled is not None and settled.date() < targets[number]:
                    continue  # Settled before anyone worked on it: not an outcome of that work.
                outcomes.extend(_observe_pull_request(client, repository, found, now))
        except GiteaError as error:
            LOGGER.warning("work outcomes: %s skipped: %s", ref, error.code)
            if error.code == "GITEA_UNAVAILABLE":
                stopped = True
            else:
                stopped = False
        else:
            stopped = False
        if outcomes:
            with sessions() as session, session.begin():
                written += _record(session, ref, outcomes, now)
        if stopped:
            LOGGER.info("work outcomes: Gitea unavailable, %d outcomes written", written)
            return written
    if not expired():
        written += _scan_reverts(sessions, client, now, resolve, expired)
    LOGGER.info("work outcomes: %d repositories checked, %d outcomes written", checked, written)
    return written


def _recent_pull_requests(
    client: GiteaClient, repository: RegisteredRepository
) -> dict[int, dict[str, Any]]:
    pulls: dict[int, dict[str, Any]] = {}
    for page in range(1, PULL_REQUEST_PAGES + 1):
        items = client.pull_requests(repository, page, PAGE_SIZE, state="all")
        for pull in items:
            if isinstance(pull.get("number"), int):
                pulls[pull["number"]] = pull
        if len(items) < PAGE_SIZE:
            break
    return pulls


def _scan_reverts(
    sessions: Sessions,
    client: GiteaClient,
    now: datetime,
    resolve: Callable[[str], RegisteredRepository | None],
    expired: Callable[[], bool] = lambda: False,
) -> int:
    """Mark merged pull requests whose merge commit a later default-branch commit reverts."""
    since = now - OUTCOME_WINDOW
    with sessions() as session:
        merged: dict[str, dict[str, tuple[int, str | None]]] = defaultdict(dict)
        reverted = {
            (row.repository_ref, row.pull_request)
            for row in session.scalars(
                select(WorkOutcomeRow).where(WorkOutcomeRow.kind == "reverted")
            )
        }
        for row in session.scalars(
            select(WorkOutcomeRow).where(
                WorkOutcomeRow.kind == "pr_merged", WorkOutcomeRow.observed_at >= since
            )
        ):
            if (row.repository_ref, row.pull_request) not in reverted and row.commit_sha:
                merged[row.repository_ref][row.commit_sha] = (row.pull_request, row.branch)
    written = 0
    for ref, merge_shas in sorted(merged.items()):
        repository = resolve(ref)
        if repository is None:
            continue
        if expired():
            break
        try:
            commits = client.commits(repository, 1, PAGE_SIZE)
        except GiteaError as error:
            LOGGER.warning("work outcomes: revert scan of %s skipped: %s", ref, error.code)
            if error.code == "GITEA_UNAVAILABLE":
                break
            continue
        outcomes = []
        for commit in commits:
            message = str((commit.get("commit") or {}).get("message") or "")
            sha = str(commit.get("sha") or "")
            for merge_sha in dict.fromkeys(_REVERT.findall(message)):
                if sha and merge_sha in merge_shas:
                    pull_request, branch = merge_shas[merge_sha]
                    outcomes.append(_Outcome(branch, pull_request, "reverted", sha))
        if outcomes:
            with sessions() as session, session.begin():
                written += _record(session, ref, outcomes, now)
    return written
