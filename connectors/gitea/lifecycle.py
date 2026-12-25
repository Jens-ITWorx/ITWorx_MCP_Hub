"""Bounded helpers for destructive Gitea pull-request lifecycle cleanup."""

from __future__ import annotations

import re
from typing import Any, Protocol

from packages.connector_kit import GiteaError, RegisteredRepository
from packages.connector_kit.gitea import read_all_pages

_VIRTUAL_PULL_HEAD = re.compile(r"refs/pull/[1-9][0-9]*/head")
_MAX_PULL_REQUESTS = 2_000


class PullRequestReader(Protocol):
    def pull_requests(
        self, repository: RegisteredRepository, page: int, limit: int, *, state: str = "all"
    ) -> list[dict[str, Any]]: ...


def cleanup_basis(
    client: PullRequestReader,
    repository: RegisteredRepository,
    branch: str,
    expected_head_sha: str,
) -> tuple[dict[str, Any] | None, dict[str, Any] | None]:
    """Return the merged/closed PR proving one exact branch is cleanup-eligible."""

    def is_related(item: dict[str, Any]) -> bool:
        head = item.get("head") or {}
        head_ref = str(head.get("ref", ""))
        return head_ref == branch or bool(
            str(head.get("sha", "")) == expected_head_sha and _VIRTUAL_PULL_HEAD.fullmatch(head_ref)
        )

    def incomplete() -> GiteaError:
        return GiteaError(
            "GITEA_PULL_REQUESTS_TRUNCATED",
            "the repository has too many pull requests to prove that this branch is unused; "
            "delete it in the Gitea web UI",
        )

    open_pulls, truncated = read_all_pages(
        lambda page, limit: client.pull_requests(repository, page, limit, state="open"),
        max_items=_MAX_PULL_REQUESTS,
        strict=True,
    )
    if any(is_related(item) for item in open_pulls):
        raise GiteaError(
            "GITEA_TARGET_INVALID",
            "branch is still referenced by an open pull request; close or merge it first",
        )
    if truncated:
        raise incomplete()
    related: list[dict[str, Any]] = []

    def load_closed(page: int, limit: int) -> list[dict[str, Any]]:
        # Gitea lists the newest first; the first page with a match settles the question.
        if related:
            return []
        pulls = client.pull_requests(repository, page, limit, state="closed")
        related.extend(item for item in pulls if is_related(item))
        return pulls

    _, truncated = read_all_pages(load_closed, max_items=_MAX_PULL_REQUESTS, strict=True)
    if truncated and not related:
        raise incomplete()
    merged = next((item for item in related if bool(item.get("merged", False))), None)
    closed = next(
        (
            item
            for item in related
            if str(item.get("state", "")) == "closed" and not bool(item.get("merged", False))
        ),
        None,
    )
    if merged is None and closed is None:
        raise GiteaError(
            "GITEA_TARGET_INVALID",
            "only a change branch from a merged or closed pull request can be deleted",
        )
    return merged, closed
