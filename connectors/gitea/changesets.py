"""Bounded patching and single-commit Git workspaces for Gitea changesets."""

from __future__ import annotations

import io
import os
import re
import stat
import tempfile
from collections.abc import Iterator, Mapping, Sequence
from contextlib import contextmanager
from pathlib import Path
from threading import Lock
from typing import TYPE_CHECKING, Any, Protocol, cast

from packages.connector_kit import GiteaError, RegisteredRepository
from packages.connector_kit.gitea import TokenProvider

if TYPE_CHECKING:
    from dulwich.repo import Repo

_HUNK = re.compile(r"^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@(?: .*)?$")
_SHA = re.compile(r"^[0-9a-fA-F]{40,64}$")
_NO_FINAL_NEWLINE = "\\ No newline at end of file"
_MAX_CHANGESET_BYTES = 1_000_000
_MAX_OPERATIONS = 50
MAX_WORKSPACE_BYTES = 256 * 1024 * 1024
# Per connect and per read on the Git socket. A clone or push that makes progress may
# take longer; one that stalls must give its worker thread back.
_GIT_TIMEOUT_SECONDS = 60.0
_DULWICH_IDENTITY_LOCK = Lock()
_DULWICH_IDENTITY = {"USER": "mcp-agent", "EMAIL": "mcp-agent@example.com"}
_dulwich_identity_users = 0
_dulwich_identity_previous: dict[str, str | None] = {}


@contextmanager
def _dulwich_clone_identity() -> Iterator[None]:
    """Give Dulwich a bounded reflog identity while at least one clone needs it.

    Dulwich reads the identity from the process environment. The lock covers only the
    switch, never a clone, so one stalled remote cannot hold up other changesets.
    """

    global _dulwich_identity_users
    with _DULWICH_IDENTITY_LOCK:
        if _dulwich_identity_users == 0:
            _dulwich_identity_previous.update(
                {name: os.environ.get(name) for name in _DULWICH_IDENTITY}
            )
            os.environ.update(_DULWICH_IDENTITY)
        _dulwich_identity_users += 1
    try:
        yield
    finally:
        with _DULWICH_IDENTITY_LOCK:
            _dulwich_identity_users -= 1
            if _dulwich_identity_users == 0:
                for name, value in _dulwich_identity_previous.items():
                    if value is None:
                        os.environ.pop(name, None)
                    else:
                        os.environ[name] = value


def _hex_object_id(value: bytes) -> str:
    try:
        decoded = value.decode("ascii")
    except UnicodeDecodeError:
        return value.hex()
    return decoded.casefold() if _SHA.fullmatch(decoded) else value.hex()


def is_git_internal(component: str) -> bool:
    """Whether some file system resolves this path component to the ``.git`` directory."""

    name = component.split(":", 1)[0].rstrip(". ").casefold()
    return name in {".git", "git~1"}


def _http_transport(remote: str, token: str) -> dict[str, Any]:
    """Credentials and a time-limited connection pool for an HTTP(S) remote."""

    if not remote.startswith(("https://", "http://")):
        return {}
    from dulwich.client import default_urllib3_manager
    from dulwich.config import StackedConfig
    from urllib3 import Retry

    pool: Any = default_urllib3_manager(
        StackedConfig.default(), base_url=remote, timeout=_GIT_TIMEOUT_SECONDS
    )
    # The default of three read retries would multiply the timeout on a stalled server.
    pool.connection_pool_kw["retries"] = Retry(total=3, connect=1, read=0)
    return {"username": "oauth2", "password": token, "pool_manager": pool}


class ChangesetWorkspace(Protocol):
    def apply(
        self,
        repository: RegisteredRepository,
        branch: str,
        message: str,
        operations: Sequence[Mapping[str, Any]],
    ) -> dict[str, Any]: ...


def _split_lines(text: str) -> list[str]:
    """Split like Git does: only a line feed ends a line, and it stays on the line."""

    lines = text.split("\n")
    tail = lines.pop()
    return [f"{line}\n" for line in lines] + ([tail] if tail else [])


def apply_unified_patch(original: str, patch: str) -> str:
    """Apply a single-file unified diff with exact context and line-ending matching."""
    if not patch or len(patch.encode("utf-8")) > 300_000 or "\x00" in patch:
        raise GiteaError("GITEA_PATCH_INVALID", "patch is outside the connector budget")
    # Clients often drop the final newline of the patch text itself. Only the
    # "\\ No newline at end of file" marker says that the file has none.
    cut_off = not patch.endswith("\n")
    lines = _split_lines(f"{patch}\n" if cut_off else patch)
    index = 0
    while index < len(lines) and not lines[index].startswith("@@ "):
        if lines[index].startswith(("GIT binary patch", "Binary files ")):
            raise GiteaError("GITEA_PATCH_INVALID", "binary patches are not supported")
        index += 1
    if index == len(lines):
        raise GiteaError("GITEA_PATCH_INVALID", "patch contains no unified diff hunk")

    source = _split_lines(original)
    # Clients read CRLF files but often write the patch with plain line feeds. When every
    # line of the file ends in CRLF there is only one meaning: keep the file's endings.
    crlf = "\r" not in patch and 0 < original.count("\n") == original.count("\r\n")
    output: list[str] = []
    source_index = 0
    seen_hunk = False
    while index < len(lines):
        header = lines[index].rstrip("\r\n")
        match = _HUNK.fullmatch(header)
        if match is None:
            raise GiteaError("GITEA_PATCH_INVALID", "patch contains an invalid hunk header")
        seen_hunk = True
        old_start = int(match.group(1))
        old_count = int(match.group(2) or "1")
        new_count = int(match.group(4) or "1")
        # A hunk that removes nothing names the line it follows, not the line it starts at.
        target_index = old_start if old_count == 0 else max(old_start - 1, 0)
        if target_index < source_index or target_index > len(source):
            raise GiteaError("GITEA_PATCH_CONFLICT", "patch hunks overlap or exceed the file")
        output.extend(source[source_index:target_index])
        source_index = target_index
        index += 1
        consumed = 0
        produced = 0
        while index < len(lines) and not lines[index].startswith("@@ "):
            line = lines[index]
            if line[0] not in {" ", "+", "-"}:
                raise GiteaError("GITEA_PATCH_INVALID", "patch contains an invalid hunk line")
            marker, value = line[0], line[1:]
            if index + 1 < len(lines) and lines[index + 1].startswith(_NO_FINAL_NEWLINE):
                value = value.removesuffix("\n")
                index += 1
            elif crlf:
                value = value.removesuffix("\n") + "\r\n"
            elif cut_off and index == len(lines) - 1 and source[source_index:] == [value[:-1]]:
                value = value[:-1]
            if marker in {" ", "-"}:
                if source_index >= len(source) or source[source_index] != value:
                    raise GiteaError("GITEA_PATCH_CONFLICT", "patch context does not match")
                source_index += 1
                consumed += 1
            if marker in {" ", "+"}:
                output.append(value)
                produced += 1
            index += 1
        if consumed != old_count or produced != new_count:
            raise GiteaError("GITEA_PATCH_INVALID", "patch hunk counts do not match")
    if not seen_hunk:
        raise GiteaError("GITEA_PATCH_INVALID", "patch contains no hunks")
    output.extend(source[source_index:])
    if any(not line.endswith("\n") for line in output[:-1]):
        raise GiteaError("GITEA_PATCH_CONFLICT", "patch adds lines after an unterminated line")
    result = "".join(output)
    if len(result.encode("utf-8")) > 200_000:
        raise GiteaError("GITEA_INPUT_INVALID", "patched file exceeds the connector budget")
    return result


def validate_operations(operations: Sequence[Mapping[str, Any]]) -> tuple[dict[str, Any], ...]:
    if not 1 <= len(operations) <= _MAX_OPERATIONS:
        raise GiteaError("GITEA_CHANGESET_INVALID", "changeset operation count is invalid")
    total = 0
    normalized: list[dict[str, Any]] = []
    touched: set[str] = set()
    for raw in operations:
        kind = str(raw.get("kind", ""))
        if kind not in {"create", "update", "delete", "move", "patch"}:
            raise GiteaError("GITEA_CHANGESET_INVALID", "changeset operation kind is invalid")
        path = str(raw.get("path", ""))
        if not path or path in touched:
            raise GiteaError("GITEA_CHANGESET_INVALID", "changeset paths must be unique")
        touched.add(path)
        operation: dict[str, Any] = {"kind": kind, "path": path}
        for field in ("content", "patch", "expectedSha", "destinationPath"):
            if field in raw and raw[field] is not None:
                operation[field] = str(raw[field])
        if kind in {"update", "delete", "move", "patch"} and not _SHA.fullmatch(
            operation.get("expectedSha", "")
        ):
            raise GiteaError("GITEA_CHANGESET_INVALID", "expectedSha is required and invalid")
        if kind in {"create", "update"} and "content" not in operation:
            raise GiteaError("GITEA_CHANGESET_INVALID", "content is required")
        if kind == "patch" and "patch" not in operation:
            raise GiteaError("GITEA_CHANGESET_INVALID", "patch text is required")
        if kind == "move" and not operation.get("destinationPath"):
            raise GiteaError("GITEA_CHANGESET_INVALID", "destinationPath is required")
        destination = operation.get("destinationPath")
        if destination is not None:
            if destination in touched:
                raise GiteaError("GITEA_CHANGESET_INVALID", "changeset paths must be unique")
            touched.add(destination)
        total += sum(len(str(value).encode("utf-8")) for value in operation.values())
        normalized.append(operation)
    if total > _MAX_CHANGESET_BYTES:
        raise GiteaError("GITEA_CHANGESET_INVALID", "changeset exceeds the connector budget")
    return tuple(normalized)


class DulwichChangesetWorkspace:
    """Apply an already-validated changeset through a fixed, isolated Git workflow."""

    def __init__(self, base_url: str, token_provider: TokenProvider, token_reference: str) -> None:
        self._base_url = base_url.rstrip("/")
        self._token_provider = token_provider
        self._token_reference = token_reference

    @staticmethod
    def _relative(root: Path, value: str) -> Path:
        if not value or value.startswith(("/", "\\")) or "\\" in value:
            raise GiteaError("GITEA_PATH_INVALID", "repository file path is invalid")
        parts = value.split("/")
        if any(not part or part in {".", ".."} or "\x00" in part for part in parts):
            raise GiteaError("GITEA_PATH_INVALID", "repository file path is invalid")
        if any(is_git_internal(part) for part in parts):
            raise GiteaError(
                "GITEA_PATH_PROTECTED", "Git metadata cannot be changed through the connector"
            )
        target = root.joinpath(*parts)
        # A tracked link could lead to .git, to a CI directory or out of the checkout.
        parents = list(target.parents)
        if any(parent.is_symlink() for parent in parents[: parents.index(root)]):
            raise GiteaError("GITEA_PATH_INVALID", "repository file path crosses a symbolic link")
        try:
            target.parent.resolve(strict=False).relative_to(root.resolve())
        except ValueError as exc:
            raise GiteaError("GITEA_PATH_INVALID", "repository file path is invalid") from exc
        return target

    @classmethod
    def _target(cls, repo: Repo, root: Path, relative: str) -> Path:
        """Resolve one path and refuse any tracked symbolic link above it."""

        target = cls._relative(root, relative)
        index = repo.open_index()
        parts = relative.split("/")
        for depth in range(1, len(parts)):
            parent = "/".join(parts[:depth]).encode("utf-8")
            if parent in index and stat.S_ISLNK(getattr(index[parent], "mode", 0)):
                raise GiteaError(
                    "GITEA_PATH_INVALID", "repository file path crosses a symbolic link"
                )
        return target

    @staticmethod
    def _index_entry(repo: Repo, relative: str) -> tuple[str | None, bool]:
        """Return the tracked object ID of a path and whether it is a regular file."""

        try:
            entry = repo.open_index()[relative.encode("utf-8")]
        except KeyError:
            return None, False
        sha = getattr(entry, "sha", None)
        regular = stat.S_ISREG(getattr(entry, "mode", 0))
        return (_hex_object_id(sha), regular) if sha is not None else (None, False)

    @staticmethod
    def _head_tree(repo: Repo) -> bytes:
        return cast(bytes, cast(Any, repo[repo.head()]).tree)

    @staticmethod
    def _tracked_text(repo: Repo, sha: str) -> str:
        """Read the committed text, so a patch sees the same bytes as its preview."""

        try:
            blob = cast(Any, repo.object_store)[sha.encode("ascii")]
            return bytes(blob.as_raw_string()).decode("utf-8")
        except UnicodeDecodeError as exc:
            raise GiteaError("GITEA_PATCH_INVALID", "only UTF-8 text can be patched") from exc

    def apply(
        self,
        repository: RegisteredRepository,
        branch: str,
        message: str,
        operations: Sequence[Mapping[str, Any]],
    ) -> dict[str, Any]:
        # Dulwich is only needed for an actual write; importing it here keeps it out
        # of connector memory while PR writes are disabled or unused.
        from dulwich import porcelain
        from dulwich.ignore import IgnoreFilterManager

        normalized = validate_operations(operations)
        token = self._token_provider.get_token(self._token_reference)
        remote = f"{self._base_url}/{repository.owner}/{repository.name}.git"
        stderr = io.BytesIO()
        transport = _http_transport(remote, token)
        with tempfile.TemporaryDirectory(prefix="itworx-gitea-") as temporary:
            root = Path(temporary) / "repository"
            repo: Repo | None = None
            try:
                with _dulwich_clone_identity():
                    repo = porcelain.clone(
                        remote, root, branch=branch, depth=1, errstream=stderr, **transport
                    )
                # Nothing in a checkout may run in the connector.
                repo.hooks.clear()
                workspace_bytes = sum(
                    entry.stat(follow_symlinks=False).st_size
                    for entry in root.rglob("*")
                    if entry.is_file() and not entry.is_symlink()
                )
                if workspace_bytes > MAX_WORKSPACE_BYTES:
                    raise GiteaError(
                        "GITEA_CHANGESET_TOO_LARGE",
                        "repository exceeds the changeset workspace budget",
                    )
                changed: list[str] = []
                added: list[str] = []
                for operation in normalized:
                    kind = operation["kind"]
                    relative = operation["path"]
                    target = self._target(repo, root, relative)
                    actual_sha, regular = self._index_entry(repo, relative)
                    expected_sha = operation.get("expectedSha")
                    if expected_sha is not None and actual_sha != expected_sha.casefold():
                        raise GiteaError(
                            "GITEA_CHANGESET_CONFLICT", f"stale expectedSha for {relative}"
                        )
                    changed.append(relative)
                    if kind == "create":
                        if actual_sha is not None or os.path.lexists(target):
                            raise GiteaError(
                                "GITEA_CHANGESET_CONFLICT", f"file already exists: {relative}"
                            )
                        target.parent.mkdir(parents=True, exist_ok=True)
                        target.write_bytes(operation["content"].encode("utf-8"))
                        added.append(relative)
                        continue
                    if actual_sha is None:
                        raise GiteaError(
                            "GITEA_CHANGESET_CONFLICT", f"file does not exist: {relative}"
                        )
                    if kind in {"update", "patch"}:
                        if not regular or target.is_symlink():
                            raise GiteaError(
                                "GITEA_PATH_INVALID", f"not a regular file: {relative}"
                            )
                        content = (
                            operation["content"]
                            if kind == "update"
                            else apply_unified_patch(
                                self._tracked_text(repo, actual_sha), operation["patch"]
                            )
                        )
                        target.write_bytes(content.encode("utf-8"))
                    elif kind == "delete":
                        target.unlink()
                    else:
                        destination = str(operation["destinationPath"])
                        destination_target = self._target(repo, root, destination)
                        if os.path.lexists(destination_target):
                            raise GiteaError(
                                "GITEA_CHANGESET_CONFLICT", f"file already exists: {destination}"
                            )
                        destination_target.parent.mkdir(parents=True, exist_ok=True)
                        os.replace(target, destination_target)
                        changed.append(destination)
                        added.append(destination)
                ignored = IgnoreFilterManager.from_repo(repo)
                skipped = [path for path in added if ignored.is_ignored(path)]
                if skipped:
                    raise GiteaError(
                        "GITEA_CHANGESET_IGNORED_PATH",
                        f"an ignore rule of the repository matches {', '.join(skipped[:5])}; "
                        "choose another path or change that rule in the same changeset",
                    )
                # Unlike porcelain.add, staging the exact paths never skips a tracked file
                # that an ignore rule matches.
                repo.get_worktree().stage(changed)
                if repo.open_index().commit(repo.object_store) == self._head_tree(repo):
                    raise GiteaError("GITEA_CHANGESET_EMPTY", "changeset produces no change")
                commit_sha = _hex_object_id(
                    porcelain.commit(
                        repo,
                        message=message.encode("utf-8"),
                        author=b"ChatGPT MCP <mcp-agent@example.com>",
                        committer=b"ChatGPT MCP <mcp-agent@example.com>",
                        no_verify=True,
                    )
                )
                porcelain.push(
                    repo,
                    remote,
                    refspecs=f"refs/heads/{branch}:refs/heads/{branch}",
                    force=False,
                    errstream=stderr,
                    **transport,
                )
            except GiteaError:
                raise
            except Exception as exc:
                raise GiteaError(
                    "GITEA_CHANGESET_FAILED", "bounded Git changeset could not be committed"
                ) from exc
            finally:
                if repo is not None:
                    repo.close()
        return {
            "commitSha": commit_sha,
            "branch": branch,
            "operationCount": len(normalized),
            "atomic": True,
        }
