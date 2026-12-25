"""Write paths, changeset workspaces and the CI-file merge gate stay inside their boundary."""

from __future__ import annotations

import os
import socket
import threading
import time
from collections.abc import Iterator, Mapping, Sequence
from pathlib import Path
from typing import Any

import httpx
import pytest
from dulwich import porcelain
from dulwich.object_store import iter_tree_contents
from dulwich.objects import Blob
from dulwich.repo import Repo

from connectors.gitea import changesets
from connectors.gitea.changesets import DulwichChangesetWorkspace, apply_unified_patch
from packages.connector_kit import (
    GiteaClient,
    GiteaError,
    GiteaSettings,
    RegisteredRepository,
    StaticTokenProvider,
)
from tests.test_gitea_connector import PROJECT_ID, connector, context

HEAD = "e" * 40
BRANCH = "codex" "/changes"
REPOSITORY = RegisteredRepository(
    repository_ref="hub",
    project_id=PROJECT_ID,
    owner="acme",
    name="hub",
    source_uri="itworx-git://hub/hub",
    private=True,
)


# --- Contents paths -------------------------------------------------------------------------


def _recording_client() -> tuple[GiteaClient, list[tuple[str, str]]]:
    seen: list[tuple[str, str]] = []

    def handle(request: httpx.Request) -> httpx.Response:
        seen.append((request.method, request.url.raw_path.decode("ascii").split("?")[0]))
        return httpx.Response(200, json={}, request=request)

    client = GiteaClient(
        GiteaSettings(
            base_url="http://gitea.test",
            token_reference="docker-secret://gitea_mcp_token",  # noqa: S106
            allow_insecure_http_for_tests=True,
        ),
        StaticTokenProvider("fixture-token"),
        transport=httpx.MockTransport(handle),
    )
    return client, seen


def test_every_contents_route_encodes_each_path_segment() -> None:
    client, seen = _recording_client()
    path = ("%2Egitea", "a b", "100%.md")
    prefix = "/api/v1/repos/acme/hub/contents/"
    encoded = "%252Egitea/a%20b/100%25.md"
    try:
        client.file(REPOSITORY, path, "main")
        client.contents(REPOSITORY, path)
        client.create_file(REPOSITORY, path, branch="b", content="x", message="m")
        client.update_file(REPOSITORY, path, branch="b", content="x", message="m", sha="d" * 40)
        client.delete_file(REPOSITORY, path, branch="b", message="m", sha="d" * 40)
    finally:
        client.close()
    assert seen == [
        (method, prefix + encoded) for method in ("GET", "GET", "POST", "PUT", "DELETE")
    ]


@pytest.mark.parametrize("path", [("docs", ".."), (".", "a.md"), ("a/b",), ("",)])
def test_contents_writes_refuse_traversal_segments(path: tuple[str, ...]) -> None:
    client, seen = _recording_client()
    try:
        with pytest.raises(GiteaError):
            client.create_file(REPOSITORY, path, branch="b", content="x", message="m")
        with pytest.raises(GiteaError):
            client.delete_file(REPOSITORY, path, branch="b", message="m", sha="d" * 40)
    finally:
        client.close()
    assert seen == []


def _write_attempts(instance: Any, path: str) -> list[Any]:
    create = [{"kind": "create", "path": path, "content": "x"}]
    move = [
        {
            "kind": "move",
            "path": "README.md",
            "destinationPath": path,
            "expectedSha": "d" * 40,
        }
    ]
    return [
        lambda: instance.file_create(context(), "hub-repository", path, BRANCH, "x", "m"),
        lambda: instance.file_update(context(), "hub-repository", path, BRANCH, "x", "m", "d" * 40),
        lambda: instance.file_delete(context(), "hub-repository", path, BRANCH, "m", "d" * 40),
        lambda: instance.changeset_preview(context(), "hub-repository", BRANCH, create),
        lambda: instance.changeset_apply(context(), "hub-repository", BRANCH, "m", create),
        lambda: instance.changeset_apply(context(), "hub-repository", BRANCH, "m", move),
    ]


@pytest.mark.parametrize(
    "path",
    [
        "%2Egitea/workflows/managed-validation.yml",
        "%2egitea/workflows/x.yml",
        ".git%65a/workflows/x.yml",
        "%252Egitea/workflows/x.yml",
        ".gitea%2Fworkflows%2Fx.yml",
        "docs%2F..%2F.github/workflows/x.yml",
        ".forgejo%5Cworkflows%5Cx.yml",
        ".git/config",
        "vendor/.GIT/hooks/pre-commit",
        "vendor/%2Egit/hooks/pre-commit",
        ".git./config",
        "GIT~1/config",
        ".git::$INDEX_ALLOCATION/config",
    ],
)
def test_protected_paths_hold_for_decoded_forms(path: str) -> None:
    instance, fixture = connector()
    try:
        for attempt in _write_attempts(instance, path):
            with pytest.raises(GiteaError) as raised:
                attempt()
            assert raised.value.code == "GITEA_PATH_PROTECTED"
        assert {method for method in fixture.recorded_methods if method != "GET"} == set()
    finally:
        instance.client.close()


def test_refused_workflow_path_names_the_web_ui_as_the_way_in() -> None:
    instance, _ = connector()
    try:
        for attempt in _write_attempts(instance, ".gitea/workflows/x.yml"):
            with pytest.raises(GiteaError, match="Gitea web UI"):
                attempt()
    finally:
        instance.client.close()


def test_too_deeply_encoded_path_is_refused_and_plain_percent_names_stay_writable() -> None:
    instance, fixture = connector()
    try:
        with pytest.raises(GiteaError) as raised:
            instance.file_create(
                context(), "hub-repository", "%" + "25" * 20 + "2Egitea/x", BRANCH, "x", "m"
            )
        assert raised.value.code == "GITEA_PATH_INVALID"
        # The fake has no such files, so reaching Gitea proves the names were accepted.
        for path in ("docs/a%20b.md", "100%.md", ".gitignore", "docs/.gitea-notes.md"):
            with pytest.raises(GiteaError) as raised:
                instance.file_create(context(), "hub-repository", path, BRANCH, "x", "m")
            assert raised.value.code == "GITEA_NOT_FOUND"
        assert fixture.recorded_paths[1].endswith("/contents/docs/a%2520b.md")
    finally:
        instance.client.close()


# --- Merge gate -----------------------------------------------------------------------------


@pytest.mark.parametrize(
    "changed",
    [
        {"filename": ".gitea/workflows/managed-validation.yml", "status": "modified"},
        {"filename": ".GITHUB/workflows/quality.yml", "status": "added"},
        {"filename": ".forgejo/workflows/x.yml", "status": "deleted"},
        {"filename": ".gitea", "status": "added"},
        {
            "filename": "docs/old-workflow.yml",
            "previous_filename": ".gitea/workflows/managed-validation.yml",
            "status": "renamed",
        },
    ],
)
def test_merge_refuses_a_pull_request_that_touches_ci_files(changed: dict[str, str]) -> None:
    instance, fixture = connector()
    fixture._pull_files.append(changed)
    try:
        with pytest.raises(GiteaError) as raised:
            instance.pull_request_merge(context(), "hub-repository", 7, HEAD, "squash")
        assert raised.value.code == "GITEA_PR_CI_FILES_CHANGED"
        assert raised.value.retryable is False
        assert "Gitea web UI" in str(raised.value)
        assert fixture._pulls[0].get("merged") is not True
    finally:
        instance.client.close()


def test_merge_reads_the_complete_file_list_before_deciding() -> None:
    instance, fixture = connector()
    fixture._pull_files = [{"filename": f"src/f{index}.py"} for index in range(120)]
    fixture._pull_files.append({"filename": ".gitea/workflows/managed-validation.yml"})
    try:
        with pytest.raises(GiteaError) as raised:
            instance.pull_request_merge(context(), "hub-repository", 7, HEAD, "squash")
        assert raised.value.code == "GITEA_PR_CI_FILES_CHANGED"

        fixture._pull_files = [{"filename": f"src/f{index}.py"} for index in range(5_001)]
        with pytest.raises(GiteaError) as raised:
            instance.pull_request_merge(context(), "hub-repository", 7, HEAD, "squash")
        assert raised.value.code == "GITEA_PR_FILES_TRUNCATED"
        assert fixture._pulls[0].get("merged") is not True

        fixture._pull_files = [{"filename": f"src/f{index}.py"} for index in range(120)]
        merged = instance.pull_request_merge(context(), "hub-repository", 7, HEAD, "squash")
        assert merged["data"]["merged"] is True
    finally:
        instance.client.close()


# --- Changeset workspace --------------------------------------------------------------------


class Remote:
    """One bare repository on disk that the workspace clones from and pushes to."""

    def __init__(self, root: Path) -> None:
        self.root = root
        self.path = root / "acme" / "hub.git"
        self.path.parent.mkdir(parents=True)
        porcelain.init(self.path, bare=True).close()
        self.seed = root / "seed"
        self.repo = porcelain.init(self.seed)
        self.workspace = DulwichChangesetWorkspace(
            str(root), StaticTokenProvider("unused-local-token"), "docker-secret://test"
        )

    def commit(self, files: Mapping[str, bytes]) -> dict[str, str]:
        for name, content in files.items():
            target = self.seed / name
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(content)
        self.repo.get_worktree().stage(list(files))
        return self.publish()

    def link(self, name: str, target: str) -> None:
        """Track a symlink without needing the privilege to create one on Windows."""

        from dulwich.index import IndexEntry

        blob = Blob.from_string(target.encode())
        self.repo.object_store.add_object(blob)
        index = self.repo.open_index()
        index[name.encode()] = IndexEntry(0, 0, 0, 0, 0o120000, 0, 0, len(target), blob.id)
        index.write()

    def publish(self) -> dict[str, str]:
        identity = b"Test <test@example.invalid>"
        porcelain.commit(self.repo, message=b"seed", author=identity, committer=identity)
        if BRANCH.encode() not in porcelain.branch_list(self.repo):
            porcelain.branch_create(self.repo, BRANCH)
        porcelain.push(self.repo, str(self.path), refspecs=[f"HEAD:refs/heads/{BRANCH}"])
        return {path.decode(): entry.sha.decode() for path, entry in self.repo.open_index().items()}

    def apply(self, operations: Sequence[Mapping[str, Any]]) -> dict[str, Any]:
        return self.workspace.apply(REPOSITORY, BRANCH, "change", operations)

    def head(self) -> bytes:
        with Repo(str(self.path)) as bare:
            return bare.refs[f"refs/heads/{BRANCH}".encode()]

    def files(self) -> dict[str, bytes]:
        with Repo(str(self.path)) as bare:
            tree = bare[self.head()].tree
            return {
                entry.path.decode(): bare[entry.sha].data
                for entry in iter_tree_contents(bare.object_store, tree)
            }

    def close(self) -> None:
        self.repo.close()


@pytest.fixture
def remote(tmp_path: Path) -> Iterator[Remote]:
    value = Remote(tmp_path)
    yield value
    value.close()


def test_changeset_fails_when_a_new_path_is_ignored(remote: Remote) -> None:
    shas = remote.commit({".gitignore": b"dist/\n*.log\n", "README.md": b"one\n"})
    before = remote.head()
    for operations in (
        [
            {"kind": "create", "path": "src/app.py", "content": "ok\n"},
            {"kind": "create", "path": "dist/app.js", "content": "built\n"},
        ],
        [
            {
                "kind": "move",
                "path": "README.md",
                "destinationPath": "readme.log",
                "expectedSha": shas["README.md"],
            }
        ],
    ):
        with pytest.raises(GiteaError) as raised:
            remote.apply(operations)
        assert raised.value.code == "GITEA_CHANGESET_IGNORED_PATH"
        assert raised.value.retryable is False
        assert remote.head() == before
    assert "readme.log" in str(raised.value)
    remote.apply(
        [
            {"kind": "create", "path": "dist/app.js", "content": "built\n"},
            {
                "kind": "update",
                "path": ".gitignore",
                "content": "*.log\n",
                "expectedSha": shas[".gitignore"],
            },
        ]
    )
    assert remote.files()["dist/app.js"] == b"built\n"


def test_changeset_updates_a_tracked_file_that_an_ignore_rule_matches(remote: Remote) -> None:
    # Git keeps tracking a file after a rule matches it, so an update must not be dropped.
    shas = remote.commit({"keep.log": b"one\n", "README.md": b"one\n"})
    remote.commit({".gitignore": b"*.log\n"})
    remote.apply(
        [
            {
                "kind": "update",
                "path": "keep.log",
                "content": "two\n",
                "expectedSha": shas["keep.log"],
            }
        ]
    )
    assert remote.files()["keep.log"] == b"two\n"


def test_changeset_applies_every_operation_kind(remote: Remote) -> None:
    shas = remote.commit(
        {"a.txt": b"a\n", "b.txt": b"b\n", "c.txt": b"c\n", "d.txt": b"d\n", "keep.txt": b"k\n"}
    )
    result = remote.apply(
        [
            {"kind": "create", "path": "new/file.txt", "content": "new\n"},
            {"kind": "update", "path": "a.txt", "content": "A\n", "expectedSha": shas["a.txt"]},
            {"kind": "delete", "path": "b.txt", "expectedSha": shas["b.txt"]},
            {
                "kind": "move",
                "path": "c.txt",
                "destinationPath": "moved/c.txt",
                "expectedSha": shas["c.txt"],
            },
            {
                "kind": "patch",
                "path": "d.txt",
                "patch": "@@ -1 +1 @@\n-d\n+D\n",
                "expectedSha": shas["d.txt"],
            },
        ]
    )
    assert result["commitSha"] == remote.head().decode()
    assert remote.files() == {
        "a.txt": b"A\n",
        "d.txt": b"D\n",
        "keep.txt": b"k\n",
        "moved/c.txt": b"c\n",
        "new/file.txt": b"new\n",
    }


def test_changeset_without_a_change_is_not_committed(remote: Remote) -> None:
    shas = remote.commit({"README.md": b"one\n"})
    before = remote.head()
    with pytest.raises(GiteaError) as raised:
        remote.apply(
            [
                {
                    "kind": "update",
                    "path": "README.md",
                    "content": "one\n",
                    "expectedSha": shas["README.md"],
                }
            ]
        )
    assert raised.value.code == "GITEA_CHANGESET_EMPTY"
    assert remote.head() == before


@pytest.mark.parametrize("path", [".git/hooks/pre-commit", ".GIT/config", "sub/.git/config"])
def test_changeset_workspace_refuses_git_metadata_itself(remote: Remote, path: str) -> None:
    remote.commit({"README.md": b"one\n"})
    before = remote.head()
    with pytest.raises(GiteaError) as raised:
        remote.apply([{"kind": "create", "path": path, "content": "#!/bin/sh\n"}])
    assert raised.value.code == "GITEA_PATH_PROTECTED"
    assert remote.head() == before


def test_changeset_commit_runs_no_repository_hooks(
    remote: Remote, monkeypatch: pytest.MonkeyPatch
) -> None:
    remote.commit({"README.md": b"one\n"})
    ran: list[str] = []
    monkeypatch.setattr(
        "dulwich.hooks.ShellHook.execute", lambda self, *args: ran.append(self.name)
    )
    remote.apply([{"kind": "create", "path": "new.txt", "content": "x\n"}])
    assert ran == []


def test_changeset_never_writes_through_a_tracked_symlink(remote: Remote) -> None:
    remote.commit({"README.md": b"one\n", "docs/a.md": b"a\n"})
    remote.link("ci", ".gitea")
    remote.link("config", ".git/config")
    shas = remote.publish()
    before = remote.head()
    for operation in (
        {"kind": "create", "path": "ci/workflows/x.yml", "content": "on: push\n"},
        {
            "kind": "update",
            "path": "config",
            "content": "[core]\n",
            "expectedSha": shas["config"],
        },
    ):
        with pytest.raises(GiteaError) as raised:
            remote.apply([operation])
        assert raised.value.code == "GITEA_PATH_INVALID"
        assert remote.head() == before


class StalledServer:
    """Accepts connections and never answers."""

    def __init__(self) -> None:
        self.connected = threading.Event()
        self._peers: list[socket.socket] = []
        self._listener = socket.socket()
        self._listener.bind(("127.0.0.1", 0))
        self._listener.listen()
        threading.Thread(target=self._accept, daemon=True).start()

    def _accept(self) -> None:
        try:
            while True:
                self._peers.append(self._listener.accept()[0])
                self.connected.set()
        except OSError:
            return

    def apply(self) -> str:
        workspace = DulwichChangesetWorkspace(
            f"http://127.0.0.1:{self._listener.getsockname()[1]}",
            StaticTokenProvider("unused-local-token"),
            "docker-secret://test",
        )
        with pytest.raises(GiteaError) as raised:
            workspace.apply(
                REPOSITORY, BRANCH, "change", [{"kind": "create", "path": "x", "content": "x"}]
            )
        return raised.value.code

    def close(self) -> None:
        self._listener.close()
        for peer in self._peers:
            peer.close()


def test_stalled_remote_does_not_block_other_changesets(remote: Remote) -> None:
    remote.commit({"README.md": b"one\n"})
    server = StalledServer()
    previous = {name: os.environ.get(name) for name in ("USER", "EMAIL")}
    outcome: list[str] = []
    thread = threading.Thread(target=lambda: outcome.append(server.apply()), daemon=True)
    try:
        thread.start()
        assert server.connected.wait(30)
        remote.apply([{"kind": "create", "path": "new.txt", "content": "x\n"}])
        assert thread.is_alive(), "the stalled clone must still be waiting at this point"
    finally:
        server.close()
    thread.join(30)
    assert outcome == ["GITEA_CHANGESET_FAILED"]
    assert {name: os.environ.get(name) for name in ("USER", "EMAIL")} == previous


def test_stalled_remote_gives_up_after_one_network_timeout(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(changesets, "_GIT_TIMEOUT_SECONDS", 3.0)
    server = StalledServer()
    started = time.monotonic()
    try:
        assert server.apply() == "GITEA_CHANGESET_FAILED"
    finally:
        server.close()
    assert time.monotonic() - started < 9


# --- Patches --------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("original", "patch", "expected"),
    [
        # CRLF files keep their line endings; the patch body carries them too.
        ("one\r\ntwo\r\n", "@@ -1,2 +1,2 @@\n one\r\n-two\r\n+three\r\n", "one\r\nthree\r\n"),
        # A patch written with plain line feeds still keeps the endings of a CRLF file.
        ("one\r\ntwo\r\n", "@@ -1,2 +1,2 @@\n one\n-two\n+three\n", "one\r\nthree\r\n"),
        (
            "one\r\ntwo",
            "@@ -1,2 +1,2 @@\n-one\n+zero\n two\n\\ No newline at end of file\n",
            "zero\r\ntwo",
        ),
        # No final newline before and after the change.
        (
            "one\ntwo",
            "@@ -1,2 +1,2 @@\n one\n-two\n\\ No newline at end of file\n"
            "+three\n\\ No newline at end of file\n",
            "one\nthree",
        ),
        # Adding a final newline, and removing one.
        (
            "one\ntwo",
            "@@ -1,2 +1,2 @@\n one\n-two\n\\ No newline at end of file\n+two\n",
            "one\ntwo\n",
        ),
        (
            "one\ntwo\n",
            "@@ -1,2 +1,2 @@\n one\n-two\n+two\n\\ No newline at end of file\n",
            "one\ntwo",
        ),
        # A patch text whose own last newline was lost must not strip the file's newline.
        ("one\ntwo\n", "@@ -1,2 +1,2 @@\n one\n-two\n+three", "one\nthree\n"),
        ("one\ntwo\n", "@@ -1,2 +1,2 @@\n-one\n+zero\n two", "zero\ntwo\n"),
        ("one\ntwo", "@@ -1,2 +1,2 @@\n-one\n+zero\n two", "zero\ntwo"),
        # Characters that str.splitlines treats as line ends are ordinary content in Git.
        (
            "a\x0cb\u2028c\nend\n",
            "@@ -1,2 +1,2 @@\n a\x0cb\u2028c\n-end\n+fin\n",
            "a\x0cb\u2028c\nfin\n",
        ),
        # A pure insertion names the line it follows.
        ("one\ntwo\nthree\n", "@@ -2,0 +3 @@\n+new\n", "one\ntwo\nnew\nthree\n"),
        ("", "@@ -0,0 +1 @@\n+first\n", "first\n"),
    ],
)
def test_patch_respects_line_endings_and_final_newline(
    original: str, patch: str, expected: str
) -> None:
    assert apply_unified_patch(original, patch) == expected


@pytest.mark.parametrize(
    ("original", "patch"),
    [
        ("one\r\ntwo\n", "@@ -1,2 +1,2 @@\n one\n-two\n+three\n"),
        ("one\ntwo\n", "@@ -1,2 +1,2 @@\n one\r\n-two\r\n+three\r\n"),
        ("one\ntwo\n", "@@ -1,2 +1,2 @@\n one\n-two\n\\ No newline at end of file\n+three\n"),
        ("one\ntwo", "@@ -1,2 +1,2 @@\n one\n-two\n+three\n"),
        ("one\ntwo", "@@ -2,0 +3 @@\n+three\n"),
    ],
)
def test_patch_with_other_line_endings_conflicts(original: str, patch: str) -> None:
    with pytest.raises(GiteaError) as raised:
        apply_unified_patch(original, patch)
    assert raised.value.code == "GITEA_PATCH_CONFLICT"


def test_changeset_patch_keeps_crlf_and_missing_final_newline(remote: Remote) -> None:
    shas = remote.commit({"crlf.txt": b"one\r\ntwo\r\n", "bare.txt": b"one\ntwo"})
    remote.apply(
        [
            {
                "kind": "patch",
                "path": "crlf.txt",
                "expectedSha": shas["crlf.txt"],
                "patch": "@@ -1,2 +1,2 @@\n one\r\n-two\r\n+three\r\n",
            },
            {
                "kind": "patch",
                "path": "bare.txt",
                "expectedSha": shas["bare.txt"],
                "patch": "@@ -1,2 +1,2 @@\n one\n-two\n\\ No newline at end of file\n"
                "+three\n\\ No newline at end of file\n",
            },
            {"kind": "create", "path": "made.txt", "content": "a\r\nb"},
        ]
    )
    files = remote.files()
    assert files["crlf.txt"] == b"one\r\nthree\r\n"
    assert files["bare.txt"] == b"one\nthree"
    assert files["made.txt"] == b"a\r\nb"
