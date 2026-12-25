"""Search covers every repository or says what it left out."""

from __future__ import annotations

import base64
import json
import threading
import time
from collections.abc import Iterator
from pathlib import Path
from typing import Any
from unittest.mock import patch

import httpx
import pytest
from jsonschema import Draft202012Validator  # type: ignore[import-untyped]

from connectors.gitea import FakeGiteaServer, GiteaConnector
from packages.connector_kit import GiteaError
from tests.test_gitea_connector import PROJECT_ID, connector, context


class Forge(FakeGiteaServer):
    """Many repositories with their own files; selected ones can fail, stall or be empty."""

    def __init__(self, files: dict[str, dict[str, str]]) -> None:
        super().__init__()
        self._repos = {
            f"acme/{name}": {
                "id": index,
                "owner": {"login": "acme"},
                "name": name,
                "full_name": f"acme/{name}",
                "private": True,
                "default_branch": "main",
            }
            for index, name in enumerate(files, 1)
        }
        self.files = files
        self.blobs: dict[str, str] = {}
        self.failing: set[str] = set()
        self.empty: set[str] = set()
        self.stalled: set[str] = set()
        self.release = threading.Event()
        self.active = 0
        self.peak = 0
        self.lock = threading.Lock()

    def _handle(self, request: httpx.Request) -> httpx.Response:
        parts = request.url.path.removeprefix("/api/v1/repos/").split("/")
        name = parts[1] if len(parts) > 2 else ""
        if name not in self.files:
            return super()._handle(request)
        with self.lock:
            self.active += 1
            self.peak = max(self.peak, self.active)
        try:
            return self._repository_route(name, parts[2:], request)
        finally:
            with self.lock:
                self.active -= 1

    def _repository_route(
        self, name: str, route: list[str], request: httpx.Request
    ) -> httpx.Response:
        if name in self.stalled:
            self.release.wait(30)
        if name in self.failing:
            return self._json(500, {"message": "broken"}, request)
        time.sleep(0.002)
        if route == ["commits"]:
            if name in self.empty:
                return self._json(409, {"message": "Git Repository is empty."}, request)
            return self._json(200, [{"sha": "a" * 40}], request)
        if route[:2] == ["git", "trees"]:
            page = int(request.url.params["page"])
            per_page = int(request.url.params["per_page"])
            tree = []
            for path, content in self.files[name].items():
                sha = base64.b16encode(f"{name}:{path}".encode()).decode().lower()
                self.blobs[sha] = content
                tree.append({"path": path, "type": "blob", "sha": sha, "size": len(content)})
            return self._json(
                200,
                {
                    "tree": tree[(page - 1) * per_page : page * per_page],
                    "truncated": page * per_page < len(tree),
                },
                request,
            )
        if route[:2] == ["git", "blobs"]:
            content = base64.b64encode(self.blobs[route[2]].encode()).decode()
            return self._json(200, {"content": content, "encoding": "base64"}, request)
        return super()._handle(request)


def _forge(files: dict[str, dict[str, str]]) -> tuple[GiteaConnector, Forge]:
    fixture = Forge(files)
    instance, _ = connector(fixture)
    instance.discovery_projects = {PROJECT_ID: "hub"}
    instance.registry._repositories.clear()
    return instance, fixture


@pytest.fixture
def many() -> Iterator[tuple[GiteaConnector, Forge]]:
    files = {f"r{index:03}": {"README.md": "nothing here\n"} for index in range(110)}
    files["r109"] = {"README.md": "intro\n", "docs/zeppelin.md": "The zeppelin runbook.\n"}
    instance, fixture = _forge(files)
    yield instance, fixture
    fixture.release.set()
    instance.client.close()


def test_research_search_covers_every_registered_repository(
    many: tuple[GiteaConnector, Forge],
) -> None:
    instance, fixture = many
    found = instance.research_search(context(), "zeppelin")
    assert [item["title"] for item in found["results"]] == ["acme/r109 · docs/zeppelin.md"]
    coverage = found["coverage"]
    assert (coverage["repositories"], coverage["searched"]) == (110, 110)
    assert coverage["complete"] is True
    assert coverage["notSearched"] == []
    assert coverage["filesRead"] == 111
    assert 1 < fixture.peak <= 8


def test_research_search_names_repositories_it_could_not_search(
    many: tuple[GiteaConnector, Forge],
) -> None:
    instance, fixture = many
    fixture.failing = {"r004"}
    fixture.empty = {"r005"}
    found = instance.research_search(context(), "zeppelin")
    assert len(found["results"]) == 1
    assert found["coverage"]["searched"] == 109
    assert found["coverage"]["complete"] is False
    assert found["coverage"]["notSearched"] == [
        {"repositoryRef": "all-r004", "reason": "GITEA_REQUEST_FAILED"}
    ]
    manifest = Path(__file__).parents[1] / "catalog" / "tools" / "gitea-research-search.yaml"
    schema = json.loads(manifest.read_text(encoding="utf-8"))["spec"]["outputSchema"]
    assert list(Draft202012Validator(schema).iter_errors(found)) == []


def test_research_search_answers_within_its_time_budget(
    many: tuple[GiteaConnector, Forge],
) -> None:
    instance, fixture = many
    fixture.stalled = {f"r{index:03}" for index in range(100)}
    started = time.monotonic()
    with patch("connectors.gitea.server._RESEARCH_BUDGET_SECONDS", 1.0):
        # A repository named in the query is searched first, whatever its place in the list.
        found = instance.research_search(context(), "zeppelin r109")
    assert time.monotonic() - started < 10
    assert found["results"][0]["title"] == "acme/r109 · docs/zeppelin.md"
    coverage = found["coverage"]
    assert coverage["complete"] is False
    assert coverage["repositories"] == 110
    assert coverage["repositories"] - coverage["searched"] >= 100
    assert len(coverage["notSearched"]) == 50
    assert {item["reason"] for item in coverage["notSearched"]} == {"time-budget"}


def test_research_search_reports_a_total_failure_as_an_error() -> None:
    instance, fixture = _forge({"one": {"README.md": "x"}, "two": {"README.md": "x"}})
    fixture.failing = {"one", "two"}
    try:
        with pytest.raises(GiteaError) as raised:
            instance.research_search(context(), "zeppelin")
        assert raised.value.code == "GITEA_REQUEST_FAILED"
    finally:
        instance.client.close()


def test_research_search_finds_paths_on_later_tree_pages() -> None:
    files = {f"src/f{index:04}.txt": "x" for index in range(1_200)}
    files["zz/zeppelin.md"] = "The zeppelin runbook.\n"
    instance, _ = _forge({"large": files})
    try:
        found = instance.research_search(context(), "zeppelin")
        assert found["results"][0]["title"].endswith("zz/zeppelin.md")
    finally:
        instance.client.close()


def test_research_document_with_reserved_characters_can_be_fetched() -> None:
    instance, _ = _forge({"one": {"README.md": "x"}})
    seen: list[tuple[str, ...]] = []

    def file(_repository: Any, path: tuple[str, ...], ref: str | None = None) -> dict[str, Any]:
        seen.append(path)
        return {"content": base64.b64encode(b"text").decode(), "sha": "d" * 40}

    try:
        instance._refresh_discovered(PROJECT_ID)
        identifier = instance._research_id(context(), "all-one", "docs/a%20b #1?.md", "a" * 40)
        with patch.object(instance.client, "file", side_effect=file):
            assert instance.research_fetch(context(), identifier)["text"] == "text"
        assert seen == [("docs", "a%20b #1?.md")]
    finally:
        instance.client.close()


def test_code_search_reports_skipped_files() -> None:
    instance, _ = _forge(
        {
            "one": {
                "a.py": "needle\n",
                "big.txt": "needle" * 40_000,
                "logo.png": "x",
                "slow.py": "needle\n",
                "sub/z #1.py": "needle\n",
            }
        }
    )
    original = instance.client.git_blob

    def git_blob(repository: Any, sha: str, **kwargs: Any) -> dict[str, Any]:
        path = base64.b16decode(sha.upper()).decode().split(":", 1)[1]
        if path == "slow.py":
            raise GiteaError("GITEA_UNAVAILABLE", "Gitea target is unavailable")
        if path == "logo.png":
            return {"content": base64.b64encode(b"\xff\xd8\xff").decode()}
        return original(repository, sha, **kwargs)

    try:
        instance._refresh_discovered(PROJECT_ID)
        with patch.object(instance.client, "git_blob", side_effect=git_blob):
            result = instance.code_search(context(), "all-one", "needle")
        data = result["data"]
        assert [item["path"] for item in data["items"]] == ["a.py", "sub/z #1.py"]
        assert data["items"][1]["fileUri"].endswith("/all-one/sub/z%20%231.py")
        assert data["skippedFiles"] == {
            "unavailable": 1,
            "tooLarge": 1,
            "notText": 1,
            "paths": ["big.txt", "slow.py"],
        }
        assert "2 files" in result["warnings"][0]
        assert "big.txt" in result["warnings"][0]

        complete = instance.code_search(context(), "all-one", "needle", path_prefix="sub")
        assert complete["warnings"] == []
        assert complete["data"]["skippedFiles"]["paths"] == []
    finally:
        instance.client.close()
