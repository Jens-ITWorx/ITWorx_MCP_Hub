"""The dashboard refuses framing, foreign scripts and unbounded request bodies."""

from __future__ import annotations

import re
from collections.abc import Iterator
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from services.runtime.web import MAX_BODY_BYTES, SECURITY_HEADERS, build_app

NATIVE = Path(__file__).resolve().parents[1] / "services/native-runtime/main.rs"


@pytest.fixture
def client(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> Iterator[TestClient]:
    (tmp_path / "index.html").write_text("<!doctype html>", encoding="utf-8")
    monkeypatch.setenv("HUB_WEB_ROOT", str(tmp_path))
    monkeypatch.setenv("HUB_CONTROL_URL", "http://127.0.0.1:9")
    with TestClient(build_app()) as test_client:
        yield test_client


@pytest.mark.parametrize("path", ["/", "/projects/ludarium", "/healthz", "/api/v1/projects"])
def test_every_answer_carries_the_security_headers(client: TestClient, path: str) -> None:
    headers = client.get(path).headers
    assert {name: headers.get(name) for name in SECURITY_HEADERS} == SECURITY_HEADERS


def test_oversized_body_is_refused_before_it_is_forwarded(client: TestClient) -> None:
    assert client.post("/api/v1/x", content=b"x" * (MAX_BODY_BYTES + 1)).status_code == 413
    # At the limit it is forwarded, and this control API does not exist.
    assert client.post("/api/v1/x", content=b"x" * MAX_BODY_BYTES).status_code == 503


def test_native_server_sends_the_same_headers_and_limit() -> None:
    source = NATIVE.read_text(encoding="utf-8")
    block = source.split("const SECURITY_HEADERS", 1)[1].split("];", 1)[0]
    assert dict(re.findall(r'\("([a-z-]+)","([^"]*)"\)', block)) == SECURITY_HEADERS
    assert f"const MAX_BODY:usize={MAX_BODY_BYTES // 1024 // 1024}*1024*1024;" in source
