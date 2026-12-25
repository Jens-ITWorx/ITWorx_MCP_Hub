"""The web proxy must survive an upstream that drops keep-alive connections."""

from __future__ import annotations

import socket
import socketserver
import threading
import time
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from pathlib import Path

import httpx
import pytest
import uvicorn
from fastapi.testclient import TestClient

from services.runtime import web

# Receives the 1-based number of the request on its connection; True means the
# upstream reads the request and then closes the socket without answering.
DropRule = Callable[[int], bool]


class _Upstream(socketserver.ThreadingTCPServer):
    daemon_threads = True

    def __init__(self, drop: DropRule) -> None:
        super().__init__(("127.0.0.1", 0), _UpstreamHandler)
        self.drop = drop
        self.requests: list[str] = []


class _UpstreamHandler(socketserver.StreamRequestHandler):
    server: _Upstream

    def handle(self) -> None:
        on_connection = 0
        while request_line := self.rfile.readline():
            length = 0
            while (header := self.rfile.readline().strip()) != b"":
                name, _, value = header.partition(b":")
                if name.lower() == b"content-length":
                    length = int(value)
            self.rfile.read(length)
            on_connection += 1
            self.server.requests.append(request_line.decode().rsplit(" ", 1)[0])
            if self.server.drop(on_connection):
                return
            self.wfile.write(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")


@contextmanager
def _upstream(drop: DropRule) -> Iterator[_Upstream]:
    with _Upstream(drop) as server:
        thread = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.01})
        thread.start()
        try:
            yield server
        finally:
            server.shutdown()
            thread.join()


@pytest.fixture
def proxy(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> Callable[[int], TestClient]:
    (tmp_path / "index.html").write_text("<!doctype html>", encoding="utf-8")
    monkeypatch.setenv("HUB_WEB_ROOT", str(tmp_path))

    def build(port: int) -> TestClient:
        monkeypatch.setenv("HUB_CONTROL_URL", f"http://127.0.0.1:{port}")
        # Report an unhandled proxy error as the browser sees it: a bare 500.
        return TestClient(web.build_app(), raise_server_exceptions=False)

    return build


def _reused(on_connection: int) -> bool:
    return on_connection > 1


def _always(on_connection: int) -> bool:
    return True


@pytest.mark.parametrize("path", ("/auth/session", "/auth/login", "/api/dashboard"))
def test_get_is_retried_when_reused_connection_was_closed(
    proxy: Callable[[int], TestClient], path: str
) -> None:
    with _upstream(_reused) as upstream, proxy(upstream.server_address[1]) as client:
        assert client.get("/api/warmup").status_code == 200
        response = client.get(path)

    assert (response.status_code, response.text) == (200, "ok")
    assert upstream.requests == ["GET /api/warmup", f"GET {path}", f"GET {path}"]


def test_get_is_retried_at_most_once(proxy: Callable[[int], TestClient]) -> None:
    with _upstream(_always) as upstream, proxy(upstream.server_address[1]) as client:
        response = client.get("/api/dashboard")

    assert response.status_code == 502
    assert response.json() == {"detail": "The control API is unavailable."}
    assert response.headers["cache-control"] == "no-store"
    assert len(upstream.requests) == 2


@pytest.mark.parametrize(
    ("method", "path"),
    (
        ("POST", "/api/items"),
        ("PUT", "/api/items"),
        ("PATCH", "/api/items"),
        ("DELETE", "/api/items"),
        # The state and authorization code are single-use.
        ("GET", "/auth/callback"),
        ("GET", "/auth//callback"),
        ("GET", "/auth/callback/"),
    ),
)
def test_request_with_side_effects_is_never_retried(
    proxy: Callable[[int], TestClient], method: str, path: str
) -> None:
    with _upstream(_reused) as upstream, proxy(upstream.server_address[1]) as client:
        assert client.get("/api/warmup").status_code == 200
        response = client.request(method, path)

    assert response.status_code == 502
    assert upstream.requests == ["GET /api/warmup", f"{method} {path}"]


def test_idle_connection_is_not_reused_after_expiry(
    proxy: Callable[[int], TestClient], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(web, "_UPSTREAM_KEEPALIVE_EXPIRY", 0.05)
    with _upstream(_reused) as upstream, proxy(upstream.server_address[1]) as client:
        assert client.get("/api/warmup").status_code == 200
        time.sleep(0.2)
        response = client.post("/api/items")

    assert response.status_code == 200
    assert upstream.requests == ["GET /api/warmup", "POST /api/items"]


def test_keepalive_expiry_stays_below_the_upstream_timeout() -> None:
    # run_asgi leaves uvicorn's keep-alive timeout at its default.
    upstream_timeout = uvicorn.Config("unused").timeout_keep_alive
    assert web._UPSTREAM_KEEPALIVE_EXPIRY <= upstream_timeout - 2


def test_unreachable_upstream_returns_503(proxy: Callable[[int], TestClient]) -> None:
    with socket.socket() as reserved:
        # Bound but not listening, so nothing else can claim the port.
        reserved.bind(("127.0.0.1", 0))
        with proxy(reserved.getsockname()[1]) as client:
            response = client.post("/api/items")

    assert response.status_code == 503
    assert response.json() == {"detail": "The control API is unavailable."}


def test_timeout_is_not_retried_and_logs_no_query(
    proxy: Callable[[int], TestClient],
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    calls: list[str] = []

    async def timeout(self: httpx.AsyncClient, method: str, url: str, **_: object) -> None:
        calls.append(url)
        raise httpx.ReadTimeout("slow")

    with proxy(1) as client:
        monkeypatch.setattr(httpx.AsyncClient, "request", timeout)
        response = client.get("/api/dashboard?token=private-value")

    assert response.status_code == 502
    assert calls == ["/api/dashboard"]
    assert "ReadTimeout" in caplog.text
    assert "private-value" not in "".join(
        record.getMessage() for record in caplog.records if record.name == web.__name__
    )
