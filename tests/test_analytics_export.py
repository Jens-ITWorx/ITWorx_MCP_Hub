from __future__ import annotations

import hashlib
from collections.abc import Iterator
from datetime import UTC, date, datetime
from pathlib import Path
from typing import Any
from uuid import UUID

import httpx
import pytest
import yaml
from fastapi import FastAPI
from fastapi.testclient import TestClient

from services.control_api.auth.models import ManagementRole
from services.control_api.persistence.db import Base, create_engine_from_url, session_factory
from services.control_api.persistence.models import (
    NIL_UUID,
    AnalyticsRepositoryRow,
    UsageRollupRow,
    WorkOutcomeRow,
)
from services.runtime import web
from services.runtime.analytics_export import build_analytics_router

ROOT = Path(__file__).resolve().parents[1]
TOKEN = "analytics-fixture-token-0123456789abcdef"  # noqa: S105
TOKEN_HASH = hashlib.sha256(TOKEN.encode()).hexdigest()
PROJECT = UUID("11111111-1111-1111-1111-111111111111")
NOW = datetime(2026, 12, 22, 12, tzinfo=UTC)


def _sessions(path: Path) -> Any:
    # A file, not :memory:: FastAPI runs the sync routes on worker threads.
    engine = create_engine_from_url(f"sqlite:///{path}")
    Base.metadata.create_all(engine)
    sessions = session_factory(engine)
    with sessions() as session, session.begin():
        session.add(
            AnalyticsRepositoryRow(
                repository_ref="all-hub", owner="acme", name="hub", refreshed_at=NOW
            )
        )
        for repository in ("all-hub", ""):
            session.add(
                UsageRollupRow(
                    day=date(2026, 12, 20),
                    project_id=PROJECT,
                    repository_ref=repository,
                    tool_name="gitea.pullrequest.get",
                    client_id=NIL_UUID,
                    calls=4,
                    success=3,
                    denied=0,
                    error=1,
                    rate_limited=0,
                    duration_p50_ms=80,
                    duration_p95_ms=200,
                    distinct_branches=1,
                    distinct_pull_requests=1,
                    prs_merged=1,
                    prs_closed_unmerged=0,
                    ci_passed=1,
                    ci_failed=0,
                    reverted=0,
                    top_error_codes=[{"code": "GITEA_NOT_FOUND", "count": 1}],
                    computed_at=NOW,
                )
            )
        session.add(
            WorkOutcomeRow(
                repository_ref="all-hub",
                branch="feature",
                pull_request=8,
                commit_sha="m" * 40,
                kind="ci_failed",
                observed_at=datetime(2026, 12, 20, 15, tzinfo=UTC),
                detail="ci/test",
            )
        )
    return sessions


@pytest.fixture
def client(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> Iterator[TestClient]:
    monkeypatch.setenv("HUB_ANALYTICS_TOKEN_SHA256", TOKEN_HASH)
    app = FastAPI()
    app.include_router(build_analytics_router(_sessions(tmp_path / "export.db")))
    with TestClient(app) as test_client:
        yield test_client


def _get(client: TestClient, path: str, token: str | None = TOKEN) -> httpx.Response:
    headers = {"Authorization": f"Bearer {token}"} if token is not None else {}
    return client.get(path, headers=headers)


def test_rollups_require_configured_hash_404(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    app = FastAPI()
    app.include_router(build_analytics_router(_sessions(tmp_path / "export.db")))
    with TestClient(app) as test_client:
        for value in (None, "", "not-a-sha256"):
            if value is None:
                monkeypatch.delenv("HUB_ANALYTICS_TOKEN_SHA256", raising=False)
            else:
                monkeypatch.setenv("HUB_ANALYTICS_TOKEN_SHA256", value)
            response = _get(test_client, "/internal/analytics/rollups?since=2026-12-01")
            assert response.status_code == 404


def test_wrong_token_401(client: TestClient) -> None:
    for token in (None, "wrong", TOKEN.upper()):
        response = _get(client, "/internal/analytics/outcomes?since=2026-12-01", token)
        assert response.status_code == 401
        assert TOKEN not in response.text
    basic = client.get(
        "/internal/analytics/rollups?since=2026-12-01", headers={"Authorization": f"Basic {TOKEN}"}
    )
    assert basic.status_code == 401


def test_range_over_92_days_400(client: TestClient) -> None:
    response = _get(client, "/internal/analytics/rollups?since=2026-09-01&until=2026-12-22")
    assert response.status_code == 400
    ok = _get(client, "/internal/analytics/rollups?since=2026-09-21&until=2026-12-21")
    assert ok.status_code == 200


@pytest.mark.parametrize(
    "query",
    ("", "?since=yesterday", "?since=2026-12-10&until=2026-12-01", "?since=2026-02-30"),
)
def test_bad_date_400(client: TestClient, query: str) -> None:
    assert _get(client, f"/internal/analytics/rollups{query}").status_code == 400
    assert _get(client, f"/internal/analytics/outcomes{query}").status_code == 400


def test_rollups_export_shape_and_null_repository(client: TestClient) -> None:
    response = _get(client, "/internal/analytics/rollups?since=2026-12-20&until=2026-12-20")
    assert response.status_code == 200
    assert response.headers["cache-control"] == "no-store"
    rows = response.json()["rows"]
    by_repository = {row["repository"]: row for row in rows}
    assert set(by_repository) == {"all-hub", None}
    attributed = by_repository["all-hub"]
    assert (attributed["owner"], attributed["name"]) == ("acme", "hub")
    assert attributed["projectId"] == str(PROJECT)
    assert attributed["clientId"] is None
    assert attributed["day"] == "2026-12-20"
    assert attributed["calls"] == 4
    assert attributed["topErrorCodes"] == [{"code": "GITEA_NOT_FOUND", "count": 1}]
    assert (by_repository[None]["owner"], by_repository[None]["name"]) == (None, None)
    empty = _get(client, "/internal/analytics/rollups?since=2026-12-21")
    assert empty.json() == {"rows": []}


def test_outcomes_export_has_no_ids_or_principals(client: TestClient) -> None:
    response = _get(client, "/internal/analytics/outcomes?since=2026-12-20&until=2026-12-20")
    assert response.status_code == 200
    (row,) = response.json()["rows"]
    assert row == {
        "repository": "all-hub",
        "owner": "acme",
        "name": "hub",
        "branch": "feature",
        "pullRequest": 8,
        "commitSha": "m" * 40,
        "kind": "ci_failed",
        "observedAt": "2026-12-20T15:00:00+00:00",
        "detail": "ci/test",
        "source": "gitea",
    }


def test_web_proxy_does_not_forward_internal(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    (tmp_path / "index.html").write_text("<!doctype html>", encoding="utf-8")
    monkeypatch.setenv("HUB_WEB_ROOT", str(tmp_path))
    monkeypatch.setenv("HUB_CONTROL_URL", "http://control.test")
    forwarded: list[str] = []

    def handle(request: httpx.Request) -> httpx.Response:
        forwarded.append(request.url.path)
        return httpx.Response(200, json={"rows": ["leak"]})

    monkeypatch.setattr(
        web,
        "_upstream_client",
        lambda base_url: httpx.AsyncClient(
            base_url=base_url, transport=httpx.MockTransport(handle)
        ),
    )
    with TestClient(web.build_app(), raise_server_exceptions=False) as test_client:
        for path in (
            "/internal/analytics/rollups?since=2026-12-01",
            "/api/../internal/analytics/rollups?since=2026-12-01",
            "/api/..%2Finternal/analytics/rollups?since=2026-12-01",
            "/api/%2e%2e/internal/analytics/rollups?since=2026-12-01",
            "/auth/..%2F..%2Finternal/analytics/rollups?since=2026-12-01",
        ):
            response = test_client.get(path, headers={"Authorization": f"Bearer {TOKEN}"})
            assert "leak" not in response.text, path
    assert not any("internal" in path for path in forwarded), forwarded


def test_export_has_its_own_app_and_the_control_api_has_none_of_it(tmp_path: Path) -> None:
    from tests.test_wp230_rbac import _build_role_app

    path = tmp_path / "wiring.db"
    Base.metadata.create_all(create_engine_from_url(f"sqlite:///{path}"))
    app, _provider = _build_role_app(path, ManagementRole.VIEWER)
    main_paths = {getattr(route, "path", "") for route in app.routes}  # type: ignore[attr-defined]
    assert not any(p.startswith("/internal/analytics") for p in main_paths)
    export = app.state.analytics_app  # type: ignore[attr-defined]
    export_paths = {getattr(route, "path", "") for route in export.routes}
    assert export_paths == {"/internal/analytics/rollups", "/internal/analytics/outcomes"}


def test_run_asgi_serves_the_export_on_its_own_port(monkeypatch: pytest.MonkeyPatch) -> None:
    import uvicorn

    from services.runtime import common

    served: list[tuple[object, int, str]] = []

    async def serve(self: uvicorn.Server, sockets: object = None) -> None:
        served.append((self.config.app, self.config.port, self.config.host))

    monkeypatch.setattr(uvicorn.Server, "serve", serve)
    monkeypatch.setenv("PORT", "8080")
    main, export = FastAPI(), FastAPI()
    common.run_asgi(main, extra=((export, 8081),))
    assert served == [(main, 8080, "0.0.0.0"), (export, 8081, "0.0.0.0")]  # noqa: S104


def test_control_api_publishes_only_loopback() -> None:
    compose = yaml.safe_load(
        (ROOT / "infrastructure/compose/docker-compose.yml").read_text(encoding="utf-8")
    )
    control = compose["services"]["control-api"]
    assert control["ports"] == ["127.0.0.1:${HUB_ANALYTICS_PORT:-18444}:8081"]
    assert control["environment"]["HUB_ANALYTICS_LISTEN_PORT"] == "8081"
    hash_variable = control["environment"]["HUB_ANALYTICS_TOKEN_SHA256"]
    assert hash_variable == "${HUB_ANALYTICS_TOKEN_SHA256:-}"  # noqa: S105 -- variable, not a secret


def test_until_after_today_400(client: TestClient) -> None:
    response = _get(client, "/internal/analytics/rollups?since=2026-12-20&until=9999-12-31")
    assert response.status_code == 400


@pytest.mark.parametrize("binding", ("0.0.0.0:18444:8080", "18444:8080", "192.0.2.5:18444:8080"))
def test_compose_checks_reject_a_non_loopback_control_api_port(
    tmp_path: Path, binding: str
) -> None:
    from scripts.compose_release_check import check_compose
    from scripts.security_scan import scan_compose

    document = yaml.safe_load(
        (ROOT / "infrastructure/compose/docker-compose.yml").read_text(encoding="utf-8")
    )
    assert check_compose(ROOT / "infrastructure/compose/docker-compose.yml")["pass"] is True
    document["services"]["control-api"]["ports"] = [binding]
    path = tmp_path / "docker-compose.yml"
    path.write_text(yaml.safe_dump(document), encoding="utf-8")
    assert check_compose(path)["pass"] is False
    assert scan_compose(path)["status"] == "fail"
