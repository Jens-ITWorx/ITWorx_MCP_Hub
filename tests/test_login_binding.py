"""A login can only be completed in the browser that started it."""

from __future__ import annotations

from collections.abc import Iterator
from http.cookies import SimpleCookie
from urllib.parse import parse_qs, urlparse

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from services.control_api.auth.bff import BFFService
from services.control_api.auth.config import OIDCSettings
from services.control_api.auth.fake_provider import FakeOIDCProvider
from services.control_api.auth.machine import PrincipalMapper
from services.control_api.auth.models import ManagementRole
from services.control_api.auth.provider import OIDCProviderClient
from services.control_api.auth.router import build_auth_router

LOGIN_COOKIE = "hub_session_login"


@pytest.fixture
def setup() -> Iterator[tuple[FastAPI, FakeOIDCProvider]]:
    fake = FakeOIDCProvider()
    settings = OIDCSettings(
        issuer=fake.issuer,
        audience=fake.audience,
        client_id="hub-bff",
        redirect_uri="https://hub.test/auth/callback",
        role_group_map={"hub-viewer": ManagementRole.VIEWER},
    )
    provider = OIDCProviderClient(settings, transport=fake.transport())
    mapper = PrincipalMapper(role_group_map=settings.role_group_map)
    app = FastAPI()
    app.include_router(
        build_auth_router(BFFService(settings, provider, principal_mapper=mapper.map_claims))
    )
    yield app, fake
    provider.close()


def _browser(app: FastAPI) -> TestClient:
    # HTTPS, so the client's own cookie jar keeps the Secure cookies like a browser.
    return TestClient(app, base_url="https://hub.test")


def _start(browser: TestClient, fake: FakeOIDCProvider) -> dict[str, str]:
    response = browser.get("/auth/login", follow_redirects=False)
    assert response.status_code == 307
    location = response.headers["location"]
    state = parse_qs(urlparse(location).query)["state"][0]
    return {"code": fake.authorize(location), "state": state}


def _finish(browser: TestClient, params: dict[str, str]) -> int:
    return browser.get("/auth/callback", params=params, follow_redirects=False).status_code


def test_login_cookie_is_short_lived_and_protected(
    setup: tuple[FastAPI, FakeOIDCProvider],
) -> None:
    app, _ = setup
    response = _browser(app).get("/auth/login", follow_redirects=False)
    cookie = SimpleCookie(response.headers["set-cookie"])[LOGIN_COOKIE]
    assert cookie["httponly"] is True
    assert cookie["secure"] is True
    assert cookie["samesite"].lower() == "lax"
    assert cookie["path"] == "/auth"
    assert int(cookie["max-age"]) == 600
    # The cookie is a separate secret, not the state that travels through the URL.
    assert cookie.value not in response.headers["location"]


def test_same_browser_completes_the_login(setup: tuple[FastAPI, FakeOIDCProvider]) -> None:
    app, fake = setup
    browser = _browser(app)
    assert _finish(browser, _start(browser, fake)) == 303
    assert browser.get("/auth/session").json()["authenticated"] is True


def test_another_browser_cannot_complete_the_login(
    setup: tuple[FastAPI, FakeOIDCProvider],
) -> None:
    app, fake = setup
    params = _start(_browser(app), fake)
    victim = _browser(app)
    response = victim.get("/auth/callback", params=params, follow_redirects=False)
    assert response.status_code == 401
    assert response.json()["detail"]["code"] == "invalid_auth_state"
    assert "set-cookie" not in response.headers
    assert victim.get("/auth/session").json() == {"authenticated": False}


def test_a_browser_with_its_own_pending_login_is_not_swapped(
    setup: tuple[FastAPI, FakeOIDCProvider],
) -> None:
    app, fake = setup
    params = _start(_browser(app), fake)
    victim = _browser(app)
    _start(victim, fake)
    assert _finish(victim, params) == 401


def test_two_tabs_of_one_browser_can_both_finish(
    setup: tuple[FastAPI, FakeOIDCProvider],
) -> None:
    app, fake = setup
    browser = _browser(app)
    first = _start(browser, fake)
    second = _start(browser, fake)
    assert _finish(browser, first) == 303
    assert _finish(browser, second) == 303


def test_a_malformed_login_cookie_is_replaced_not_reused(
    setup: tuple[FastAPI, FakeOIDCProvider],
) -> None:
    app, _ = setup
    browser = _browser(app)
    response = browser.get(
        "/auth/login", headers={"Cookie": f"{LOGIN_COOKIE}=short"}, follow_redirects=False
    )
    assert response.status_code == 307
    assert SimpleCookie(response.headers["set-cookie"])[LOGIN_COOKIE].value != "short"
