"""Token validation while the identity provider cannot be reached."""

from __future__ import annotations

import time
from collections.abc import Iterator

import httpx
import pytest

from services.control_api.auth import provider as provider_module
from services.control_api.auth.config import OIDCSettings
from services.control_api.auth.errors import InvalidToken, ProviderUnavailable
from services.control_api.auth.fake_provider import FakeOIDCProvider
from services.control_api.auth.provider import OIDCProviderClient


class _Outage:
    """A fake provider whose network can be switched off; counts every attempt."""

    def __init__(self) -> None:
        self.fake = FakeOIDCProvider()
        self.down = False
        self.requests = 0
        inner = self.fake.transport()

        def handle(request: httpx.Request) -> httpx.Response:
            self.requests += 1
            if self.down:
                raise httpx.ConnectError("provider unreachable", request=request)
            return inner.handle_request(request)

        self.client = OIDCProviderClient(
            OIDCSettings(
                issuer=self.fake.issuer,
                audience=self.fake.audience,
                client_id="hub-bff",
                redirect_uri="https://hub.test/auth/callback",
            ),
            transport=httpx.MockTransport(handle),
        )

    def age_cache(self, seconds: float) -> None:
        """Make the last successful refresh and the last failure this much older."""
        self.client._discovery_loaded -= seconds
        self.client._jwks_loaded -= seconds
        self.client._refresh_failed_at -= seconds


@pytest.fixture
def outage() -> Iterator[_Outage]:
    value = _Outage()
    yield value
    value.client.close()


def test_cached_keys_outlive_a_failed_refresh(outage: _Outage) -> None:
    token = outage.fake.issue_machine_token("machine-one")
    outage.client.validate_token(token)
    outage.down = True
    outage.age_cache(provider_module._MAX_STALE_SECONDS - 60)

    assert outage.client.validate_token(token).subject == "machine-one"


def test_cached_keys_are_not_used_past_the_bound(outage: _Outage) -> None:
    token = outage.fake.issue_machine_token("machine-one")
    outage.client.validate_token(token)
    outage.down = True
    outage.age_cache(provider_module._MAX_STALE_SECONDS + 1)

    with pytest.raises(ProviderUnavailable):
        outage.client.validate_token(token)


def test_an_outage_costs_one_network_attempt_per_interval(outage: _Outage) -> None:
    token = outage.fake.issue_machine_token("machine-one")
    outage.client.validate_token(token)
    outage.down = True
    outage.age_cache(301)
    before = outage.requests
    for _ in range(5):
        outage.client.validate_token(token)
    assert outage.requests == before + 1

    outage.age_cache(provider_module._REFRESH_RETRY_SECONDS)
    outage.client.validate_token(token)
    assert outage.requests == before + 2


def test_a_cold_start_outage_fails_fast_after_the_first_attempt(outage: _Outage) -> None:
    outage.down = True
    token = outage.fake.issue_machine_token("machine-one")
    for _ in range(3):
        with pytest.raises(ProviderUnavailable):
            outage.client.validate_token(token)
    assert outage.requests == 1


def test_an_unknown_key_is_never_accepted_during_an_outage(outage: _Outage) -> None:
    outage.client.validate_token(outage.fake.issue_machine_token("machine-one"))
    outage.fake.rotate_keys()
    rotated = outage.fake.issue_machine_token("machine-one")
    outage.down = True
    before = outage.requests

    # The key may be a real rotation, so this is "cannot verify", not "invalid".
    for _ in range(3):
        with pytest.raises(ProviderUnavailable):
            outage.client.validate_token(rotated)
    assert outage.requests == before + 1

    outage.down = False
    outage.client._jwks_forced_at = float("-inf")
    outage.age_cache(provider_module._REFRESH_RETRY_SECONDS)
    assert outage.client.validate_token(rotated).subject == "machine-one"


def test_an_unknown_key_with_a_reachable_provider_stays_invalid(outage: _Outage) -> None:
    outage.client.validate_token(outage.fake.issue_machine_token("machine-one"))
    outage.fake.rotate_keys("never-published")
    forged = outage.fake.issue_machine_token("machine-one")
    outage.fake.rotate_keys("published")
    for _ in range(2):
        with pytest.raises(InvalidToken):
            outage.client.validate_token(forged)


def test_a_token_of_another_issuer_is_refused_without_the_network(outage: _Outage) -> None:
    outage.down = True
    foreign = FakeOIDCProvider(issuer="https://other.oidc.test", audience=outage.fake.audience)
    with pytest.raises(InvalidToken):
        outage.client.validate_token(foreign.issue_machine_token("machine-one"))
    assert outage.requests == 0


def test_recovery_replaces_the_stale_keys(outage: _Outage) -> None:
    token = outage.fake.issue_machine_token("machine-one")
    outage.client.validate_token(token)
    outage.down = True
    outage.age_cache(301)
    outage.client.validate_token(token)
    outage.down = False
    outage.age_cache(provider_module._REFRESH_RETRY_SECONDS)
    outage.client.validate_token(token)
    assert time.monotonic() - outage.client._jwks_loaded < 60
