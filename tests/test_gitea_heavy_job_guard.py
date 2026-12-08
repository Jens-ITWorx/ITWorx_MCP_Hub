"""The AppOps heavy-job slot guard refuses merges only on a positive busy report."""

from __future__ import annotations

import json

import pytest

from connectors.gitea.heavy_job_guard import HeavyJobSlotGuard, parse_slot_url
from packages.connector_kit import GiteaError
from tests.test_gitea_connector import connector, context

URL = "http://deploy-control:8080/v1/heavy-job-slot"
REPO = "acme/hub"
REVISION = "a" * 40


def guard(payload=None, *, error: Exception | None = None, raw: bytes | None = None):
    calls: list[str] = []

    def fetch(url: str) -> bytes:
        calls.append(url)
        if error is not None:
            raise error
        return raw if raw is not None else json.dumps(payload).encode()

    return HeavyJobSlotGuard(URL, fetch=fetch), calls


def busy(repository=REPO, kind="hub-build"):
    return {
        "slot": "busy",
        "job": {"kind": kind, "repository": repository, "revision": REVISION, "startedAt": 1},
        "lastJob": None,
        "queue": [],
    }


@pytest.mark.parametrize(
    ("payload", "state"),
    [
        (busy(), "busy"),
        (busy(kind="pr-verify"), "busy"),
        (busy(kind="future-kind"), "busy"),
        (busy(repository="ACME/Hub"), "busy"),
        (busy(repository="other/repo"), "free"),
        ({"slot": "free", "job": None, "lastJob": None, "queue": []}, "free"),
        (
            {
                "slot": "free",
                "job": None,
                "queue": [{"repository": REPO, "revision": REVISION, "status": "retry_wait"}],
            },
            "busy",
        ),
        (
            {"slot": "free", "job": None, "queue": [{"repository": "other/repo"}]},
            "free",
        ),
        ({"slot": "unknown", "job": None, "queue": []}, "unavailable"),
        ({"slot": "maybe"}, "unavailable"),
        ([], "unavailable"),
    ],
)
def test_slot_states(payload, state) -> None:
    instance, calls = guard(payload)
    assert instance.check(REPO)["state"] == state
    assert calls == [URL]


@pytest.mark.parametrize(
    "error", [OSError("refused"), TimeoutError("slow"), ValueError("bad status")]
)
def test_unreachable_endpoint_fails_open(error) -> None:
    instance, _ = guard(error=error)
    assert instance.check(REPO) == {"state": "unavailable", "reason": "slot_unreachable"}


def test_malformed_or_oversized_body_fails_open() -> None:
    assert guard(raw=b"{not json")[0].check(REPO)["state"] == "unavailable"
    big = b'{"slot": "free", "pad": "' + b"x" * 70_000 + b'"}'
    assert guard(raw=big)[0].check(REPO)["state"] == "unavailable"


def test_disabled_guard_never_fetches() -> None:
    instance = HeavyJobSlotGuard(None)
    assert instance.check(REPO) == {"state": "disabled", "reason": None}


@pytest.mark.parametrize(
    "url",
    [
        "ftp://deploy-control/v1/heavy-job-slot",
        "http://user:pass@deploy-control/v1/heavy-job-slot",
        "http://deploy-control/v1/other",
        "http://deploy-control/v1/heavy-job-slot?x=1",
        "http:///v1/heavy-job-slot",
    ],
)
def test_slot_url_is_a_closed_shape(url) -> None:
    with pytest.raises(ValueError):
        parse_slot_url(url)


def test_empty_url_disables_the_guard() -> None:
    assert parse_slot_url("") is None
    assert parse_slot_url(URL) == URL


def _merge_connector(slot_guard):
    instance, fixture = connector()
    instance.heavy_job_guard = slot_guard
    return instance, fixture


def test_merge_is_refused_while_repository_has_heavy_work() -> None:
    slot_guard, _ = guard(busy())
    instance, fixture = _merge_connector(slot_guard)
    try:
        with pytest.raises(GiteaError) as captured:
            instance.pull_request_merge(context(), "hub-repository", 7, "e" * 40, "squash")
        assert captured.value.code == "GITEA_HEAVY_JOB_BUSY"
        assert captured.value.retryable is True
        assert fixture._pulls[0].get("merged") is not True
    finally:
        instance.client.close()


@pytest.mark.parametrize("payload", [busy(repository="other/repo"), {"slot": "unknown"}])
def test_merge_proceeds_when_free_or_unknown_and_records_slot_state(payload) -> None:
    slot_guard, _ = guard(payload)
    instance, fixture = _merge_connector(slot_guard)
    try:
        result = instance.pull_request_merge(context(), "hub-repository", 7, "e" * 40, "squash")
        assert result["data"]["merged"] is True
        expected = "free" if payload.get("slot") == "busy" else "unavailable"
        assert result["data"]["auditEvidence"]["heavyJobSlot"] == expected
        if expected == "unavailable":
            assert any("heavy-job slot" in warning for warning in result["warnings"])
    finally:
        instance.client.close()


def test_change_status_reports_the_same_heavy_job_blocker_as_merge() -> None:
    slot_guard, _ = guard(busy())
    instance, fixture = _merge_connector(slot_guard)
    fixture._branches.append({"name": "automation/workflows", "commit": {"id": "e" * 40}})
    try:
        status = instance.change_status(context(), "hub-repository", "automation/workflows")["data"]
        assert status["readyToMerge"] is False
        assert status["mergeEligibility"]["reason"] == "GITEA_HEAVY_JOB_BUSY"
        assert "wait-for-heavy-job" in status["nextActions"]
        assert "review-and-merge" not in status["nextActions"]
        assert fixture._pulls[0].get("merged") is not True
    finally:
        instance.client.close()
