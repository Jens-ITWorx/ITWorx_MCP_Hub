"""The log handler every service gets at start."""

from __future__ import annotations

import json
import logging
from collections.abc import Iterator
from typing import Any
from unittest.mock import patch

import pytest

from services.control_api.authz import logger as authz_logger
from services.runtime import common


@pytest.fixture(autouse=True)
def _restore_logging() -> Iterator[None]:
    root = logging.getLogger()
    handlers = root.handlers[:]
    levels = {name: logging.getLogger(name).level for name in common._OWN_LOGGERS}
    yield
    root.handlers = handlers
    for name, previous in levels.items():
        logging.getLogger(name).setLevel(previous)


def _configure() -> None:
    # pytest installs its own handlers for the test body; a service starts without any.
    logging.getLogger().handlers = []
    common.configure_logging()


def _lines(capsys: pytest.CaptureFixture[str]) -> list[dict[str, Any]]:
    return [json.loads(line) for line in capsys.readouterr().err.splitlines()]


def test_info_lines_of_the_hub_appear_with_their_fields(
    capsys: pytest.CaptureFixture[str],
) -> None:
    _configure()
    logging.getLogger("services.runtime.work_outcomes").info("checked %d", 3)
    authz_logger.info("management_authz_allowed", extra={"action": "catalog.apply", "subject": "u"})
    first, second = _lines(capsys)
    assert (first["level"], first["message"]) == ("info", "checked 3")
    assert first["logger"] == "services.runtime.work_outcomes"
    assert second["fields"] == {"action": "catalog.apply", "subject": "u"}


def test_third_party_info_stays_out(
    capsys: pytest.CaptureFixture[str],
) -> None:
    _configure()
    # httpx logs every request URL at INFO.
    logging.getLogger("httpx").info("HTTP Request: GET https://idp.test/?code=abc")
    logging.getLogger("httpx").warning("kept")
    assert [line["message"] for line in _lines(capsys)] == ["kept"]


def test_sensitive_fields_and_exception_text_are_left_out(
    capsys: pytest.CaptureFixture[str],
) -> None:
    _configure()
    try:
        raise RuntimeError("upstream said: Bearer abc.def.ghi")
    except RuntimeError:
        logging.getLogger("services.runtime.example").warning(
            "refresh failed", exc_info=True, extra={"access_token": "abc.def.ghi"}
        )
    (line,) = _lines(capsys)
    assert line["fields"] == {"access_token": "[REDACTED]"}
    assert line["exception"]["type"] == "RuntimeError"
    assert line["exception"]["at"][-1].startswith("test_service_logging.py:")
    assert "abc.def.ghi" not in json.dumps(line)


def test_configuring_twice_writes_once(
    capsys: pytest.CaptureFixture[str],
) -> None:
    _configure()
    common.configure_logging()
    logging.getLogger("services.runtime.example").info("once")
    assert len(_lines(capsys)) == 1


def test_every_service_configures_logging_before_it_serves() -> None:
    order: list[str] = []
    with (
        patch.object(common, "configure_logging", lambda: order.append("logging")),
        patch("uvicorn.run", lambda *_, **__: order.append("serve")),
    ):
        common.run_asgi(object())
    assert order == ["logging", "serve"]
