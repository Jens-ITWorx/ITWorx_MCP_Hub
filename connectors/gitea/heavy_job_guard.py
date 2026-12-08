"""Read-only AppOps heavy-job slot guard for governed merges.

Every merge to a controller-deployed default branch starts a heavy build on the
shared host. The AppOps controller publishes its single heavy-job slot at
``GET /v1/heavy-job-slot``. A merge is refused only when the controller
positively reports work for the same repository (running or queued). An
unreachable, unknown or malformed answer fails open: the controller's own
admission gate stays authoritative, and a closed guard would block every merge
whenever the controller is down or being promoted.
"""

from __future__ import annotations

import json
from collections.abc import Callable, Mapping
from typing import Any
from urllib.parse import urlsplit

import httpx

SLOT_PATH = "/v1/heavy-job-slot"
MAX_SLOT_BYTES = 64 * 1024
FETCH_TIMEOUT_SECONDS = 3.0


def parse_slot_url(raw: str) -> str | None:
    """Return the configured slot URL, or None to disable the guard."""

    value = raw.strip()
    if not value:
        return None
    parts = urlsplit(value)
    if (
        parts.scheme not in {"http", "https"}
        or not parts.hostname
        or parts.username is not None
        or parts.password is not None
        or parts.path != SLOT_PATH
        or parts.query
        or parts.fragment
    ):
        raise ValueError("APPOPS_HEAVY_JOB_SLOT_URL is invalid")
    return value


def _fetch(url: str) -> bytes:
    with httpx.Client(timeout=FETCH_TIMEOUT_SECONDS, follow_redirects=False) as client:
        with client.stream("GET", url, headers={"Accept": "application/json"}) as response:
            if response.status_code != 200:
                raise ValueError("heavy-job slot status is not 200")
            body = b""
            for chunk in response.iter_bytes():
                body += chunk
                if len(body) > MAX_SLOT_BYTES:
                    break
            return body


class HeavyJobSlotGuard:
    def __init__(self, url: str | None, *, fetch: Callable[[str], bytes] | None = None) -> None:
        self.url = url
        self._fetch = fetch or _fetch

    def check(self, repository: str) -> dict[str, Any]:
        """Return ``{"state": free|busy|unavailable|disabled, "reason": ...}``."""

        if self.url is None:
            return {"state": "disabled", "reason": None}
        try:
            body = self._fetch(self.url)
        except (OSError, TimeoutError, ValueError, httpx.HTTPError):
            return {"state": "unavailable", "reason": "slot_unreachable"}
        if len(body) > MAX_SLOT_BYTES:
            return {"state": "unavailable", "reason": "slot_response_too_large"}
        try:
            payload = json.loads(body)
        except (ValueError, UnicodeDecodeError):
            return {"state": "unavailable", "reason": "slot_response_malformed"}
        if not isinstance(payload, Mapping) or payload.get("slot") not in {"free", "busy"}:
            return {"state": "unavailable", "reason": "slot_state_unknown"}
        target = repository.casefold()
        job = payload.get("job")
        # Unknown job kinds count: any heavy work for this repository blocks.
        if (
            payload["slot"] == "busy"
            and isinstance(job, Mapping)
            and str(job.get("repository", "")).casefold() == target
        ):
            return {"state": "busy", "reason": "heavy_job_running"}
        queue = payload.get("queue")
        if isinstance(queue, list) and any(
            isinstance(row, Mapping) and str(row.get("repository", "")).casefold() == target
            for row in queue
        ):
            return {"state": "busy", "reason": "delivery_queued"}
        return {"state": "free", "reason": None}
