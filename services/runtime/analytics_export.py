"""Read-only export of daily usage rollups and work outcomes for the engineering dashboard.

Served only under ``/internal/analytics/``: the web container forwards ``/api`` and
``/auth`` alone, so these routes are reachable only on the Hub networks and on the
control API's loopback-bound host port. A dedicated bearer token, stored as its SHA-256
in ``HUB_ANALYTICS_TOKEN_SHA256``, is the only credential they accept, and it grants
nothing else. No principal, argument, trace id or row id leaves through them.
"""

from __future__ import annotations

import hashlib
import hmac
import os
import re
from collections.abc import Callable
from datetime import UTC, date, datetime, time, timedelta
from typing import Any

from fastapi import APIRouter, FastAPI, HTTPException, Request
from fastapi.responses import JSONResponse
from sqlalchemy import select
from sqlalchemy.orm import Session

from services.control_api.persistence.models import (
    NIL_UUID,
    AnalyticsRepositoryRow,
    UsageRollupRow,
    WorkOutcomeRow,
)

MAX_DAYS = 92
_SHA256 = re.compile(r"^[0-9a-f]{64}$")
_DATE = re.compile(r"^\d{4}-\d{2}-\d{2}$")
_NO_STORE = {"Cache-Control": "no-store"}


def _authorize(request: Request) -> None:
    expected = os.environ.get("HUB_ANALYTICS_TOKEN_SHA256", "").strip().lower()
    if not _SHA256.fullmatch(expected):
        # Unconfigured export: indistinguishable from a route that does not exist.
        raise HTTPException(status_code=404, detail="Not Found")
    scheme, _, token = request.headers.get("authorization", "").partition(" ")
    presented = hashlib.sha256(token.strip().encode("utf-8")).hexdigest()
    if (
        scheme.lower() != "bearer"
        or not token.strip()
        or not hmac.compare_digest(presented, expected)
    ):
        raise HTTPException(
            status_code=401,
            detail="analytics token required",
            headers={"WWW-Authenticate": "Bearer"},
        )


def _parse_day(value: str | None, name: str) -> date | None:
    if value is None:
        return None
    try:
        if not _DATE.fullmatch(value):
            raise ValueError(value)
        return date.fromisoformat(value)
    except ValueError:
        raise HTTPException(status_code=400, detail=f"{name} must be YYYY-MM-DD") from None


def _window(request: Request) -> tuple[date, date]:
    since = _parse_day(request.query_params.get("since"), "since")
    if since is None:
        raise HTTPException(status_code=400, detail="since is required")
    until = _parse_day(request.query_params.get("until"), "until") or datetime.now(UTC).date()
    if until < since:
        raise HTTPException(status_code=400, detail="until must not be before since")
    if (until - since).days + 1 > MAX_DAYS:
        raise HTTPException(status_code=400, detail=f"at most {MAX_DAYS} days per request")
    return since, until


def _repositories(session: Session) -> Callable[[str], tuple[str | None, str | None]]:
    rows = list(session.scalars(select(AnalyticsRepositoryRow)))
    by_ref = {row.repository_ref: row for row in rows}
    by_name = {f"{row.owner}/{row.name}".casefold(): row for row in rows}

    def lookup(ref: str) -> tuple[str | None, str | None]:
        row = by_ref.get(ref) or by_name.get(ref.casefold())
        return (row.owner, row.name) if row is not None else (None, None)

    return lookup


def _uuid(value: Any) -> str | None:
    return None if value == NIL_UUID else str(value)


def _utc(value: datetime) -> datetime:
    return value.astimezone(UTC) if value.tzinfo else value.replace(tzinfo=UTC)


def build_analytics_router(sessions: Callable[[], Session]) -> APIRouter:
    router = APIRouter()

    @router.get("/internal/analytics/rollups")
    def analytics_rollups(request: Request) -> JSONResponse:
        _authorize(request)
        since, until = _window(request)
        with sessions() as session:
            lookup = _repositories(session)
            rows = []
            for row in session.scalars(
                select(UsageRollupRow)
                .where(UsageRollupRow.day >= since, UsageRollupRow.day <= until)
                .order_by(
                    UsageRollupRow.day, UsageRollupRow.repository_ref, UsageRollupRow.tool_name
                )
            ):
                owner, name = lookup(row.repository_ref) if row.repository_ref else (None, None)
                rows.append(
                    {
                        "day": row.day.isoformat(),
                        "projectId": _uuid(row.project_id),
                        "repository": row.repository_ref or None,
                        "owner": owner,
                        "name": name,
                        "toolName": row.tool_name or None,
                        "clientId": _uuid(row.client_id),
                        "calls": row.calls,
                        "success": row.success,
                        "denied": row.denied,
                        "error": row.error,
                        "rateLimited": row.rate_limited,
                        "durationP50Ms": row.duration_p50_ms,
                        "durationP95Ms": row.duration_p95_ms,
                        "distinctBranches": row.distinct_branches,
                        "distinctPullRequests": row.distinct_pull_requests,
                        "prsMerged": row.prs_merged,
                        "prsClosedUnmerged": row.prs_closed_unmerged,
                        "ciPassed": row.ci_passed,
                        "ciFailed": row.ci_failed,
                        "reverted": row.reverted,
                        "topErrorCodes": list(row.top_error_codes or []),
                    }
                )
        return JSONResponse({"rows": rows}, headers=_NO_STORE)

    @router.get("/internal/analytics/outcomes")
    def analytics_outcomes(request: Request) -> JSONResponse:
        _authorize(request)
        since, until = _window(request)
        start = datetime.combine(since, time.min, tzinfo=UTC)
        end = datetime.combine(until, time.min, tzinfo=UTC) + timedelta(days=1)
        with sessions() as session:
            lookup = _repositories(session)
            rows = []
            for row in session.scalars(
                select(WorkOutcomeRow)
                .where(WorkOutcomeRow.observed_at >= start, WorkOutcomeRow.observed_at < end)
                .order_by(WorkOutcomeRow.observed_at, WorkOutcomeRow.repository_ref)
            ):
                owner, name = lookup(row.repository_ref)
                rows.append(
                    {
                        "repository": row.repository_ref,
                        "owner": owner,
                        "name": name,
                        "branch": row.branch,
                        "pullRequest": row.pull_request,
                        "commitSha": row.commit_sha or None,
                        "kind": row.kind,
                        "observedAt": _utc(row.observed_at).isoformat(),
                        "detail": row.detail,
                        "source": row.source,
                    }
                )
        return JSONResponse({"rows": rows}, headers=_NO_STORE)

    return router


def build_analytics_app(sessions: Callable[[], Session]) -> FastAPI:
    """The export alone, for its own listener: no other control API route is reachable there."""
    app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)
    app.include_router(build_analytics_router(sessions))
    return app
