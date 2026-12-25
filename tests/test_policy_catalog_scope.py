"""The read policy enforces the scope, pack and connector conditions it states."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any
from unittest.mock import Mock

import pytest

from packages.hub_policy import (
    CatalogScope,
    Decision,
    InvocationContext,
    PolicyEngine,
    PolicyRule,
    PolicyValidationError,
)
from services.control_api.auth.errors import InvalidToken, ProviderUnavailable
from services.runtime import dataplane

ROOT = Path(__file__).resolve().parents[1]
CATALOG = ROOT / "catalog"


def _context(project: str, tool: str, connector: str, risk: str = "R1", **extra: Any) -> Any:
    return InvocationContext(
        workspace="itworx",
        project=project,
        environment="prod",
        environment_classification="production",
        principal="svc-test",
        tool=tool,
        connector=connector,
        risk_class=risk,
        binding_present=True,
        client_enabled=True,
        **extra,
    )


@pytest.fixture(scope="module")
def engine() -> PolicyEngine:
    return dataplane._policy_engine(CATALOG)


@pytest.fixture(scope="module")
def scope(engine: PolicyEngine) -> CatalogScope:
    assert engine.scope is not None
    return engine.scope


@pytest.mark.parametrize(
    ("tool", "connector"),
    [
        # Another project's tool, a tool of a bound connector this project does not
        # publish, and a connector nobody bound.
        ("server.audit.search", "appops"),
        ("gitea.validation.failure.get", "gitea"),
        ("something.read", "unknown-connector"),
    ],
)
def test_read_tool_outside_the_project_is_denied(
    engine: PolicyEngine, tool: str, connector: str
) -> None:
    trace = engine.evaluate(_context("devrunbook", tool, connector))
    assert trace.decision is Decision.DENY
    assert trace.reason_code == "DEFAULT_DENY"


def test_unregistered_project_gets_no_read_tools(engine: PolicyEngine) -> None:
    trace = engine.evaluate(_context("not-in-catalog", "gitea.file.read", "gitea"))
    assert trace.decision is Decision.DENY


def test_every_published_read_tool_stays_callable(
    engine: PolicyEngine, scope: CatalogScope
) -> None:
    """A tool that a project publishes but its own policy refuses is a catalog mistake."""
    specs = dataplane._tool_specs(CATALOG)
    checked = 0
    refused = []
    for (project, environment), project_scope in scope.projects.items():
        for spec in specs:
            tool, connector = str(spec["canonicalName"]), str(spec["connectorType"])
            # The gateway knows a tool by its exposed names; only knowledge intake
            # publishes under other names than the canonical one.
            names = tuple(spec.get("exposedNames") or ()) if connector == "ingestion" else (tool,)
            if spec["riskClass"] not in {"R0", "R1"} or not project_scope.publishes(names):
                continue
            checked += 1
            context = _context(project, tool, connector, str(spec["riskClass"]))
            assert context.environment == environment
            if engine.evaluate(context).decision is not Decision.ALLOW_IF_CONDITIONS:
                refused.append((project, tool))
    assert refused == []
    assert checked > 150


@pytest.mark.parametrize("project", ["ludarium", "gitea-all", "hermes"])
def test_protocol_requests_need_only_the_binding(engine: PolicyEngine, project: str) -> None:
    trace = engine.evaluate(_context(project, "mcp.tools/list", "dataplane-router"))
    assert trace.decision is Decision.ALLOW_IF_CONDITIONS


def test_a_condition_nobody_checks_is_refused_at_load() -> None:
    document = {
        "metadata": {"slug": "promise"},
        "spec": {
            "description": "Promises something the engine cannot check.",
            "conditions": {"requireRedaction": True},
            "decision": "allow_if_conditions",
        },
    }
    with pytest.raises(PolicyValidationError, match="requireRedaction"):
        PolicyRule.from_document(document)


def test_scope_conditions_need_the_catalog() -> None:
    document = json.loads((CATALOG / "policies/040-read-tool-allow.yaml").read_text("utf-8"))
    with pytest.raises(PolicyValidationError, match="catalog scope"):
        PolicyEngine([PolicyRule.from_document(document)])


def test_hermes_addon_reaches_exactly_the_tools_it_ships(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    (tmp_path / "tools").mkdir()
    (tmp_path / "policies").mkdir()
    for name in ("status", "result"):
        (tmp_path / f"tools/hermes-task-{name}.yaml").write_text(
            json.dumps(
                {
                    "spec": {
                        "canonicalName": f"hermes.task.{name}",
                        "connectorType": "hermes",
                        "riskClass": "R1",
                    }
                }
            ),
            encoding="utf-8",
        )
    monkeypatch.setattr(dataplane, "_HERMES_ADDON", tmp_path)
    engine = dataplane._policy_engine(CATALOG)

    allowed = engine.evaluate(_context("hermes", "hermes.task.status", "hermes"))
    other_tool = engine.evaluate(_context("hermes", "gitea.file.read", "gitea"))
    other_project = engine.evaluate(_context("ludarium", "hermes.task.status", "hermes"))

    assert allowed.decision is Decision.ALLOW_IF_CONDITIONS
    assert other_tool.decision is Decision.DENY
    assert other_project.decision is Decision.DENY


def test_argument_limit_uses_the_callers_own_arguments(engine: PolicyEngine) -> None:
    write = ("gitea-all", "gitea.changeset.apply", "gitea", "R2")
    metadata = {"arguments": {"mcpName": "gitea.changeset.apply"}}
    within = engine.evaluate(_context(*write, **metadata, argument_bytes=1_200_000))
    above = engine.evaluate(_context(*write, **metadata, argument_bytes=1_200_001))
    assert within.decision is Decision.ALLOW_IF_CONDITIONS
    assert above.decision is Decision.DENY


def _provider(issuer: str, outcome: Any) -> Mock:
    provider = Mock()
    provider.settings.issuer = issuer
    provider.validate_token.side_effect = [outcome]
    return provider


def _token(issuer: str) -> str:
    import base64

    payload = base64.urlsafe_b64encode(json.dumps({"iss": issuer}).encode()).decode().rstrip("=")
    return f"Bearer e30.{payload}.c2ln"


def test_token_is_checked_by_the_provider_that_issued_it() -> None:
    down = _provider("https://a.test/", ProviderUnavailable())
    issuer = _provider("https://b.test/", RuntimeError("reached"))
    authenticator = dataplane.DatabaseMachineAuthenticator((down, issuer), Mock())
    with pytest.raises(RuntimeError, match="reached"):
        authenticator(_token("https://b.test/"))
    down.validate_token.assert_not_called()


def test_unavailable_provider_does_not_hide_another_and_is_not_a_bad_token() -> None:
    first = _provider("https://a.test/", ProviderUnavailable())
    second = _provider("https://b.test/", InvalidToken())
    authenticator = dataplane.DatabaseMachineAuthenticator((first, second), Mock())
    with pytest.raises(ProviderUnavailable):
        authenticator("Bearer opaque")
    second.validate_token.assert_called_once()


@pytest.mark.parametrize("project", ["ludarium", "stitch-design"])
def test_projects_without_resources_answer_an_empty_list(project: str) -> None:
    extension = dataplane._static_skills()
    assert extension is not None
    assert extension.handle_public_method(project, "resources/list", {}) == {"resources": []}
    templates = extension.handle_public_method(project, "resources/templates/list", {})
    assert templates == {"resourceTemplates": []}
    # Everything else still goes to the gateway.
    assert extension.handle_public_method(project, "tools/list", {}) is None
    assert extension.handle_public_method(project, "resources/read", {"uri": "hub://x"}) is None
