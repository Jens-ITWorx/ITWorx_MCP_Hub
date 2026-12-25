from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest

from scripts import validate_pack

ROOT = Path(__file__).resolve().parents[1]


@pytest.mark.parametrize(
    ("canonical_name", "risk", "accepted"),
    [
        ("devrunbook.workspace.standards.propose", "R2", True),
        ("devrunbook.workspace.standards.propose", "R3", False),
        ("devrunbook.workspace.standards.confirm", "R2", False),
        ("devrunbook.workspace.arbitrary.apply", "R2", False),
    ],
)
def test_devrunbook_workspace_write_allowlist_is_exact(
    monkeypatch: pytest.MonkeyPatch, canonical_name: str, risk: str, accepted: bool
) -> None:
    tool_path = ROOT / "catalog/tools/devrunbook-workspace-standards-propose.yaml"
    policy_path = next((ROOT / "catalog/policies").glob("*global-deny*"))
    tool = validate_pack.load_json(tool_path)
    tool["spec"]["canonicalName"] = canonical_name
    tool["spec"]["riskClass"] = risk
    policy = validate_pack.load_json(policy_path)
    monkeypatch.setattr(
        validate_pack,
        "read_catalog_documents",
        lambda _errors: [(tool_path, tool), (policy_path, policy)],
    )
    errors: list[str] = []
    validate_pack.validate_catalog(errors, [])
    if accepted:
        assert errors == []
    else:
        assert any("invalid risk class" in error for error in errors)
        if canonical_name != "devrunbook.workspace.standards.propose":
            assert any("not an approved controlled write tool" in error for error in errors)


def test_rombuilder_controlled_write_set_contains_only_exact_governed_tools() -> None:
    assert validate_pack.CONTROLLED_ROMBUILDER_WRITE_TOOLS == {
        "rombuilder.draft.propose",
        "rombuilder.authoring.object.propose",
        "rombuilder.authoring.warp.propose",
        "rombuilder.authoring.trainer.propose",
        "rombuilder.authoring.encounter.propose",
        "rombuilder.authoring.progression.propose",
        "rombuilder.draft.review",
        "rombuilder.draft.revise",
        "rombuilder.draft.discard",
        "rombuilder.chimera.build.start",
        "rombuilder.build.cancel",
    }


@pytest.mark.parametrize(
    ("canonical_name", "risk", "accepted"),
    [
        ("server.appops.self_upgrade.apply", "R3", True),
        ("server.appops.self_upgrade.apply", "R2", False),
        ("server.operation.request", "R3", True),
        ("server.operation.request", "R2", False),
        ("server.appops.arbitrary.apply", "R3", False),
    ],
)
def test_catalog_accepts_only_the_approved_exact_risk_write(
    monkeypatch: pytest.MonkeyPatch, canonical_name: str, risk: str, accepted: bool
) -> None:
    tool_path = ROOT / "catalog/tools/server-appops-self-upgrade-apply.yaml"
    policy_path = next((ROOT / "catalog/policies").glob("*global-deny*"))
    tool = validate_pack.load_json(tool_path)
    tool["spec"]["canonicalName"] = canonical_name
    tool["spec"]["riskClass"] = risk
    policy = validate_pack.load_json(policy_path)

    def read_documents(_errors: list[str]) -> list[tuple[Path, Any]]:
        return [(tool_path, tool), (policy_path, policy)]

    monkeypatch.setattr(validate_pack, "read_catalog_documents", read_documents)
    errors: list[str] = []
    validate_pack.validate_catalog(errors, [])
    if accepted:
        assert errors == []
    else:
        assert any("invalid risk class" in error for error in errors)
        if canonical_name.endswith("arbitrary.apply"):
            assert any("not an approved controlled write tool" in error for error in errors)


@pytest.mark.parametrize(
    ("canonical_name", "risk", "accepted"),
    [
        ("rombuilder.draft.propose", "R2", True),
        ("rombuilder.authoring.trainer.propose", "R2", True),
        ("rombuilder.arbitrary.apply", "R2", False),
        ("rombuilder.status.get", "R2", False),
    ],
)
def test_rombuilder_pack_write_allowlist_is_exact(
    monkeypatch: pytest.MonkeyPatch, canonical_name: str, risk: str, accepted: bool
) -> None:
    tool_path = ROOT / "catalog/tools/rombuilder-draft-propose.yaml"
    policy_path = next((ROOT / "catalog/policies").glob("*global-deny*"))
    tool = validate_pack.load_json(tool_path)
    tool["spec"]["canonicalName"] = canonical_name
    tool["spec"]["riskClass"] = risk
    policy = validate_pack.load_json(policy_path)

    def read_documents(_errors: list[str]) -> list[tuple[Path, Any]]:
        return [(tool_path, tool), (policy_path, policy)]

    monkeypatch.setattr(validate_pack, "read_catalog_documents", read_documents)
    errors: list[str] = []
    validate_pack.validate_catalog(errors, [])
    if accepted:
        assert errors == []
    else:
        assert any("invalid risk class" in error for error in errors)
        if canonical_name == "rombuilder.arbitrary.apply":
            assert any("not an approved controlled write tool" in error for error in errors)
