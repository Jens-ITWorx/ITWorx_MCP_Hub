"""Controller rejections name a typed cause without ever echoing exception text."""

from __future__ import annotations

import errno
import json
import re
from datetime import UTC, datetime

import pytest

from scripts import build_mcp_hub_controller_images as controller
from scripts import build_mcp_hub_release_images as producer
from scripts import explain_controller_rejection as explain

contract = controller.contract

EMPTY = {
    "stage": None,
    "category": None,
    "exitCode": None,
    "substep": None,
    "cause": None,
    "errno": None,
    "vulnerableServices": None,
    "vulnerabilityIds": None,
    "blockingCount": None,
}


def _run_main(monkeypatch, capsys, error):
    def fail(_build_id):
        raise error

    monkeypatch.setattr(controller, "run", fail)
    assert controller.main(["--build-id", "11111111-2222-4333-8444-555555555555"]) == 1
    return json.loads(capsys.readouterr().out)


def test_stage_failure_reports_only_template_fields(monkeypatch, capsys):
    message = (
        "fixed release stage failed: stage=compose_local_build category=nonzero_exit exitCode=1"
    )
    result = _run_main(monkeypatch, capsys, producer.BuildRejected(message))
    assert result["status"] == "rejected"
    assert result["reason"] == "controller_candidate_validation_failed"
    assert result["detail"] == {
        **EMPTY,
        "errorClass": "BuildRejected",
        "stage": "compose_local_build",
        "category": "nonzero_exit",
        "exitCode": 1,
        "messageDigest": controller.rejection_message_digest(message),
    }


def test_template_with_trailing_free_text_yields_no_fields(monkeypatch, capsys):
    message = "fixed release stage failed: stage=scan category=nonzero_exit token=leaked"
    result = _run_main(monkeypatch, capsys, producer.BuildRejected(message))
    assert result["detail"]["stage"] is None
    assert "leaked" not in json.dumps(result)


def test_literal_rejection_digest_resolves_to_source(monkeypatch, capsys):
    result = _run_main(
        monkeypatch, capsys, contract.ArtifactRejected("candidate inventory differs from contract")
    )
    assert result["detail"]["errorClass"] == "ArtifactRejected"
    assert result["detail"]["stage"] is None
    assert "inventory" not in json.dumps(result)
    literal = next(iter(explain.literal_rejections(explain.ROOT).items()))
    digest, locations = literal
    assert len(digest) == 16
    assert locations[0].startswith("scripts/")


def test_os_error_reports_only_its_errno_name(monkeypatch, capsys):
    error = PermissionError(errno.EACCES, "denied", "/mnt/cache/appdata/secret/path")
    result = _run_main(monkeypatch, capsys, error)
    assert result["detail"] == {
        **EMPTY,
        "errorClass": "PermissionError",
        "errno": "EACCES",
        "messageDigest": None,
    }
    assert "/mnt" not in json.dumps(result)


@pytest.mark.parametrize(
    "message",
    [
        "bad token=ghp_supersecretvalue1234 here",
        "password: hunter2-very-secret in config",
        "missing /hub-controller-build-cache/rev/id/build/file",
        "odd \x1b[31mcontrol\x00 bytes",
    ],
)
def test_free_text_never_leaves_the_process(monkeypatch, capsys, message):
    result = _run_main(monkeypatch, capsys, producer.BuildRejected(message))
    rendered = json.dumps(result)
    for fragment in (part for part in message.split() if len(part) >= 4):
        assert fragment not in rendered
    assert result["detail"]["messageDigest"] == controller.rejection_message_digest(message)


def test_explain_cli_resolves_and_rejects(capsys):
    digest = next(iter(explain.literal_rejections(explain.ROOT)))
    assert explain.main([digest]) == 0
    assert capsys.readouterr().out.startswith("scripts/")
    assert explain.main(["0" * 16]) == 1


def test_rejection_names_the_last_closed_stage(monkeypatch, capsys):
    def fail(_build_id):
        controller._enter("scan_gate")
        raise contract.ArtifactRejected("report has unfixed HIGH")

    monkeypatch.setattr(controller, "run", fail)
    assert controller.main(["--build-id", "11111111-2222-4333-8444-555555555555"]) == 1
    result = json.loads(capsys.readouterr().out)
    assert result["stage"] == "scan_gate"
    assert re.fullmatch(r"[a-z][a-z0-9_]{2,79}", result["stage"])


def test_each_run_starts_at_admission(monkeypatch, capsys):
    controller._enter("publish")
    result = _run_main(monkeypatch, capsys, producer.BuildRejected("x"))
    assert result["stage"] == "admission"


def test_closed_stage_set_matches_controller_label_shape():
    for stage in controller.PRODUCER_STAGES:
        assert re.fullmatch(r"[a-z][a-z0-9_]{2,79}", stage)
    with pytest.raises(contract.ArtifactRejected):
        controller._enter("not_a_stage")


def _denial(service, ids, count=None, **overrides):
    diagnostic = {
        "service": service,
        "imageId": "sha256:" + "a" * 64,
        "blockingCount": len(ids) if count is None else count,
        "identifiers": ids,
        "omittedIdentifierCount": 0,
        "unavailableIdentifierCount": 0,
        **overrides,
    }
    return "image has a fixable critical or high vulnerability " + json.dumps(
        diagnostic, sort_keys=True, separators=(",", ":")
    )


def test_vulnerability_denials_name_services_and_advisories(monkeypatch, capsys):
    message = "\n".join(
        [
            _denial("connector-ingestion", ["CVE-2026-115580", "CVE-2026-115572"]),
            _denial("connector-gitea", ["CVE-2026-115572", "GHSA-2c2c-3f3f-4g4g"]),
        ]
    )
    result = _run_main(monkeypatch, capsys, producer.BuildRejected(message))
    assert result["detail"] == {
        **EMPTY,
        "errorClass": "BuildRejected",
        "category": "fixable_vulnerability",
        "vulnerableServices": "connector-gitea,connector-ingestion",
        "vulnerabilityIds": "CVE-2026-115572,CVE-2026-115580,GHSA-2c2c-3f3f-4g4g",
        "blockingCount": 4,
        "messageDigest": controller.rejection_message_digest(message),
    }
    assert "sha256:" not in json.dumps(result)


@pytest.mark.parametrize(
    "message",
    [
        _denial("connector-ingestion", ["CVE-2026-1; token=leak"]),
        _denial("Connector/../x", ["CVE-2026-115572"]),
        _denial("connector-ingestion", ["CVE-2026-115572"], extra="token=leak"),
        _denial("connector-ingestion", ["CVE-2026-115572"], count=0),
        _denial("connector-ingestion", ["CVE-2026-115572"]) + "\nfree text token=leak",
        "image has a fixable critical or high vulnerability {not json",
    ],
)
def test_malformed_vulnerability_denials_yield_no_fields(monkeypatch, capsys, message):
    result = _run_main(monkeypatch, capsys, producer.BuildRejected(message))
    assert result["detail"]["category"] is None
    assert result["detail"]["vulnerabilityIds"] is None
    assert "leak" not in json.dumps(result)


def test_real_producer_denial_round_trips(monkeypatch, capsys):
    image_id = "sha256:" + "b" * 64
    report = {
        "SchemaVersion": 2,
        "CreatedAt": datetime.now(UTC).isoformat(),
        "Trivy": {"Version": producer.TRIVY_VERSION},
        "Metadata": {
            "ImageID": image_id,
            "ImageConfig": {"os": "linux", "architecture": "amd64"},
        },
        "Results": [
            {
                "Packages": [{"Name": "pypdf", "Version": "6.19.0"}],
                "Vulnerabilities": [
                    {
                        "VulnerabilityID": "CVE-2026-115572",
                        "Severity": "HIGH",
                        "FixedVersion": "6.21.2",
                    }
                ],
            }
        ],
    }
    with pytest.raises(producer.VulnerabilityRejected) as denial:
        producer._validate_vulnerability(report, image_id, service="connector-ingestion")
    result = _run_main(monkeypatch, capsys, producer.BuildRejected(str(denial.value)))
    assert result["detail"]["category"] == "fixable_vulnerability"
    assert result["detail"]["vulnerableServices"] == "connector-ingestion"
    assert result["detail"]["vulnerabilityIds"] == "CVE-2026-115572"
    assert result["detail"]["blockingCount"] == 1


def test_success_output_is_unchanged(monkeypatch, capsys):
    monkeypatch.setattr(controller, "run", lambda _build_id: {"status": "candidate_built"})
    assert controller.main(["--build-id", "11111111-2222-4333-8444-555555555555"]) == 0
    assert json.loads(capsys.readouterr().out) == {"status": "candidate_built"}
