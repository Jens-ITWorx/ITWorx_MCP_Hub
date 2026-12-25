from __future__ import annotations

import json
import unittest
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
TOOLS = ROOT / "catalog" / "tools"


def _spec(path: Path) -> dict[str, Any]:
    spec: dict[str, Any] = json.loads(path.read_text(encoding="utf-8"))["spec"]
    return spec


def _input_properties(spec: dict[str, Any]) -> dict[str, Any]:
    properties: dict[str, Any] = spec.get("inputSchema", {}).get("properties", {})
    return properties


class CatalogAttributionTests(unittest.TestCase):
    def test_every_gitea_tool_with_repository_ref_declares_attribution(self) -> None:
        checked = 0
        for path in sorted(TOOLS.glob("gitea-*.yaml")):
            spec = _spec(path)
            if "repositoryRef" not in _input_properties(spec):
                continue
            checked += 1
            with self.subTest(manifest=path.name):
                self.assertEqual(spec.get("attribution", {}).get("repository"), "repositoryRef")
        self.assertGreater(checked, 0)

    def test_attribution_names_existing_input_arguments(self) -> None:
        for path in sorted(TOOLS.glob("*.yaml")):
            spec = _spec(path)
            attribution = spec.get("attribution")
            if attribution is None:
                continue
            with self.subTest(manifest=path.name):
                for argument in attribution.values():
                    self.assertIn(argument, _input_properties(spec))

    def test_issue_tools_never_record_issue_numbers_as_pull_requests(self) -> None:
        for path in sorted(TOOLS.glob("gitea-issue-*.yaml")):
            with self.subTest(manifest=path.name):
                self.assertNotIn("pullRequest", _spec(path).get("attribution", {}))

    def test_pull_request_create_maps_head_to_branch(self) -> None:
        spec = _spec(TOOLS / "gitea-pull-request-create.yaml")
        self.assertEqual(spec["attribution"]["branch"], "head")

    def test_file_read_attributes_the_repository_of_its_file_uri(self) -> None:
        spec = _spec(TOOLS / "gitea-file-read.yaml")
        self.assertEqual(spec["attribution"], {"fileUri": "fileUri", "ref": "ref"})
