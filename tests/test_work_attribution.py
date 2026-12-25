from __future__ import annotations

import json
import unittest
from pathlib import Path

from packages.hub_policy import ToolAttribution, WorkAttribution, extract_attribution
from packages.hub_policy.attribution import tool_attribution_from_spec

ROOT = Path(__file__).resolve().parents[1]


class WorkAttributionTests(unittest.TestCase):
    def test_extracts_repository_branch_and_pull_request(self) -> None:
        mapping = ToolAttribution(
            repository="repositoryRef", branch="branch", pull_request="number"
        )
        result = extract_attribution(
            mapping, {"repositoryRef": "hub", "branch": "feat/x", "number": 12}
        )
        self.assertEqual(
            result, WorkAttribution(repository_ref="hub", branch="feat/x", pull_request=12)
        )

    def test_ref_with_full_sha_becomes_commit(self) -> None:
        result = extract_attribution(ToolAttribution(ref="ref"), {"ref": "a" * 40})
        assert result is not None
        self.assertEqual(result.commit_sha, "a" * 40)
        self.assertIsNone(result.branch)

    def test_ref_with_branch_name_fills_empty_branch_only(self) -> None:
        only_ref = extract_attribution(ToolAttribution(ref="ref"), {"ref": "main"})
        assert only_ref is not None
        self.assertEqual(only_ref.branch, "main")
        both = extract_attribution(
            ToolAttribution(branch="branch", ref="ref"), {"branch": "x", "ref": "main"}
        )
        assert both is not None
        self.assertEqual(both.branch, "x")

    def test_manifest_pattern_is_applied(self) -> None:
        mapping = ToolAttribution(
            repository="repositoryRef",
            patterns={"repositoryRef": "^[a-z0-9][a-z0-9-]{0,127}$"},
        )
        self.assertIsNone(extract_attribution(mapping, {"repositoryRef": "Hub_Bad"}))

    def test_fallback_pattern_rejects_spaces_and_non_strings(self) -> None:
        mapping = ToolAttribution(branch="branch")
        self.assertIsNone(extract_attribution(mapping, {"branch": "bad branch"}))
        self.assertIsNone(extract_attribution(mapping, {"branch": 5}))

    def test_pull_request_must_be_positive_int_not_bool(self) -> None:
        mapping = ToolAttribution(pull_request="number")
        for value in (True, 0, "12"):
            with self.subTest(value=value):
                self.assertIsNone(extract_attribution(mapping, {"number": value}))

    def test_pull_request_above_int32_is_dropped(self) -> None:
        mapping = ToolAttribution(repository="repositoryRef", pull_request="number")
        for value in (2**31, 2**63):
            with self.subTest(value=value):
                result = extract_attribution(mapping, {"repositoryRef": "hub", "number": value})
                assert result is not None
                self.assertIsNone(result.pull_request)
        largest = extract_attribution(mapping, {"number": 2_147_483_647})
        assert largest is not None
        self.assertEqual(largest.pull_request, 2_147_483_647)

    def test_invalid_manifest_pattern_yields_null_not_exception(self) -> None:
        mapping = ToolAttribution(repository="repositoryRef", patterns={"repositoryRef": "("})
        self.assertIsNone(extract_attribution(mapping, {"repositoryRef": "hub"}))

    def test_spec_without_attribution_returns_none(self) -> None:
        self.assertIsNone(tool_attribution_from_spec({"inputSchema": {}}))

    def test_spec_copies_input_patterns(self) -> None:
        document = json.loads(
            (ROOT / "catalog" / "tools" / "gitea-branch-create.yaml").read_text(encoding="utf-8")
        )
        spec = {
            **document["spec"],
            "attribution": {"repository": "repositoryRef", "branch": "branch"},
        }
        mapping = tool_attribution_from_spec(spec)
        assert mapping is not None
        self.assertEqual(mapping.repository, "repositoryRef")
        self.assertEqual(mapping.patterns["repositoryRef"], "^[a-z0-9][a-z0-9-]{0,127}$")

    def test_spec_maps_camel_case_pull_request(self) -> None:
        mapping = tool_attribution_from_spec(
            {"attribution": {"pullRequest": "number"}, "inputSchema": {"properties": {}}}
        )
        assert mapping is not None
        self.assertEqual(mapping.pull_request, "number")

    def test_repository_accepts_owner_and_name_next_to_the_ref_pattern(self) -> None:
        mapping = ToolAttribution(
            repository="repositoryRef", patterns={"repositoryRef": "^[a-z0-9][a-z0-9-]{0,127}$"}
        )
        for value in ("all-hub", "Jens/ITWorx_MCP_Hub", "acme/web.app"):
            with self.subTest(value=value):
                result = extract_attribution(mapping, {"repositoryRef": value})
                assert result is not None
                self.assertEqual(result.repository_ref, value)
        for value in ("Jens/../x", "a/b/c", "/hub", "Jens/", "Jens hub/x"):
            with self.subTest(value=value):
                self.assertIsNone(extract_attribution(mapping, {"repositoryRef": value}))

    def test_file_uri_yields_the_repository_segment(self) -> None:
        mapping = ToolAttribution(file_uri="fileUri", ref="ref")
        result = extract_attribution(
            mapping, {"fileUri": "itworx-git://gitea-all/all-hub/docs/a%20b.md", "ref": "dev"}
        )
        self.assertEqual(result, WorkAttribution(repository_ref="all-hub", branch="dev"))
        for value in (
            "https://gitea-all/all-hub/a.md",
            "itworx-git://gitea-all/all-hub",
            "itworx-git://gitea-all/..%2Fx/a.md",
            "itworx-git://gitea-all/all-hub/a.md?x=1",
            "itworx-git://gitea-all/Bad Name/a.md",
            42,
        ):
            with self.subTest(value=value):
                self.assertIsNone(extract_attribution(mapping, {"fileUri": value}))

    def test_spec_maps_file_uri(self) -> None:
        spec = {
            "inputSchema": {"properties": {"fileUri": {"type": "string"}}},
            "attribution": {"fileUri": "fileUri"},
        }
        mapping = tool_attribution_from_spec(spec)
        assert mapping is not None
        self.assertEqual(mapping.file_uri, "fileUri")
