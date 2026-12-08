from __future__ import annotations

import fnmatch
import json
import os
import shutil
import subprocess
import unittest
from pathlib import Path

import yaml

from packages.hub_policy import Decision, InvocationContext, PolicyEngine, PolicyRule

ROOT = Path(__file__).resolve().parents[1]
TOOLS = {
    "search_knowledge",
    "get_knowledge_context",
    "analyze_knowledge_files",
    "extract_knowledge_files",
    "get_workspace_roots",
    "get_workspace_children",
    "get_workspace_page",
    "create_text_source_proposal",
    "submit_ingestion_proposal",
    "get_ingestion_status",
}


class IngestionCatalogComposeTests(unittest.TestCase):
    def test_review_policy_accepts_advertised_source_and_publication_maxima(self) -> None:
        policy = json.loads(
            (ROOT / "catalog/policies/043-knowledge-intake-review-only.yaml").read_text(
                encoding="utf-8"
            )
        )
        text_tool = json.loads(
            (ROOT / "catalog/tools/ingestion-text-proposal.yaml").read_text(encoding="utf-8")
        )["spec"]
        properties = text_tool["inputSchema"]["properties"]
        args = {
            "source_text": "x" * properties["source_text"]["maxLength"],
            "source_file_name": "guide.md",
            "source_complete": True,
            "source_uri": "itworx-git://school/courses/guide.md",
            "source_ref": "main",
            "source_commit": "a" * 40,
            "source_sha": "b" * 40,
            "manifest": "m" * properties["manifest"]["maxLength"],
            "publication": {
                "title": "Course",
                "markdown": "🙂" * properties["publication"]["properties"]["markdown"]["maxLength"],
                "document_type": "Course",
                "document_status": "Draft",
                "mutation_kind": "CreatePage",
                "parent_page_id": None,
            },
        }
        rule = PolicyRule.from_document(policy)
        engine = PolicyEngine([rule])
        base = dict(
            workspace="itworx",
            project="knowledge-hub",
            environment="prod",
            environment_classification="production",
            principal="trusted-client",
            client_enabled=True,
            binding_present=True,
            connector="ingestion",
            tool="knowledge.ingestion.text_proposal",
            risk_class="R2",
        )
        self.assertEqual(
            engine.evaluate(InvocationContext(**base, arguments=args)).decision,
            Decision.ALLOW_IF_CONDITIONS,
        )
        oversized = {"payload": "x" * (policy["spec"]["conditions"]["maxArgumentBytes"] + 1)}
        self.assertEqual(
            engine.evaluate(InvocationContext(**base, arguments=oversized)).decision, Decision.DENY
        )
        read_rule = PolicyRule(
            slug="read-only-fixture",
            project="knowledge-hub",
            priority=42,
            description="Read policy fixture",
            match={"toolPatterns": ["knowledge.ingestion.extract"]},
            decision=Decision.ALLOW,
        )
        read_context = InvocationContext(
            **{
                **base,
                "tool": "knowledge.ingestion.extract",
                "risk_class": "R1",
                "arguments": oversized,
            }
        )
        self.assertEqual(
            PolicyEngine([rule, read_rule]).evaluate(read_context).decision, Decision.ALLOW
        )

    def test_connector_tmpfs_is_writable_by_non_root_intake_user(self) -> None:
        compose = yaml.safe_load(
            (ROOT / "infrastructure/compose/docker-compose.yml").read_text(encoding="utf-8")
        )
        tmpfs = compose["services"]["connector-ingestion"]["tmpfs"]
        options = next(
            item
            for item in tmpfs
            if item.startswith("/tmp:")  # noqa: S108 - inspect mount policy.
        ).split(":", 1)[1]
        parsed_options = dict(option.split("=", 1) for option in options.split(","))

        self.assertEqual(parsed_options["size"], "128m")
        self.assertEqual(parsed_options["mode"], "1777")

    def test_project_allowlist_resolves_every_published_ingestion_tool(self) -> None:
        project = json.loads(
            (ROOT / "catalog/projects/knowledge-hub.yaml").read_text(encoding="utf-8")
        )
        patterns = project["spec"]["virtualServers"][0]["toolAllowPatterns"]
        resolved = {
            tool
            for tool in TOOLS
            if any(fnmatch.fnmatchcase(tool, pattern) for pattern in patterns)
        }

        self.assertEqual(resolved, TOOLS)

    def test_exact_review_only_catalog_and_openai_file_schema(self) -> None:
        manifests = [
            json.loads(path.read_text(encoding="utf-8"))
            for path in (ROOT / "catalog/tools").glob("ingestion-*.yaml")
        ]
        self.assertEqual({doc["spec"]["connectorToolName"] for doc in manifests}, TOOLS)
        self.assertFalse(any("publish" in doc["spec"]["canonicalName"] for doc in manifests))
        file_manifests = [
            doc
            for doc in manifests
            if doc["spec"]["connectorToolName"]
            in {"analyze_knowledge_files", "extract_knowledge_files"}
        ]
        self.assertEqual(len(file_manifests), 2)
        for manifest in file_manifests:
            file_schema = manifest["spec"]["inputSchema"]["properties"]["files"]["items"]
            self.assertEqual(
                set(file_schema["properties"]),
                {"download_url", "file_id", "mime_type", "file_name"},
            )
            self.assertEqual(set(file_schema["required"]), {"download_url", "file_id"})
            self.assertFalse(file_schema["additionalProperties"])
            self.assertEqual(file_schema["properties"]["file_id"]["minLength"], 1)
            self.assertEqual(file_schema["properties"]["file_id"]["maxLength"], 128)
            self.assertIn(
                "Opaque attachment reference",
                file_schema["properties"]["file_id"]["description"],
            )
        extraction = next(
            doc["spec"]
            for doc in manifests
            if doc["spec"]["connectorToolName"] == "extract_knowledge_files"
        )
        self.assertTrue(extraction["readOnly"])
        text_proposal = next(
            doc["spec"]
            for doc in manifests
            if doc["spec"]["connectorToolName"] == "create_text_source_proposal"
        )
        self.assertFalse(text_proposal["readOnly"])
        self.assertIn("source_uri", text_proposal["inputSchema"]["properties"])

    def test_compose_isolated_and_opt_in(self) -> None:
        docker = shutil.which("docker")
        if docker is None:
            self.skipTest("Docker CLI unavailable")
        result = subprocess.run(  # noqa: S603 - fixed local Docker CLI and arguments.
            [
                docker,
                "compose",
                "-f",
                "infrastructure/compose/docker-compose.yml",
                "--profile",
                "knowledge-intake",
                "config",
                "--format",
                "json",
            ],
            cwd=ROOT,
            env={
                **os.environ,
                "SECRETS_DIR": str(ROOT / "tests/fixtures"),
                "DEMO_TOKEN_REVOCATIONS_DIR_HOST": str(ROOT / "tests/fixtures"),
                "INSPECTOR_BIND_IP": "127.0.0.1",
            },
            capture_output=True,
            text=True,
            check=True,
        )
        services = json.loads(result.stdout)["services"]
        intake = services["connector-ingestion"]
        scanner = services["ingestion-clamd"]
        dataplane = services["dataplane-router"]
        self.assertEqual(intake["profiles"], ["knowledge-intake"])
        self.assertEqual(intake["environment"]["KNOWLEDGE_HUB_WORKSPACE_READ_ENABLED"], "false")
        self.assertEqual(scanner["profiles"], ["knowledge-intake"])
        self.assertTrue(intake["read_only"])
        self.assertEqual(intake["cap_drop"], ["ALL"])
        self.assertEqual(scanner["cap_drop"], ["ALL"])
        self.assertEqual(
            set(scanner["cap_add"]), {"CHOWN", "DAC_OVERRIDE", "FOWNER", "SETUID", "SETGID"}
        )
        self.assertNotIn("hub-data", intake["networks"])
        self.assertNotIn("ports", intake)
        self.assertNotIn("ports", scanner)
        self.assertEqual(
            {item["source"] for item in intake.get("secrets", [])},
            {"knowledge_hub_ingestion_identity_key", "knowledge_hub_ingestion_token"},
        )
        self.assertNotIn(
            "connector_identity_signing_key",
            {item["source"] for item in intake["secrets"]},
        )
        self.assertNotIn(
            "knowledge_hub_ingestion_identity_key",
            {item["source"] for item in dataplane["secrets"]},
        )

    def test_final_production_overlay_pins_image_and_adds_only_intake_identity(self) -> None:
        docker = shutil.which("docker")
        if docker is None:
            self.skipTest("Docker CLI unavailable")
        compose_root = "infrastructure/compose/"
        digest = "registry.example.test/hub/ingestion@sha256:" + "a" * 64
        result = subprocess.run(  # noqa: S603 - fixed Docker CLI and arguments.
            [
                docker,
                "compose",
                "-f",
                compose_root + "docker-compose.yml",
                "-f",
                compose_root + "docker-compose.prod.yml",
                "-f",
                compose_root + "docker-compose.autodeploy.yml",
                "-f",
                compose_root + "docker-compose.ingestion.prod.yml",
                "--env-file",
                "tests/fixtures/wp200-compose-config.env",
                "--profile",
                "knowledge-intake",
                "config",
                "--format",
                "json",
            ],
            cwd=ROOT,
            env={
                **os.environ,
                "SECRETS_DIR": str(ROOT / "tests/fixtures"),
                "CONNECTOR_INGESTION_IMAGE": digest,
                "GITEA_COMMIT_SHA": "a" * 40,
                "APPOPS_SOURCE_TREE": "b" * 40,
                "APPOPS_BUILD_ID": "a" * 12,
                "SOURCE_DATE_EPOCH": "1790888863",
            },
            capture_output=True,
            text=True,
            check=True,
        )
        services = json.loads(result.stdout)["services"]
        self.assertEqual(services["connector-ingestion"]["image"], digest)
        self.assertNotIn("build", services["connector-ingestion"])
        router_secrets = {item["source"] for item in services["dataplane-router"]["secrets"]}
        self.assertIn("knowledge_hub_ingestion_identity_key", router_secrets)
        self.assertIn("connector_identity_signing_key", router_secrets)


if __name__ == "__main__":
    unittest.main()
