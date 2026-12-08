"""WP-310 base-image remediation and live-tool contract regression tests."""

from __future__ import annotations

import json
from pathlib import Path
from uuid import UUID

from jsonschema import Draft202012Validator

from connectors.gitea import GiteaConnector
from connectors.unraid import FakeBrokerClient, RegisteredContainer, UnraidConnector
from packages.connector_kit import ConnectorContext, GiteaRepositoryRegistry, RegisteredRepository
from services.runtime.control_api import _project_connector_output

ROOT = Path(__file__).resolve().parents[1]
PROJECT_ID = UUID("11111111-1111-1111-1111-111111111111")


class _RepositoryMetadataClient:
    @staticmethod
    def repository(repository: RegisteredRepository) -> dict[str, object]:
        return {
            "name": repository.name,
            "owner": {"login": repository.owner},
            "private": repository.private,
            "default_branch": "main",
            "empty": False,
        }


def _context() -> ConnectorContext:
    return ConnectorContext(
        workspace_id=UUID("22222222-2222-2222-2222-222222222222"),
        project_id=PROJECT_ID,
        project_slug="ludarium",
        environment="prod",
    )


def _output_schema(name: str) -> dict:
    document = json.loads((ROOT / "catalog" / "tools" / name).read_text(encoding="utf-8"))
    return document["spec"]["outputSchema"]


def test_all_python_runtime_images_apply_the_exact_security_layer() -> None:
    installer = (ROOT / "infrastructure" / "images" / "install-base-security-updates.sh").read_text(
        encoding="utf-8"
    )
    assert "3.24.2" in installer
    assert "apt-get" not in installer
    assert "apt-get upgrade" not in installer
    assert "apt-get dist-upgrade" not in installer
    for dockerfile in (
        ROOT / "infrastructure" / "images" / "python-service" / "Dockerfile",
        ROOT / "infrastructure" / "images" / "docker-read-broker" / "Dockerfile",
        ROOT / "infrastructure" / "images" / "observability" / "Dockerfile",
    ):
        content = dockerfile.read_text(encoding="utf-8")
        assert (
            "FROM python:3.13.16-alpine3.24@sha256:"
            "2d9aefe2fef018a7eb2c13064c89c71929800fd2e5dccdbf52ea5da5bb8d929a"
        ) in content
        assert "COPY infrastructure/images/install-base-security-updates.sh" in content
        assert "RUN sh /tmp/install-base-security-updates.sh" in content
        assert "RUN sh /tmp/remove-runtime-installers.sh" in content
        assert "USER 1000" in content
        # CVE-2026-85091 and CVE-2026-107891: the fixed zlib and musl-utils are
        # installed as root and verified.
        floor = "apk add --no-cache --upgrade 'zlib>=1.3.2-r1' 'musl-utils>=1.2.6-r3'"
        assert floor in content
        assert content.index(floor) < content.index("\nUSER ")
        assert "apk info --exists 'zlib>=1.3.2-r1'" in content
        assert "apk info --exists 'musl-utils>=1.2.6-r3'" in content


def test_base_security_layer_pins_and_verifies_staging_fixed_versions() -> None:
    installer = (ROOT / "infrastructure" / "images" / "install-base-security-updates.sh").read_text(
        encoding="utf-8"
    )
    for package, version in {
        "libssl3": "3.5.9-r0",
        "libcrypto3": "3.5.9-r0",
        "libuuid": "2.42.3-r1",
        "libncursesw": "6.6_p20260516-r0",
        "sqlite-libs": "3.53.4-r0",
        "musl": "1.2.6-r2",
    }.items():
        assert f'assert_package_version "{package}" "{version}"' in installer
    assert "apk add" not in installer
    assert "apk upgrade" not in installer
    cleanup = (ROOT / "infrastructure/images/remove-runtime-installers.sh").read_text()
    assert "uninstall --yes uv pip" in cleanup
    assert "rm -rf /usr/local/lib/python3.13/ensurepip" in cleanup
    assert "find_spec" in cleanup
    assert "/lib/apk/db" not in cleanup


def test_gitea_list_envelope_projects_to_the_registered_contract() -> None:
    registry = GiteaRepositoryRegistry(
        (
            RegisteredRepository(
                repository_ref="ludarium",
                project_id=PROJECT_ID,
                owner="jens",
                name="Ludarium",
                source_uri="itworx-git://ludarium/ludarium",
                private=True,
            ),
        )
    )
    connector = GiteaConnector(_RepositoryMetadataClient(), registry)  # type: ignore[arg-type]
    schema = _output_schema("gitea-repository-list.yaml")

    projected, warnings = _project_connector_output(connector.repository_list(_context()), schema)

    assert list(Draft202012Validator(schema).iter_errors(projected)) == []
    assert projected["items"][0]["defaultBranch"] == "main"
    assert "sourceUri" not in projected["items"][0]
    assert projected["generatedAt"]
    assert warnings == []


def test_unraid_host_envelope_projects_to_the_registered_contract() -> None:
    connector = UnraidConnector(
        FakeBrokerClient(), (RegisteredContainer("ludarium-web", PROJECT_ID, "prod"),)
    )
    schema = _output_schema("unraid-host-status.yaml")

    projected, warnings = _project_connector_output(connector.host_status(_context()), schema)

    assert list(Draft202012Validator(schema).iter_errors(projected)) == []
    assert projected["hostRef"] == "unraid"
    assert projected["generatedAt"]
    assert warnings == []


def test_catalog_marks_only_live_registered_connector_bindings_verified() -> None:
    expected = {
        "devrunbook": set(),
        "forgeflow": set(),
        "geointel": set(),
        "ludarium": {"knowledge-default", "gitea-default", "unraid-default"},
        "vacatureradar": {"knowledge-default", "gitea-default", "unraid-default"},
        "mobilityops": {"mobilityops-default"},
    }
    for slug, verified in expected.items():
        document = json.loads(
            (ROOT / "catalog" / "projects" / f"{slug}.yaml").read_text(encoding="utf-8")
        )
        actual = {
            binding["ref"]
            for binding in document["spec"]["connectorBindings"]
            if binding.get("verification") == "verified"
        }
        assert actual == verified
