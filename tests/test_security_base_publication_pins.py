import hashlib
import json
import subprocess
from pathlib import Path

import yaml

from scripts import build_mcp_hub_release_images as producer
from scripts import prepare_release_security_bases as preparation

ROOT = Path(__file__).resolve().parents[1]

# Go toolchain (2026-10-22), brotli-libs (2026-10-24), libcurl (2026-10-26),
# zlib/musl-utils (2026-11-06) and krb5-libs/libxslt (2026-11-15).
CHANGED_SINCE_PHASE_B = {
    "infrastructure/images/security-bases/postgres/Dockerfile",
    "infrastructure/images/security-bases/ingestion-clamd/Dockerfile",
    "infrastructure/images/security-bases/ingestion-clamd/verify-pcre2.sh",
}


def test_new_preparation_parents_remain_separate_from_live_publication_pins() -> None:
    receipt = json.loads((ROOT / "evidence/WP-400/SECURITY_BASE_PUBLICATION.json").read_text())
    for row in receipt["preparedImages"]:
        parent = preparation.PARENT_IMAGES[row["service"]]
        if row["service"] == "postgres":
            assert parent == (
                "docker.io/library/postgres:18.6-alpine3.24@sha256:"
                "77f585114c32fbca283dc835b0596f4e52b51b4c6662d7810b2f4084f60a1873"
            )
            assert parent != row["parentRef"]
        else:
            assert parent == row["parentRef"]
        assert parent != producer.EXTERNAL_IMAGES[row["service"]][0]
        recipe = (
            ROOT / "infrastructure/images/security-bases" / row["service"] / "Dockerfile"
        ).read_text()
        assert f"\nFROM {parent}\n" in "\n" + recipe


def test_historical_phase_b_publication_retains_its_original_provenance() -> None:
    receipt = json.loads((ROOT / "evidence/WP-400/SECURITY_BASE_PUBLICATION.json").read_text())
    assert receipt["schema"] == "itworx.security-base-preparation/v1"
    assert receipt["revision"] == "3237e4d8aec312d63d13b4e80664422a7520b5f9"
    assert receipt["runId"] == 23280 and receipt["runAttempt"] == 1
    assert receipt["candidateEmitted"] is False and receipt["reportCount"] == 5
    rows = receipt["preparedImages"]
    assert {row["service"] for row in rows} == {"postgres", "ingestion-clamd"}
    for row in rows:
        assert row["runtimeVerified"] is True and row["vulnerabilityAndSecretVerified"] is True
        assert row["archiveRef"] == row["imageRef"].split("@", 1)[0]
        assert row["archiveRef"] not in {"postgres:18.6", "clamav/clamav:1.4.6"}
        for path, identities in row["sourceInputs"].items():
            assert path in {
                "infrastructure/images/security-bases/postgres/Dockerfile",
                "evidence/WP-400/database-image-candidate-20261003/recipes/postgres/verify-gosu-metadata.sh",
                "infrastructure/images/security-bases/ingestion-clamd/Dockerfile",
                "infrastructure/images/security-bases/ingestion-clamd/verify-pcre2.sh",
            }
            if path in CHANGED_SINCE_PHASE_B:
                # Later reviewed recipes do not rewrite the historical publication receipt.
                current = (ROOT / path).read_bytes()
                assert hashlib.sha256(current).hexdigest() != identities["sourceSha256"]
                assert (
                    hashlib.sha256(current.replace(b"\r\n", b"\n")).hexdigest()
                    != identities["materializedSha256"]
                )
                continue
            # The other published recipes remain byte-identical in depth-one checkouts.
            blob = subprocess.check_output(["git", "show", "HEAD:" + path], cwd=ROOT)  # noqa: S603,S607 - fixed reviewed recipe blob paths
            assert hashlib.sha256(blob).hexdigest() == identities["sourceSha256"]
            assert (
                hashlib.sha256(blob.replace(b"\r\n", b"\n")).hexdigest()
                == identities["materializedSha256"]
            )


def test_current_pins_match_actual_controller_security_qualification() -> None:
    receipt = json.loads(
        (ROOT / "evidence/WP-400/CONTROLLER_SECURITY_BASE_PUBLICATION_20261106.json").read_text()
    )
    assert set(receipt) == {
        "buildId",
        "images",
        "producer",
        "receipt",
        "reportedBy",
        "revision",
        "scans",
        "sourceTree",
        "status",
    }
    revision = "6867c64eab39c770d31266ffd92f225bd313ce74"
    build_id = "7136d67e-80e0-42fb-a7d4-17214cec2186"
    assert receipt["revision"] == revision
    assert receipt["buildId"] == build_id
    assert receipt["status"] == "security_ready"
    assert receipt["sourceTree"] == "ac28a0f9c028a4314429c2f4772ad0e241a03ab2"
    assert receipt["receipt"] == {
        "schema": "itworx.mcp-hub-controller-security-receipt/v2",
        "fileSha256": "863028340ca718208b1c43198f2971c01a26b52a279a16efe1e4b7cb7065ae5f",
        "manifestSha256": "99d5b71f03fa6466ba16b7a6d77e2010d88225834f4b6a14e4cc725cb4956d16",
        "buildOutputSha256": "ffbeef3299c3fc59447c2017a9e2910bb6c1c301943f889c8d6e3ee35a402c44",
        "dockerTarSha256": "8bdbc8b29cc9d1039fb1e266abcdeab4d66790a3c1da7e65574fac9bb1322fbf",
        "resultSha256": "9aa0afa3b8d5b9e5fe413deddeb887d5edb1e2087b2f2e1c080ea068d117147d",
    }
    for scan in (receipt["scans"]["postgres"], receipt["scans"]["ingestion-clamd"]):
        assert scan["critical"] == 0 and scan["high"] == 0 and scan["secrets"] == 0
    assert {"CVE-2026-85091", "CVE-2026-107891"} <= set(receipt["scans"]["resolved"])
    delta = json.loads(
        (ROOT / "evidence/WP-400/SECURITY_BASE_ZLIB_MUSL_DELTA_20261106.json").read_text()
    )
    expected = {
        "postgres": (
            "d83c999b18a6ee328969b1c76aecea724dbfbde1718ecce6d5f1b8dd1d527fc2",
            "12a111d10a8ddc5392d1dc24a07b2ce4893f5d10317625d999fbd6023986ab25",
        ),
        "ingestion-clamd": (
            "c04bbc98f8e7d46ab1ee8257024470342c80638514a4a6167fd8bf6ee7cd9649",
            "f884cde39d707f64dd335f0108ac9e9378525cc10829ba8084d54b6c9b36e60c",
        ),
    }
    assert set(receipt["images"]) == set(expected)
    services = yaml.safe_load((ROOT / "infrastructure/compose/docker-compose.yml").read_text())[
        "services"
    ]
    for service, (digest, image_id) in expected.items():
        row = receipt["images"][service]
        assert set(row) == {"archiveRef", "imageId", "imageRef"}
        archive_ref = (
            f"gitea.example.com/jens/itworx-mcp-hub/{service}:"
            f"{revision}-controller-build-{build_id}"
        )
        image_ref = f"{archive_ref}@sha256:{digest}"
        assert row == {
            "archiveRef": archive_ref,
            "imageId": f"sha256:{image_id}",
            "imageRef": image_ref,
        }
        assert producer.EXTERNAL_IMAGES[service] == (image_ref, archive_ref)
        assert services[service]["image"] == image_ref
    # The published recipe bytes are exactly the closed delta's reviewed recipes.
    assert "pendingRecipes" not in delta
    assert delta["published"] is True and delta["composePinChanged"] is True
    assert set(delta["newRecipeSha256"]) == set(delta["oldRecipeSha256"])
    # A pending reviewed delta chains the published recipe to the new one.
    pending = json.loads(
        (ROOT / "evidence/WP-400/SECURITY_BASE_KRB5_LIBXSLT_DELTA_20261115.json").read_text()
    )
    assert pending["pendingRecipes"] == ["postgres"]
    assert pending["published"] is False and pending["composePinChanged"] is False
    assert set(pending["newRecipeSha256"]) == set(pending["oldRecipeSha256"])
    assert set(pending["newRecipeSha256"]) <= set(delta["newRecipeSha256"])
    successor = json.loads(
        (ROOT / "evidence/WP-400/20261126-operator-release/postgres-security-base.json").read_text()
    )
    assert successor["published"] is False and successor["composePinChanged"] is False
    assert set(successor["newRecipeSha256"]) == set(successor["oldRecipeSha256"])
    assert set(successor["newRecipeSha256"]) <= set(pending["newRecipeSha256"])
    for recipe_path, new_sha in delta["newRecipeSha256"].items():
        current = subprocess.check_output(["git", "show", "HEAD:" + recipe_path], cwd=ROOT)  # noqa: S603,S607 - fixed reviewed recipe blob paths
        for change in (pending, successor):
            if recipe_path in change["newRecipeSha256"]:
                assert change["oldRecipeSha256"][recipe_path] == new_sha
                new_sha = change["newRecipeSha256"][recipe_path]
        assert hashlib.sha256(current).hexdigest() == new_sha
    assert delta["qualifiedBuild"] == {
        "revision": revision,
        "buildId": build_id,
        "evidence": "evidence/WP-400/CONTROLLER_SECURITY_BASE_PUBLICATION_20261106.json",
    }
    # Closed recipe deltas stay historical; only the latest names the current pins.
    brotli = json.loads(
        (ROOT / "evidence/WP-400/SECURITY_BASE_BROTLI_DELTA_20261024.json").read_text()
    )
    assert "pendingRecipes" not in brotli
    assert brotli["published"] is True and brotli["composePinChanged"] is True
    assert brotli["qualifiedBuild"]["buildId"] == "ec7baf0a-a7ca-4369-9bbd-edd9f66789d7"
    libcurl = json.loads(
        (ROOT / "evidence/WP-400/SECURITY_BASE_LIBCURL_DELTA_20261026.json").read_text()
    )
    assert "pendingRecipes" not in libcurl
    assert libcurl["published"] is True and libcurl["composePinChanged"] is True
    assert libcurl["qualifiedBuild"] == {
        "revision": "1889af8f29e775d58d885b744bfd7b6a6cc19282",
        "buildId": "0ef4469f-32d9-4769-82c4-6ef752573826",
        "evidence": "evidence/WP-400/CONTROLLER_SECURITY_BASE_PUBLICATION_20261026.json",
    }
    assert libcurl["supersededPins"]["buildId"] == brotli["qualifiedBuild"]["buildId"]
    assert delta["supersededPins"]["buildId"] == libcurl["qualifiedBuild"]["buildId"]
    integration = yaml.safe_load(
        (ROOT / "infrastructure/compose/docker-compose.wp050-integration.yml").read_text()
    )
    assert integration["services"]["postgres"]["image"] == producer.EXTERNAL_IMAGES["postgres"][0]
