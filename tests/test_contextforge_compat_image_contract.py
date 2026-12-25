# Shell fixture lines preserve exact mocked build arguments and OCI values.
# ruff: noqa: E501

from __future__ import annotations

import hashlib
import json
import os
import re
import shlex
import shutil
import subprocess
import tomllib
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
MANIFEST = ROOT / "infrastructure" / "images" / "contextforge" / "compat-image.env"
CONTRACT = ROOT / "infrastructure" / "images" / "contextforge" / "runtime-contract.json"
BUILDER = ROOT / "scripts" / "build_contextforge_compat_image.sh"
SECURITY_REQUIREMENTS = (
    ROOT / "infrastructure" / "images" / "contextforge" / "security-requirements.txt"
)

EXPECTED = {
    "CONTEXTFORGE_UPSTREAM_COMMIT": "1e58a0434a78bbdbe1e975abeb0bed1043ff14c1",
    "CONTEXTFORGE_ALEMBIC_HEAD": "12d4a0c7789c",
    "CONTEXTFORGE_MCP_SDK": "1.30.0",
    "CONTEXTFORGE_LOCAL_IMAGE": "itworx-mcp-hub/contextforge-schema:12d4a0c7789c",
}

EXPECTED_CONTRACT = {
    "schema": "itworx.contextforge-runtime-contract/v1",
    "sourceCommit": "1e58a0434a78bbdbe1e975abeb0bed1043ff14c1",
    "alembicHead": "12d4a0c7789c",
    "mcpSdk": "1.30.0",
    "requiredSymbol": "McpError",
    "productionEnvironment": {
        "GUNICORN_WORKERS": "1",
        "USE_STATEFUL_SESSIONS": "false",
        "MCPGATEWAY_SESSION_AFFINITY_ENABLED": "false",
        "JSON_RESPONSE_ENABLED": "true",
        "EMAIL_AUTH_ENABLED": "false",
        "MCP_SESSION_POOL_ENABLED": "false",
        "MCPGATEWAY_SKIP_MIGRATIONS": "true",
        "ITWORX_CONTEXTFORGE_CONTRACT_MODE": "strict",
    },
    "migrationPolicy": {
        "startupMigrations": "forbidden",
        "skipEnv": "MCPGATEWAY_SKIP_MIGRATIONS",
        "skipValue": "true",
    },
}


def _read_env(path: Path) -> dict[str, str]:
    values: dict[str, str] = {}
    for raw_line in path.read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        key, value = line.split("=", 1)
        values[key] = value.strip().strip('"')
    return values


def test_contextforge_compat_manifest_is_exact_and_immutable() -> None:
    assert MANIFEST.exists(), "The compatibility image manifest must be version controlled."
    assert _read_env(MANIFEST) == EXPECTED


def test_contextforge_runtime_contract_is_exact_and_fail_closed() -> None:
    assert CONTRACT.exists(), "The runtime compatibility contract must be version controlled."
    assert json.loads(CONTRACT.read_text(encoding="utf-8")) == EXPECTED_CONTRACT


def test_contextforge_compat_builder_guards_source_and_runtime() -> None:
    assert BUILDER.exists(), "The schema-compatible ContextForge image must be reproducible."
    script = BUILDER.read_text(encoding="utf-8")

    assert 'source "$MANIFEST"' in script
    assert 'CONTRACT="$ROOT/infrastructure/images/contextforge/runtime-contract.json"' in script
    assert 'ENTRYPOINT="$ROOT/infrastructure/images/contextforge/entrypoint.sh"' in script
    assert 'RUNTIME_VERIFIER="$ROOT/scripts/contextforge_runtime_contract.py"' in script
    assert "https://github.com/IBM/mcp-context-forge.git" in script
    assert 'git -C "$SRC" fetch --depth 1 origin "$CONTEXTFORGE_UPSTREAM_COMMIT"' in script
    assert 'git -C "$SRC" checkout --detach FETCH_HEAD' in script
    assert 'git -C "$SRC" rev-parse HEAD' in script
    assert 'REVISION_PREFIX="${CONTEXTFORGE_ALEMBIC_HEAD}_"' in script
    assert 'MCP_REQUIREMENT="mcp==${CONTEXTFORGE_MCP_SDK}"' in script
    assert "from mcp import McpError" in script
    assert "alembic -c mcpgateway/alembic.ini heads" in script
    assert "CONTEXTFORGE_ALEMBIC_HEAD" in script
    assert "contextforge-runtime-contract.json" in script
    assert "contextforge-entrypoint.sh" in script
    assert "contextforge-runtime-contract.py" in script
    for label in (
        "io.itworx.contextforge.contract-sha256",
        "io.itworx.contextforge.entrypoint-sha256",
        "io.itworx.contextforge.verifier-sha256",
        "io.itworx.contextforge.source-commit",
        "io.itworx.contextforge.alembic-head",
        "io.itworx.contextforge.mcp-sdk",
        "io.itworx.contextforge.security-requirements-sha256",
    ):
        assert label in script
    assert "docker image inspect -f" in script
    assert 'docker tag "$STAGED_IMAGE" "$CONTEXTFORGE_LOCAL_IMAGE"' in script


def test_generated_compat_layer_preserves_readable_public_inputs_and_runtime_user() -> None:
    git_bash = Path("C:/Program Files/Git/bin/bash.exe")
    shell = str(git_bash) if os.name == "nt" and git_bash.is_file() else shutil.which("bash")
    if shell is None:
        pytest.skip("the actual recipe emitter requires Bash")
    script = BUILDER.read_text(encoding="utf-8")
    start = script.index('{\n  echo "FROM $BASE_IMAGE"\n')
    end = script.index('} > "$LAYER"', start)
    # Execute only the real echo/printf emitter. No Git, Docker, network, secret
    # access or build RUN instruction executes in this host-side fixture.
    emitter = script[start:end] + "}\n"
    variables = {
        name: "fixture"
        for name in (
            "CONTRACT_SHA256",
            "ENTRYPOINT_SHA256",
            "VERIFIER_SHA256",
            "SECURITY_REQUIREMENTS_SHA256",
            "CONTEXTFORGE_UPSTREAM_COMMIT",
            "CONTEXTFORGE_ALEMBIC_HEAD",
            "CONTEXTFORGE_MCP_SDK",
            "APPOPS_SOURCE_REVISION",
            "APPOPS_SOURCE_TREE",
            "APPOPS_BUILD_ID",
            "SOURCE_DATE_EPOCH",
            "APPOPS_BUILD_DATE",
        )
    }
    result = subprocess.run(  # noqa: S603 - fixed tracked emitter, inert fixture values
        [shell, "-s"],
        input="set -eu\n" + emitter,
        text=True,
        env={
            "PATH": os.environ.get("PATH", ""),
            "SYSTEMROOT": os.environ.get("SYSTEMROOT", ""),
            **variables,
            "MODE": "controller-candidate",
            "BASE_USER": "10001:10001",
            "ROOT": ROOT.as_posix(),
            "BASE_IMAGE": "fixture-contextforge:exact",
        },
        capture_output=True,
        check=False,
        timeout=10,
    )
    assert result.returncode == 0, result.stderr
    lines = result.stdout.splitlines()
    copies = [shlex.split(line) for line in lines if line.startswith("COPY ")]
    assert {row[-2] for row in copies} == {
        "hub-runtime/run-single.sh",
        "hub-runtime/one_worker.py",
        "contextforge-runtime-contract.json",
        "contextforge-entrypoint.sh",
        "contextforge-runtime-contract.py",
        "contextforge-security-requirements.txt",
    }
    public_inputs = {"contextforge-runtime-contract.json", "contextforge-security-requirements.txt"}
    for row in copies:
        if row[-2] in public_inputs:
            assert "--chmod=0444" in row
    assert lines[-1] == "USER 10001:10001"
    assert (
        "RUN chmod 0555 /opt/itworx/contextforge-entrypoint.sh /opt/itworx/contextforge-runtime-contract.py"
        in lines
    )


def test_contextforge_security_wheels_match_the_reviewed_hub_lock() -> None:
    lock = tomllib.loads((ROOT / "uv.lock").read_text(encoding="utf-8"))
    packages = {package["name"]: package for package in lock["package"]}
    requirements = SECURITY_REQUIREMENTS.read_text(encoding="utf-8").splitlines()
    assert len(requirements) == 2
    names = set()
    for requirement in requirements:
        match = re.fullmatch(
            r"([A-Za-z0-9]+)==([0-9]+\.[0-9]+\.[0-9]+) --hash=sha256:([0-9a-f]{64})", requirement
        )
        assert match is not None, (
            "Security inputs must pin a wheel version and SHA-256 without extra flags."
        )
        name, version, digest = match.groups()
        normalized = name.lower()
        assert normalized not in names
        names.add(normalized)
        package = packages[normalized]
        assert version == package["version"]
        assert f"sha256:{digest}" in {wheel["hash"] for wheel in package["wheels"]}
    assert names == {"pyjwt", "urllib3"}


def test_missing_security_inputs_stop_builder_before_any_external_command(tmp_path: Path) -> None:
    if os.name == "nt":
        pytest.skip("The Linux builder executes in the required Linux validation job")
    scripts = tmp_path / "scripts"
    scripts.mkdir()
    builder = scripts / BUILDER.name
    builder.write_text(BUILDER.read_text(encoding="utf-8"), encoding="utf-8")
    inputs = tmp_path / "infrastructure" / "images" / "contextforge"
    inputs.mkdir(parents=True)
    for name in ("compat-image.env", "runtime-contract.json", "entrypoint.sh"):
        (inputs / name).write_text("fixture", encoding="utf-8")
    (scripts / "contextforge_runtime_contract.py").write_text("fixture", encoding="utf-8")
    bin_directory = tmp_path / "bin"
    bin_directory.mkdir()
    marker = tmp_path / "external-command-ran"
    for name in ("git", "docker"):
        executable = bin_directory / name
        executable.write_text(f"#!/bin/sh\ntouch '{marker}'\nexit 99\n", encoding="utf-8")
        executable.chmod(0o755)
    env = {**os.environ, "PATH": f"{bin_directory}:{os.environ['PATH']}"}
    completed = subprocess.run(  # noqa: S603
        [shutil.which("bash") or "/bin/bash", str(builder)],
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert completed.returncode == 66
    assert "security-requirements.txt" in completed.stderr
    assert not marker.exists()


def test_contextforge_compat_builder_has_valid_shell_syntax() -> None:
    if os.name == "nt":
        pytest.skip("WSL bash cannot read a Windows path for syntax validation")
    bash = shutil.which("bash")
    assert bash is not None
    completed = subprocess.run(  # noqa: S603
        [bash, "-n", str(BUILDER)],
        capture_output=True,
        text=True,
        check=False,
    )
    assert completed.returncode == 0, completed.stderr


def _candidate_builder_fixture(tmp_path: Path) -> tuple[Path, dict[str, str], Path, Path]:
    root = tmp_path / "hub"
    for relative in (
        "scripts/build_contextforge_compat_image.sh",
        "scripts/contextforge_candidate_recipe.py",
        "scripts/contextforge_lazy_providers.py",
        "scripts/contextforge_inventory_columns.py",
        "scripts/contextforge_install_runtime.py",
        "infrastructure/images/contextforge/runtime.layer",
        "services/native-runtime/one_worker.py",
        "services/native-runtime/run-single.sh",
        "scripts/contextforge_runtime_contract.py",
        "infrastructure/images/contextforge/compat-image.env",
        "infrastructure/images/contextforge/runtime-contract.json",
        "infrastructure/images/contextforge/entrypoint.sh",
        "infrastructure/images/contextforge/security-requirements.txt",
    ):
        target = root / relative
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(ROOT / relative, target)
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    log = tmp_path / "external-calls.log"
    layer_capture = tmp_path / "candidate-layer.Containerfile"
    git = bin_dir / "git"
    git.write_text(
        "#!/bin/sh\n"
        'echo "git $*" >> "$CALL_LOG"\n'
        'if [ "$1" = "-C" ]; then\n'
        '  src="$2"; action="$3"\n'
        '  if [ "$src" = "$SOURCE_ROOT" ]; then\n'
        '    case "$action:$4:$5" in\n'
        '      rev-parse:HEAD:) printf "%s\\n" "$GIT_HEAD" ;;\n'
        '      rev-parse:HEAD*:) printf "%s\\n" "$GIT_TREE" ;;\n'
        '      show:-s:--format=%ct) printf "%s\\n" "$GIT_EPOCH" ;;\n'
        '      show:-s:--format=%cI) printf "%s\\n" "$GIT_COMMIT_DATE" ;;\n'
        '      status:*:*) printf "%s" "${GIT_DIRTY:-}" ;;\n'
        "    esac\n"
        "    exit 0\n"
        "  fi\n"
        '  case "$action" in\n'
        '    fetch|checkout) mkdir -p "$src/mcpgateway/alembic/versions"; '
        '      printf "revision = \\"12d4a0c7789c\\"\\n" > '
        '"$src/mcpgateway/alembic/versions/12d4a0c7789c_fixture.py"; '
        '      printf "FROM python:3.12\\n" > "$src/Containerfile" ;;\n'
        '    rev-parse) printf "1e58a0434a78bbdbe1e975abeb0bed1043ff14c1\\n" ;;\n'
        "  esac\n"
        "fi\n"
        "exit 0\n",
        encoding="utf-8",
    )
    git.chmod(0o755)
    real_python = shutil.which("python3")
    assert real_python is not None
    python3 = bin_dir / "python3"
    python3.write_text(
        "#!/bin/sh\n"
        'case "$1" in\n'
        "  */contextforge_candidate_recipe.py)\n"
        '    case "$2" in\n'
        '      prepare) printf "candidate recipe\\n" > "$4/Containerfile.itworx-candidate" ;;\n'
        "      build-args)\n"
        '        printf "%s\\n" \\\n'
        '          "UBI_BASE=gitea.example.com/jens/itworx-mcp-hub/contextforge-os-builder@sha256:e23a733abd28376eb3328676a3ab1e6d153122228110de0c881bb5f3c38a4483" \\\n'
        '          "NODEJS_IMAGE=registry.access.redhat.com/ubi10/nodejs-24@sha256:0f110e68682f4a49188ba4db786eb4f207b119420913fc76bb5ba9512ffbef06" \\\n'
        '          "UBI_MINIMAL=gitea.example.com/jens/itworx-mcp-hub/contextforge-os-runtime@sha256:9b23d8152f253b10e47ce077bb9c5f8c3c370f3e0d5533f8a4a0e986ff176236" \\\n'
        '          "WHEELS_REF=gitea.example.com/jens/itworx-mcp-hub/contextforge-os-runtime@sha256:9b23d8152f253b10e47ce077bb9c5f8c3c370f3e0d5533f8a4a0e986ff176236" \\\n'
        '          "PYTHON_VERSION=3.12" "ENABLE_RUST=false" "ENABLE_RUST_MCP_RMCP=false" "ENABLE_PROFILING=false" "ENABLE_FIPS=false" ;;\n'
        "    esac\n"
        "    exit 0 ;;\n"
        "esac\n"
        f'exec "{real_python}" "$@"\n',
        encoding="utf-8",
    )
    python3.chmod(0o755)
    docker = bin_dir / "docker"
    docker.write_text(
        "#!/bin/sh\n"
        'echo "docker $*" >> "$CALL_LOG"\n'
        'if [ "$1" = "image" ] && [ "$2" = "inspect" ]; then\n'
        '  if [ "$3" != "-f" ]; then\n'
        '    [ "${COLLISION_TAG:-}" = "$3" ] && exit 0\n'
        '    printf "Error response from daemon: No such image: %s\\n" "$3" >&2\n'
        "    exit 1\n"
        "  fi\n"
        '  case "$4" in\n'
        '    *Config.User*) printf "10001:10001\\n" ;;\n'
        '    *contract-sha256*) printf "%s\\n" "$CONTRACT_SHA" ;;\n'
        '    *entrypoint-sha256*) printf "%s\\n" "$ENTRYPOINT_SHA" ;;\n'
        '    *verifier-sha256*) printf "%s\\n" "$VERIFIER_SHA" ;;\n'
        '    *source-commit*) printf "1e58a0434a78bbdbe1e975abeb0bed1043ff14c1\\n" ;;\n'
        '    *alembic-head*) printf "12d4a0c7789c\\n" ;;\n'
        '    *mcp-sdk*) printf "1.30.0\\n" ;;\n'
        '    *security-requirements-sha256*) printf "%s\\n" "$SECURITY_SHA" ;;\n'
        '    *org.opencontainers.image.source-tree*) printf "%s\\n" "$APPOPS_SOURCE_TREE" ;;\n'
        '    *org.opencontainers.image.revision*) printf "%s\\n" "$APPOPS_SOURCE_REVISION" ;;\n'
        '    *org.opencontainers.image.version*) printf "%s\\n" "$APPOPS_BUILD_ID" ;;\n'
        '    *org.opencontainers.image.source-date-epoch*) printf "%s\\n" "$SOURCE_DATE_EPOCH" ;;\n'
        '    *org.opencontainers.image.created*) printf "%s\\n" "$APPOPS_BUILD_DATE" ;;\n'
        '    *org.opencontainers.image.source*) printf "%s\\n" "$OCI_SOURCE" ;;\n'
        "  esac\n"
        "  exit 0\n"
        "fi\n"
        'if [ "$1" = "build" ]; then\n'
        '  while [ "$#" -gt 0 ]; do\n'
        '    if [ "$1" = "-f" ]; then layer="$2"; shift 2; else shift; fi\n'
        "  done\n"
        '  case "$layer" in *Containerfile.compat) cp "$layer" "$LAYER_CAPTURE" ;; esac\n'
        "  exit 0\n"
        "fi\n"
        'if [ "$1" = "run" ]; then\n'
        '  case "$*" in\n'
        '    *"alembic -c mcpgateway/alembic.ini heads"*) printf "12d4a0c7789c (head)\\n" ;;\n'
        '    *"contextforge-runtime-contract.json"*) printf "%s\\n" "$CONTRACT_SHA" ;;\n'
        '    *"contextforge-entrypoint.sh"*) printf "%s\\n" "$ENTRYPOINT_SHA" ;;\n'
        '    *"contextforge-runtime-contract.py"*) printf "%s\\n" "$VERIFIER_SHA" ;;\n'
        '    *"contextforge-security-requirements.txt"*) printf "%s\\n" "$SECURITY_SHA" ;;\n'
        "  esac\n"
        "  exit 0\n"
        "fi\n"
        "exit 0\n",
        encoding="utf-8",
    )
    docker.chmod(0o755)
    contract_sha = hashlib.sha256(
        (root / "infrastructure/images/contextforge/runtime-contract.json").read_bytes()
    ).hexdigest()
    entrypoint_sha = hashlib.sha256(
        (root / "infrastructure/images/contextforge/entrypoint.sh").read_bytes()
    ).hexdigest()
    verifier_sha = hashlib.sha256(
        (root / "scripts/contextforge_runtime_contract.py").read_bytes()
    ).hexdigest()
    security_sha = hashlib.sha256(
        (root / "infrastructure/images/contextforge/security-requirements.txt").read_bytes()
    ).hexdigest()
    environment = {
        **os.environ,
        "PATH": f"{bin_dir}:{os.environ['PATH']}",
        "CALL_LOG": str(log),
        "LAYER_CAPTURE": str(layer_capture),
        "SOURCE_ROOT": str(root),
        "CONTRACT_SHA": contract_sha,
        "ENTRYPOINT_SHA": entrypoint_sha,
        "VERIFIER_SHA": verifier_sha,
        "SECURITY_SHA": security_sha,
        "OCI_SOURCE": "https://gitea.example.com/jens/itworx-mcp-hub",
        "GIT_HEAD": "a" * 40,
        "GIT_TREE": "b" * 40,
        "GIT_EPOCH": "1790964000",
        "GIT_COMMIT_DATE": "2026-09-30T00:00:00+00:00",
        "APPOPS_SOURCE_REPOSITORY": "jens/itworx_mcp_hub",
        "APPOPS_SOURCE_REVISION": "a" * 40,
        "APPOPS_SOURCE_TREE": "b" * 40,
        "APPOPS_BUILD_ID": "a" * 12,
        "APPOPS_BUILD_DATE": "2026-10-02T18:00:00.123Z",
        "SOURCE_DATE_EPOCH": "1790964000",
        "GITEA_REPOSITORY": "jens/itworx_mcp_hub",
        "GITEA_COMMIT_SHA": "a" * 40,
    }
    return root / "scripts/build_contextforge_compat_image.sh", environment, log, layer_capture


def test_candidate_mode_requires_frozen_metadata_before_git_or_docker(tmp_path: Path) -> None:
    if os.name == "nt":
        pytest.skip("The Linux builder executes in the required Linux validation job")
    builder, env, log, _layer = _candidate_builder_fixture(tmp_path)
    env.pop("APPOPS_SOURCE_TREE")
    completed = subprocess.run(  # noqa: S603
        [shutil.which("bash") or "/bin/bash", str(builder), "--release-candidate"],
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert completed.returncode != 0
    assert "APPOPS_SOURCE_TREE" in completed.stderr
    assert not log.exists() or log.read_text(encoding="utf-8") == ""


def test_candidate_mode_rejects_unreviewed_build_variants_before_git_or_docker(
    tmp_path: Path,
) -> None:
    if os.name == "nt":
        pytest.skip("The Linux builder executes in the required Linux validation job")
    builder, env, log, _layer = _candidate_builder_fixture(tmp_path)
    completed = subprocess.run(  # noqa: S603
        [
            shutil.which("bash") or "/bin/bash",
            str(builder),
            "--release-candidate",
            "--enable-fips",
        ],
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert completed.returncode == 64
    assert "supported mode" in completed.stderr
    assert not log.exists() or log.read_text(encoding="utf-8") == ""


def test_candidate_mode_rejects_invalid_calendar_date_before_git_or_docker(
    tmp_path: Path,
) -> None:
    if os.name == "nt":
        pytest.skip("The Linux builder executes in the required Linux validation job")
    builder, env, log, _layer = _candidate_builder_fixture(tmp_path)
    env["APPOPS_BUILD_DATE"] = "2026-02-30T18:00:00.123Z"
    completed = subprocess.run(  # noqa: S603
        [shutil.which("bash") or "/bin/bash", str(builder), "--release-candidate"],
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert completed.returncode != 0
    assert "valid UTC calendar timestamp" in completed.stderr
    assert not log.exists() or log.read_text(encoding="utf-8") == ""


@pytest.mark.parametrize("collision", ["final", "upstream", "staged"])
def test_candidate_mode_rejects_existing_revision_tags_after_source_validation_before_build(
    tmp_path: Path, collision: str
) -> None:
    if os.name == "nt":
        pytest.skip("The Linux builder executes in the required Linux validation job")
    builder, env, log, _layer = _candidate_builder_fixture(tmp_path)
    revision = env["APPOPS_SOURCE_REVISION"]
    suffix = {"final": "", "upstream": "-upstream", "staged": "-staged"}[collision]
    env["COLLISION_TAG"] = f"itworx-mcp-hub/contextforge-schema:{revision}{suffix}"
    completed = subprocess.run(  # noqa: S603
        [shutil.which("bash") or "/bin/bash", str(builder), "--release-candidate"],
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert completed.returncode != 0
    assert "already exists" in completed.stderr
    calls = log.read_text(encoding="utf-8").splitlines()
    assert any("docker image inspect" in call for call in calls)
    assert any(call.startswith("git ") for call in calls)
    assert not any("docker build" in call or "docker tag" in call for call in calls)


def test_candidate_mode_uses_only_revision_scoped_tags_and_frozen_oci_metadata(
    tmp_path: Path,
) -> None:
    if os.name == "nt":
        pytest.skip("The Linux builder executes in the required Linux validation job")
    builder, env, log, layer_capture = _candidate_builder_fixture(tmp_path)
    static = EXPECTED["CONTEXTFORGE_LOCAL_IMAGE"]
    revision = env["APPOPS_SOURCE_REVISION"]
    completed = subprocess.run(  # noqa: S603
        [shutil.which("bash") or "/bin/bash", str(builder), "--release-candidate"],
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert completed.returncode == 0, completed.stderr
    calls = log.read_text(encoding="utf-8").splitlines()
    tags = [call for call in calls if call.startswith("docker tag ")]
    assert tags == [
        f"docker tag itworx-mcp-hub/contextforge-schema:{revision}-staged "
        f"itworx-mcp-hub/contextforge-schema:{revision}"
    ]
    assert any(
        f"-t itworx-mcp-hub/contextforge-schema:{revision}-upstream " in call for call in calls
    )
    assert any(
        f"-t itworx-mcp-hub/contextforge-schema:{revision}-staged " in call for call in calls
    )
    candidate_build = next(
        call
        for call in calls
        if "docker build" in call and "Containerfile.itworx-candidate" in call
    )
    assert "--platform linux/amd64" in candidate_build
    assert (
        "UBI_BASE=gitea.example.com/jens/itworx-mcp-hub/contextforge-os-builder@"
        "sha256:e23a733abd28376eb3328676a3ab1e6d153122228110de0c881bb5f3c38a4483" in candidate_build
    )
    assert (
        "NODEJS_IMAGE=registry.access.redhat.com/ubi10/nodejs-24@sha256:0f110e686"
        in candidate_build
    )
    assert (
        "UBI_MINIMAL=gitea.example.com/jens/itworx-mcp-hub/contextforge-os-runtime@"
        "sha256:9b23d8152f253b10e47ce077bb9c5f8c3c370f3e0d5533f8a4a0e986ff176236" in candidate_build
    )
    assert (
        "WHEELS_REF=gitea.example.com/jens/itworx-mcp-hub/contextforge-os-runtime@"
        "sha256:9b23d8152f253b10e47ce077bb9c5f8c3c370f3e0d5533f8a4a0e986ff176236" in candidate_build
    )
    assert "ENABLE_RUST=false" in candidate_build
    assert "ENABLE_RUST_MCP_RMCP=false" in candidate_build
    assert "ENABLE_PROFILING=false" in candidate_build
    assert "ENABLE_FIPS=false" in candidate_build
    assert not any(static in call for call in calls)
    assert not any(call.startswith("docker rmi ") for call in calls)
    assert "NOT APPROVED OR DEPLOYED" in completed.stdout
    layer = layer_capture.read_text(encoding="utf-8")
    assert "-m pip" not in layer
    assert "import importlib.util" in layer
    assert "find_spec" in layer
    assert (
        'org.opencontainers.image.source="https://gitea.example.com/jens/itworx-mcp-hub"' in layer
    )
    assert f'org.opencontainers.image.revision="{revision}"' in layer
    assert f'org.opencontainers.image.source-tree="{env["APPOPS_SOURCE_TREE"]}"' in layer
    assert f'org.opencontainers.image.version="{env["APPOPS_BUILD_ID"]}"' in layer
    assert f'org.opencontainers.image.created="{env["APPOPS_BUILD_DATE"]}"' in layer
    assert f'org.opencontainers.image.source-date-epoch="{env["SOURCE_DATE_EPOCH"]}"' in layer


@pytest.mark.parametrize(
    "dirty", [" M scripts/contextforge_runtime_contract.py\n", "?? unexpected.py\n"]
)
def test_candidate_mode_rejects_a_dirty_source_checkout_before_fetch_or_build(
    tmp_path: Path,
    dirty: str,
) -> None:
    if os.name == "nt":
        pytest.skip("The Linux builder executes in the required Linux validation job")
    builder, env, log, _layer = _candidate_builder_fixture(tmp_path)
    env["GIT_DIRTY"] = dirty
    completed = subprocess.run(  # noqa: S603
        [shutil.which("bash") or "/bin/bash", str(builder), "--release-candidate"],
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert completed.returncode != 0
    assert "source checkout has changes" in completed.stderr
    calls = log.read_text(encoding="utf-8").splitlines()
    assert not any("git init" in call or "git fetch" in call for call in calls)
    assert not any(call.startswith("docker ") for call in calls)
    assert not any("docker build" in call or "docker tag" in call for call in calls)


def test_candidate_mode_rejects_source_tree_mismatch_before_fetch_or_build(
    tmp_path: Path,
) -> None:
    if os.name == "nt":
        pytest.skip("The Linux builder executes in the required Linux validation job")
    builder, env, log, _layer = _candidate_builder_fixture(tmp_path)
    env["APPOPS_SOURCE_TREE"] = "c" * 40
    completed = subprocess.run(  # noqa: S603
        [shutil.which("bash") or "/bin/bash", str(builder), "--release-candidate"],
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert completed.returncode != 0
    assert "source tree differs" in completed.stderr
    calls = log.read_text(encoding="utf-8").splitlines()
    assert any("rev-parse" in call for call in calls)
    assert not any("git init" in call or "git fetch" in call for call in calls)
    assert not any(call.startswith("docker ") for call in calls)
    assert not any("docker build" in call or "docker tag" in call for call in calls)


def test_candidate_mode_rejects_revision_mismatch_with_checked_out_head(
    tmp_path: Path,
) -> None:
    if os.name == "nt":
        pytest.skip("The Linux builder executes in the required Linux validation job")
    builder, env, log, _layer = _candidate_builder_fixture(tmp_path)
    env["APPOPS_SOURCE_REVISION"] = "c" * 40
    env["GITEA_COMMIT_SHA"] = "c" * 40
    env["APPOPS_BUILD_ID"] = "c" * 12
    completed = subprocess.run(  # noqa: S603
        [shutil.which("bash") or "/bin/bash", str(builder), "--release-candidate"],
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert completed.returncode != 0
    assert "checked-out Hub revision differs" in completed.stderr
    calls = log.read_text(encoding="utf-8").splitlines()
    assert any("rev-parse" in call for call in calls)
    assert not any("git init" in call or "git fetch" in call for call in calls)
    assert not any(call.startswith("docker ") for call in calls)
    assert not any("docker build" in call or "docker tag" in call for call in calls)
