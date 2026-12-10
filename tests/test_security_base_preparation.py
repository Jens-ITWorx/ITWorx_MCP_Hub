import ast
import copy
import io
import json
import os
import shlex
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

from scripts import build_mcp_hub_release_images as producer
from scripts import prepare_release_security_bases as preparation

ROOT = Path(__file__).resolve().parents[1]
# Each fixture starts a new Git Bash process on Windows. The assertions cover
# the shell result and filesystem changes, independent of process startup time.
SHELL_FIXTURE_TIMEOUT_SECONDS = 90 if sys.platform == "win32" else 10


def test_go_toolchain_asset_matches_recorded_official_archive() -> None:
    """URL, sha256 and size must move together; a partial bump fails the download."""
    delta = json.loads(
        (ROOT / "evidence/WP-400/SECURITY_BASE_GO_TOOLCHAIN_DELTA_20261022.json").read_text()
    )
    official = delta["toolchain"]["to"]
    url, name, sha256, size = preparation.ASSETS["go"]
    assert name == "go-toolchain.tar.gz"
    assert url == official["url"] and url.endswith("/" + official["archive"])
    assert sha256 == official["sha256"]
    assert size == official["size"]
    dockerfile = (ROOT / "infrastructure/images/security-bases/postgres/Dockerfile").read_text()
    assert f"go version {official['version']} linux/amd64" in dockerfile
    assert sha256 in dockerfile


@pytest.mark.parametrize(
    "condition",
    [
        "valid",
        "foreign-group",
        "ping-members",
        "destination-group",
        "reserved-primary",
        "existing-uid",
        "orphan-group-files",
        "find-failure",
        "wrong-postgres-id",
        "duplicate-ping",
    ],
)
def test_actual_postgres_ownership_block_preserves_foreign_state_and_remaps_only_verified_group(
    tmp_path: Path, condition: str
) -> None:
    """Run the actual ownership block against fixture passwd/group files.

    The id/find/chown ports represent image metadata; sed/awk/grep and all shell
    guards execute for real. No host identity or ownership is changed. Native
    pinned-parent qualification remains a separate release gate.
    """
    if os.name == "nt":
        candidate = Path("C:/Program Files/Git/bin/bash.exe")
        shell = str(candidate) if candidate.is_file() else None
    else:
        shell = shutil.which("sh")
    if shell is None:
        pytest.skip("requires an explicitly installed native shell")
    recipe = (
        Path(__file__).resolve().parents[1] / preparation.RECIPE_ROOT / "postgres" / "Dockerfile"
    ).read_text()
    final_stage = recipe.rsplit("\nFROM ", 1)[1]
    script = final_stage.split("\nRUN ", 1)[1].split("\nLABEL ", 1)[0].replace("\\\n", "")
    image = tmp_path / "fixture image"
    image.mkdir()
    passwd, group = image / "passwd", image / "group"
    data, run = image / "data", image / "run"
    data.mkdir()
    run.mkdir()
    chown_log = image / "chown.log"
    users = "root:x:0:0:root:/root:/bin/sh\npostgres:x:70:70:postgres:/data:/bin/sh\n"
    groups = "root:x:0:\nping:x:999:\npostgres:x:70:postgres\n"
    if condition == "foreign-group":
        groups = groups.replace("ping:x:999:", "foreign:x:999:")
    elif condition == "ping-members":
        groups = groups.replace("ping:x:999:", "ping:x:999:foreign")
    elif condition == "destination-group":
        groups += "foreign:x:998:\n"
    elif condition == "reserved-primary":
        users += "foreign:x:123:998:foreign:/foreign:/bin/false\n"
    elif condition == "existing-uid":
        users += "foreign:x:999:123:foreign:/foreign:/bin/false\n"
    elif condition == "wrong-postgres-id":
        users = users.replace("postgres:x:70:70:", "postgres:x:71:70:")
    elif condition == "duplicate-ping":
        groups += "ping:x:999:\n"
    passwd.write_text(users, encoding="utf-8", newline="")
    group.write_text(groups, encoding="utf-8", newline="")
    for original, destination in (
        ("/etc/passwd", passwd),
        ("/etc/group", group),
        ("/var/lib/postgresql", data),
        ("/var/run/postgresql", run),
    ):
        script = script.replace(original, shlex.quote(destination.as_posix()))
    fixture = """
id() {
    case "$1:$2" in
      '-u:postgres') awk -F: '$1 == "postgres" {print $3}' "$FIX_PASSWD";;
      '-g:postgres') awk -F: '$1 == "postgres" {print $4}' "$FIX_PASSWD";;
      *) return 90;;
    esac
}
find() {
    if [ "$#" -ne 10 ] || [ "$2" != '-xdev' ] ||
       [ "$4" != '-group' ] || [ "$5" != '998' ] ||
       [ "$6" != '-o' ] || [ "$7" != '-group' ] || [ "$8" != '999' ]; then
        return 91
    fi
    if [ "$1" != '/' ] && [ "$1" != "$FIX_DATA" ]; then return 91; fi
    if [ "$CONDITION" = 'find-failure' ]; then return 92; fi
    if [ "$CONDITION" = 'orphan-group-files' ]; then printf '%s\n' '/fixture/orphan'; fi
}
chown() {
    if [ "$#" -ne 4 ] || [ "$1" != '-R' ] || [ "$2" != '999:999' ] ||
       [ "$3" != "$FIX_DATA" ] || [ "$4" != "$FIX_RUN" ]; then return 93; fi
    printf '%s\n' "$@" > "$CHOWN_LOG"
}
"""
    environment = {
        "PATH": str(Path(shell).parent),
        "HOME": str(tmp_path),
        "FIX_PASSWD": passwd.as_posix(),
        "FIX_DATA": data.as_posix(),
        "FIX_RUN": run.as_posix(),
        "CHOWN_LOG": chown_log.as_posix(),
        "CONDITION": condition,
    }
    if os.name == "nt":
        environment["SYSTEMROOT"] = os.environ["SYSTEMROOT"]
    result = subprocess.run(  # noqa: S603 - fixed reviewed image block and isolated fixture ports
        [shell, "-ec", fixture + script],
        cwd=image,
        env=environment,
        capture_output=True,
        text=True,
        timeout=SHELL_FIXTURE_TIMEOUT_SECONDS,
    )
    assert (result.returncode == 0) is (condition == "valid")
    assert result.stdout == ""
    if condition == "valid":
        assert passwd.read_text() == users.replace("postgres:x:70:70:", "postgres:x:999:999:")
        assert group.read_text() == groups.replace("ping:x:999:", "ping:x:998:").replace(
            "postgres:x:70:", "postgres:x:999:"
        )
        assert chown_log.read_text().splitlines() == [
            "-R",
            "999:999",
            data.as_posix(),
            run.as_posix(),
        ]
    else:
        assert passwd.read_text() == users
        assert group.read_text() == groups
        assert not chown_log.exists()


@pytest.mark.parametrize("kind", ["postgres-id", "go-version", "alpine-version", "runtime-probe"])
@pytest.mark.parametrize("literal_escaped_quotes", [False, True])
def test_actual_recipe_and_runtime_shell_quote_semantics(
    tmp_path: Path, kind: str, literal_escaped_quotes: bool
) -> None:
    """Execute actual source conditions; JSON display escapes are not build bytes.

    Only command-result ports are fixtures. No Docker, download, user/group edit,
    production filesystem, or parent environment is available to this shell.
    """
    root = Path(__file__).resolve().parents[1]
    if os.name == "nt":
        candidate = Path("C:/Program Files/Git/bin/bash.exe")
        shell = str(candidate) if candidate.is_file() else None
    else:
        shell = shutil.which("sh")
    if shell is None:
        pytest.skip("requires an explicitly installed native shell")
    if kind == "runtime-probe":
        syntax = ast.parse((root / "scripts/prepare_release_security_bases.py").read_text())
        candidates = [
            node.value
            for node in ast.walk(syntax)
            if isinstance(node, ast.Constant)
            and isinstance(node.value, str)
            and "gosu --version" in node.value
        ]
        assert len(candidates) == 1
        script = candidates[0]
        fixture = (
            'gosu() { case "$*" in '
            "'--version') printf '%s\\n' '1.19 (go1.26.10 on linux/amd64; gc)';; "
            "'postgres id -u') printf '%s\\n' '999';; *) return 90;; esac; }; "
            "postgres() { printf '%s\\n' 'postgres (PostgreSQL) 18.6'; }; "
            "apk() { case \"$*\" in 'info --exists brotli-libs=1.2.1-r0'|"
            "'info --exists libcurl=8.23.0-r0'|'info --exists zlib=1.4-r0'|"
            "'info --exists musl-utils=1.2.6-r3'|'info --exists krb5-libs=1.22.3-r0'|"
            "'info --exists libxslt=1.1.43-r4'|'info --exists busybox=1.37.0-r32'|"
            "'info --exists busybox-binsh=1.37.0-r32'|'info --exists ssl_client=1.37.0-r32'|"
            "'info --exists libcrypto3=3.5.10-r0'|'info --exists libssl3=3.5.10-r0'|"
            "'info --exists libxml2=2.13.9-r5') ;; *) return 90;; esac; }; "
        )
    else:
        service = "ingestion-clamd" if kind == "alpine-version" else "postgres"
        recipe = (root / preparation.RECIPE_ROOT / service / "Dockerfile").read_text()
        needle, fixture = {
            "postgres-id": ("$(id -u postgres)", "id() { printf '%s\\n' '70'; }; "),
            "go-version": (
                "$(go version)",
                "go() { printf '%s\\n' 'go version go1.26.10 linux/amd64'; }; ",
            ),
            "alpine-version": ("$(cut ", "cut() { printf '%s\\n' '3.24'; }; "),
        }[kind]
        conditions = [
            line.strip().removesuffix("\\").strip()
            for line in recipe.splitlines()
            if line.strip().startswith("test ") and needle in line
        ]
        script = conditions[0]
    assert bytes((92, 34)).decode() not in script
    if literal_escaped_quotes:
        script = script.replace('"', bytes((92, 34)).decode())
    environment = {"PATH": str(Path(shell).parent), "HOME": str(tmp_path)}
    if os.name == "nt":
        environment["SYSTEMROOT"] = os.environ["SYSTEMROOT"]
    result = subprocess.run(  # noqa: S603 - fixed reviewed source/fixture shell, no caller inputs
        [shell, "-ec", fixture + script],
        cwd=tmp_path,
        env=environment,
        capture_output=True,
        text=True,
        timeout=SHELL_FIXTURE_TIMEOUT_SECONDS,
    )
    assert (result.returncode == 0) is not literal_escaped_quotes
    assert result.stdout == ""


def test_actual_cli_loader_preserves_closed_exception_identity() -> None:
    root = Path(__file__).resolve().parents[1]
    program = """import ast,sys,types
from pathlib import Path
root=Path.cwd()
sys.path.insert(0,str(root/'scripts'))
path=root/'scripts/build_mcp_hub_release_images.py'
syntax=ast.parse(path.read_text())
assert isinstance(syntax.body[-1],ast.If)
syntax.body.pop()
module=types.ModuleType('__main__')
module.__file__=str(path)
module.__package__=''
sys.modules['__main__']=module
exec(compile(syntax,str(path),'exec'),module.__dict__)
helper=module._security_preparation_module()
assert helper.producer is module
assert helper.producer.BuildRejected is module.BuildRejected
assert helper.producer.VulnerabilityRejected is module.VulnerabilityRejected
try:
    helper.tag('unsupported','a'*40,123,1)
except module.BuildRejected as error:
    assert str(error)=='security base publication identity is invalid'
else:
    raise AssertionError('closed rejection missing')
print('CLI exception identity PASS')
"""
    result = subprocess.run(  # noqa: S603 - fixed interpreter and static CLI identity harness
        [sys.executable, "-c", program], cwd=root, capture_output=True, text=True, timeout=20
    )
    assert result.returncode == 0, result.stderr
    assert result.stdout.strip() == "CLI exception identity PASS"


def test_fixed_publication_names_bind_exact_protected_attempt() -> None:
    assert preparation.tag("postgres", "a" * 40, 123, 2) == (
        producer.IMAGE_PREFIX + "/postgres:" + "a" * 40 + "-security-run-123-attempt-2"
    )
    for args in [
        ("worker", "a" * 40, 123, 2),
        ("postgres", "secret", 123, 2),
        ("postgres", "a" * 40, 0, 2),
        ("postgres", "a" * 40, 123, 0),
    ]:
        with pytest.raises(producer.BuildRejected):
            preparation.tag(*args)


@pytest.mark.parametrize(
    "field",
    ["User", "Entrypoint", "Cmd", "Volumes", "Env", "Healthcheck", "WorkingDir", "StopSignal"],
)
def test_base_lifecycle_cannot_be_changed_or_echoed(field: str) -> None:
    base = {"config": {field: "private-value"}}
    preparation.verify_lifecycle(base, {"config": dict(base["config"])})
    with pytest.raises(producer.BuildRejected) as error:
        preparation.verify_lifecycle(base, {"config": {field: "private-new-value"}})
    assert str(error.value) == "security base runtime lifecycle differs from its exact parent"


def test_unknown_download_asset_is_denied_before_network(tmp_path: Path) -> None:
    with pytest.raises(producer.BuildRejected):
        preparation.download_asset(
            "secret", tmp_path, opener=lambda *args, **kwargs: pytest.fail("network called")
        )


def test_arbitrary_scanner_subset_cannot_replace_full_release(tmp_path: Path) -> None:
    with pytest.raises(producer.BuildRejected, match="fixed release or preparation"):
        producer._install_and_scan(
            images={},
            temp_root=tmp_path,
            env={},
            cwd=tmp_path,
            runner=lambda *args, **kwargs: None,
            services=("connector-gitea",),
        )


@pytest.mark.parametrize("data", [b"bad", b"longer-than-fixed-size"])
def test_corrupt_assets_are_rejected_without_writing(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, data: bytes
) -> None:
    monkeypatch.setitem(preparation.ASSETS, "go", ("https://go.dev/fixed", "asset", "a" * 64, 3))
    with pytest.raises(producer.BuildRejected) as error:
        preparation.download_asset("go", tmp_path, opener=lambda *args, **kwargs: io.BytesIO(data))
    assert "bad" not in str(error.value)
    assert not list(tmp_path.iterdir())


@pytest.mark.parametrize("failure", [None, "scan", "lifecycle", "pull"])
def test_only_verified_scanned_images_publish_and_no_candidate_is_emitted(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, failure: str | None
) -> None:
    root = Path(__file__).resolve().parents[1]
    output = tmp_path / "published"
    events: list[str] = []
    built: dict[str, dict] = {}
    parent = {
        "imageId": "sha256:" + "b" * 64,
        "config": {
            "User": "",
            "Entrypoint": ["/original"],
            "Cmd": ["original"],
            "Env": ["STATIC=unchanged"],
            "Volumes": {"/original": {}},
        },
    }

    def execute(command: list[str], **kwargs: object) -> None:
        stage = str(kwargs["stage"])
        events.append(stage)
        if stage == "security_base_build":
            reference = command[command.index("--tag") + 1]
            config = copy.deepcopy(parent)
            config["config"]["Labels"] = dict(
                command[index + 1].split("=", 1)
                for index, value in enumerate(command)
                if value == "--label"
            )
            if failure == "lifecycle":
                config["config"]["User"] = "10001"
            built[reference] = config

    def inspect(reference: str, *args: object, **kwargs: object) -> dict:
        if reference in set(preparation.PARENT_IMAGES.values()):
            return copy.deepcopy(parent)
        result = copy.deepcopy(built[reference.split("@", 1)[0]])
        if "@" in reference and failure == "pull":
            result["imageId"] = "sha256:" + "c" * 64
        return result

    def scan(**kwargs: object) -> Path:
        events.append("scan-both")
        assert kwargs["services"] == producer.SECURITY_BASE_SERVICES
        assert set(kwargs["images"]) == set(producer.SECURITY_BASE_SERVICES)
        if failure == "scan":
            raise producer.BuildRejected("synthetic scan denial")
        reports = tmp_path / "reports"
        reports.mkdir()
        names = {"trivy-db-metadata.json"} | {
            f"{kind}-{service}.json"
            for service in producer.SECURITY_BASE_SERVICES
            for kind in ("vulnerability", "secret")
        }
        for name in names:
            producer._write_new(reports / name, b"{}\n")
        return reports

    monkeypatch.setattr(producer, "_execute", execute)
    monkeypatch.setattr(producer, "_inspect_image", inspect)
    monkeypatch.setattr(producer, "_registry_tag_absent", lambda *args, **kwargs: None)
    monkeypatch.setattr(
        producer,
        "_capture",
        lambda *args, **kwargs: json.dumps(
            {
                "digest": "sha256:" + "d" * 64,
                "mediaType": "application/vnd.oci.image.manifest.v1+json",
                "size": 123,
            }
        ),
    )
    monkeypatch.setattr(producer, "_install_and_scan", scan)
    monkeypatch.setattr(preparation, "download_asset", lambda *args, **kwargs: None)
    arguments = dict(
        root=root,
        temp_root=tmp_path,
        output=output,
        env={},
        revision="a" * 40,
        tree="e" * 40,
        epoch="123",
        built_at="2026-10-14T00:00:00Z",
        run_id=123,
        attempt=1,
        runner=lambda *args, **kwargs: None,
    )
    if failure is not None:
        with pytest.raises(producer.BuildRejected):
            preparation.prepare(**arguments)
        assert not output.exists()
        if failure != "pull":
            assert "security_base_push" not in events
    else:
        receipt = preparation.prepare(**arguments)
        assert (
            events.count("security_base_build") == events.count("security_base_runtime_verify") == 2
        )
        assert events.count("security_base_push") == 2
        assert events.index("scan-both") < events.index("security_base_push")
        assert receipt["candidateEmitted"] is False and receipt["reportCount"] == 5
        assert [row["service"] for row in receipt["preparedImages"]] == list(
            producer.SECURITY_BASE_SERVICES
        )
        assert all(
            row["archiveRef"].endswith("-security-run-123-attempt-1")
            for row in receipt["preparedImages"]
        )
        assert not (output / "candidate.json").exists()
        assert not (output / "images.tar").exists()
