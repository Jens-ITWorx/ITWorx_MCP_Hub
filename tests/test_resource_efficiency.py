"""Offline regression checks for resident connector imports and recurring probes."""

import subprocess
import sys
from importlib import import_module
from pathlib import Path
from unittest.mock import patch

import pytest
import yaml

from packages import connector_kit as kit


def test_lazy_exports():
    assert set(kit.__all__) == set(kit._EXPORTS)
    assert set(kit.__all__) <= set(dir(kit))
    for name in kit.__all__:
        value = getattr(kit, name)
        assert value is vars(kit)[name]
        module, symbol = kit._EXPORTS[name]
        assert value is getattr(import_module(f"packages.connector_kit.{module}"), symbol)
    with pytest.raises(AttributeError):
        kit.__getattr__("UnknownConnector")


def test_isolated_connector_import():
    code = """
import sys
from packages.connector_kit import ConnectorContext, GiteaClient
assert GiteaClient.__module__.endswith('.gitea_resilient')
for module in ('knowledge','mobilityops','rombuilder','rombuilder_schemas'):
    assert 'packages.connector_kit.' + module not in sys.modules
"""
    subprocess.run([sys.executable, "-B", "-c", code], check=True, timeout=30)  # noqa: S603


@pytest.mark.parametrize("status", [200, 204, 302, 401, 503, None])
def test_local_health(status):
    doc = yaml.safe_load(
        Path("infrastructure/compose/docker-compose.yml").read_text(encoding="utf-8")
    )
    for name, port, path in [
        ("worker", 8080, "/health/ready"),
        ("dataplane-router", 8080, "/healthz"),
        ("observability-collector", 4318, "/healthz"),
    ]:
        args = doc["services"][name]["healthcheck"]["test"]
        if port == 8080:
            assert args == [
                "CMD",
                "/bin/busybox",
                "wget",
                "-q",
                "-Y",
                "off",
                "-T",
                "2",
                "-O",
                "/dev/null",
                f"http://127.0.0.1:{port}{path}",
            ]
            continue
        assert args[:-1] == ["CMD", "python", "-I", "-S", "-c"]
        with patch("http.client.HTTPConnection") as ctor:
            conn = ctor.return_value
            if status is None:
                conn.getresponse.side_effect = TimeoutError
            else:
                conn.getresponse.return_value.status = status
            with pytest.raises(TimeoutError if status is None else SystemExit) as exc:
                exec(args[-1], {})  # noqa: S102
            if status is not None:
                assert exc.value.code == int(not 200 <= status < 300)
            ctor.assert_called_once_with("127.0.0.1", port, timeout=2)
            conn.request.assert_called_once_with("GET", path)


def test_native_probe_overlay_preserves_health_targets():
    root = Path("infrastructure/compose")
    base = yaml.safe_load((root / "docker-compose.yml").read_text(encoding="utf-8"))
    native = yaml.safe_load((root / "docker-compose.native-health.yml").read_text())
    assert len(native["services"]) == 14
    for name, service in native["services"].items():
        old = base["services"][name]["healthcheck"]["test"][-1]
        mode = "worker" if "/health/ready" in old else "collector" if "4318" in old else "service"
        assert service["healthcheck"] == {"test": ["CMD", "/hub-health", mode]}
        assert service["volumes"][0]["read_only"]
        assert not service["volumes"][0]["bind"]["create_host_path"]


def test_native_fixture_is_private_and_bounded():
    path = Path("infrastructure/compose/docker-compose.native-test.yml")
    doc = yaml.safe_load(path.read_text(encoding="utf-8"))
    router = doc["services"]["native-router"]
    assert doc["networks"] == {"fixture": {"internal": True}}
    assert router["networks"] == ["fixture"] and "ports" not in router
    assert router["read_only"] and router["mem_limit"] == router["memswap_limit"] == "512m"
    assert router["entrypoint"][-1] == "--hub-test"
    assert router["healthcheck"]["test"][-1] == "hub-ready"
    assert [v["target"] for v in router["volumes"] if not v.get("read_only")] == ["/pending-audit"]
    assert all(not v["bind"]["create_host_path"] for v in router["volumes"])
