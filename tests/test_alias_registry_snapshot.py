from __future__ import annotations

from unittest.mock import patch
from uuid import uuid4

from pydantic import AnyHttpUrl, TypeAdapter

from services.dataplane_router import AliasRegistry, ClientBinding
from services.dataplane_router.models import AliasRecord, RouterSettings


def _record(project: str) -> AliasRecord:
    return AliasRecord(
        project_slug=project,
        environment="prod",
        alias=f"/mcp/{project}/prod",
        upstream_url=TypeAdapter(AnyHttpUrl).validate_python("https://gateway.invalid/registered"),
        enabled=True,
        bindings=(
            ClientBinding(
                client_id=uuid4(),
                issuer="https://fake.oidc.test",
                subject="svc",
                enabled=True,
            ),
        ),
    )


class CountingSource:
    def __init__(self, *records: AliasRecord) -> None:
        self.records = list(records)
        self.reads = 0

    def aliases(self) -> tuple[AliasRecord, ...]:
        self.reads += 1
        return tuple(self.records)


def test_lookups_share_one_source_read_per_ttl_including_unknown_aliases() -> None:
    source = CountingSource(_record("ludarium"))
    registry = AliasRegistry(source, settings=RouterSettings(alias_cache_ttl_seconds=5))
    clock = [100.0]
    with patch("services.dataplane_router.registry.time.monotonic", lambda: clock[0]):
        assert registry.resolve("ludarium", "prod") is not None
        for _ in range(20):
            assert registry.resolve("unknown", "prod") is None
        assert source.reads == 1

        source.records.append(_record("general"))
        assert registry.resolve("general", "prod") is None
        clock[0] += 5.1
        assert registry.resolve("general", "prod") is not None
        assert source.reads == 2

        source.records = []
        registry.invalidate(project_slug="ludarium")
        assert registry.health()["cached_aliases"] == 0
        assert registry.resolve("ludarium", "prod") is None
        assert source.reads == 4
