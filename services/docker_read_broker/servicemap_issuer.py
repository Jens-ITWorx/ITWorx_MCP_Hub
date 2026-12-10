"""Rotate a ServiceMap-only bearer without sharing the signing key."""

from __future__ import annotations

import os
import tempfile
import time
from pathlib import Path

from packages.hub_runtime import issue_broker_service_token

from .broker import SERVICEMAP_INVENTORY_AUDIENCE
from .server import _read_secret


def rotate_token(secret: str, target: Path) -> None:
    token = issue_broker_service_token(
        secret, "servicemap", "prod", ttl_seconds=90, audience=SERVICEMAP_INVENTORY_AUDIENCE
    )
    temporary: Path | None = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="w", encoding="utf-8", dir=target.parent, prefix=".servicemap-token-", delete=False
        ) as handle:
            temporary = Path(handle.name)
            handle.write(token + "\n")
            handle.flush()
            os.fsync(handle.fileno())
        temporary.chmod(0o640)
        temporary.replace(target)
    finally:
        if temporary is not None:
            temporary.unlink(missing_ok=True)


def main() -> None:
    secret = _read_secret()
    target = Path("/run/servicemap-broker/servicemap-docker-broker.token")
    while True:
        rotate_token(secret, target)
        time.sleep(20)


if __name__ == "__main__":
    main()
