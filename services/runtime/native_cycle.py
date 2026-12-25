"""Persistent reconciliation adapter for the native scheduler.

The native worker binary (services/native-runtime/worker.rs) keeps this process
alive and writes one ``sync`` line per cycle; each line gets one result line.
The cycle itself is the same one the Python worker runs (reconcile_cycle).
"""

from __future__ import annotations

import os
import sys
from pathlib import Path

from services.control_api.persistence import create_engine_from_url, session_factory

from .common import configure_logging, hub_database_url
from .reconcile_cycle import contextforge_client, safe_error_detail, sync_once
from .synthetic_monitor import AppOpsSyntheticMonitor, GiteaSyntheticMonitor


def main() -> None:
    channel = sys.stdout
    sys.stdout = sys.stderr
    configure_logging()
    try:
        root = Path(os.environ.get("HUB_CATALOG_ROOT", "/opt/hub/catalog"))
        engine = create_engine_from_url(hub_database_url())
        sessions = session_factory(engine)
        client = contextforge_client()
        monitor = GiteaSyntheticMonitor(root)
        parity = AppOpsSyntheticMonitor()
        try:
            for line in sys.stdin:
                if line != "sync\n":
                    break
                try:
                    sync_once(client, sessions, root, monitor, parity)
                    result = "ok"
                except Exception as exc:
                    result = safe_error_detail(exc)
                print(result, file=channel, flush=True)
        finally:
            client.close()
            engine.dispose()
    finally:
        sys.stdout = channel


if __name__ == "__main__":
    main()
