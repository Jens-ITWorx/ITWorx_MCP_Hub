"""One ContextForge worker, retaining Docker restart and the Uvicorn heartbeat."""

import os
import threading

import uvicorn
from mcpgateway.config import settings


def main() -> None:
    if (
        os.environ.get("GUNICORN_WORKERS") != "1"
        or os.environ.get("SSL", "false").lower() != "false"
        or os.environ.get("GUNICORN_DEV_MODE", "false").lower() != "false"
    ):
        raise RuntimeError("Single worker requires one internal non-TLS production listener")
    timeout = int(os.environ.get("GUNICORN_TIMEOUT", "600"))
    if timeout < 10:
        raise ValueError("Invalid heartbeat timeout")
    heartbeat = threading.Event()

    async def notify() -> None:
        heartbeat.set()

    def watchdog() -> None:
        while heartbeat.wait(timeout):
            heartbeat.clear()
        # A wedged event loop cannot run a shutdown callback. Docker replaces PID 1.
        os._exit(1)

    config = uvicorn.Config(
        "mcpgateway.main:app",
        host=settings.host,
        port=settings.port,
        access_log=os.environ.get("DISABLE_ACCESS_LOG", "true") != "true",
        forwarded_allow_ips="*",  # Same trusted private network as run-gunicorn.sh.
        timeout_keep_alive=2,
        timeout_graceful_shutdown=30,
        timeout_notify=min(30, timeout // 2),
        callback_notify=notify,
        limit_max_requests=int(os.environ.get("GUNICORN_MAX_REQUESTS", "100000")) or None,
        limit_max_requests_jitter=int(os.environ.get("GUNICORN_MAX_REQUESTS_JITTER", "100")),
        backlog=2048,
    )
    threading.Thread(target=watchdog, daemon=True).start()
    uvicorn.Server(config).run()


if __name__ == "__main__":
    main()
