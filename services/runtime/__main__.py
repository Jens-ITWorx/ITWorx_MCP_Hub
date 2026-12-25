from __future__ import annotations

import importlib
import os

from packages.hub_runtime import SecretFileError, validate_required_secret_paths

from .dispatch import service_module


def main() -> None:
    try:
        validate_required_secret_paths(os.environ.get("REQUIRED_SECRET_FILES", ""))
    except (SecretFileError, ValueError):
        raise SystemExit("required runtime secret validation failed") from None
    name = os.environ.get("SERVICE_NAME", "")
    target = service_module(name)
    if os.environ.get("HUB_NATIVE_RUNTIME") == "1":
        if name not in {"web", "worker"}:
            raise SystemExit("native runtime service mismatch")
        target = "services.runtime.native_launch"
    module = importlib.import_module(target)
    runner = getattr(module, "run", None)
    if not callable(runner):
        raise SystemExit("configured service has no production runner")
    runner()


if __name__ == "__main__":
    main()
