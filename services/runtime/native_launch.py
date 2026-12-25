"""Use the normal Hub runtime dispatch and secret validation before exec."""

import json
import os
from pathlib import Path

from services.runtime.oauth_metadata import OAuthMetadataSettings, protected_resource_metadata


def run() -> None:
    service = os.environ["SERVICE_NAME"]
    if service == "web":
        settings = OAuthMetadataSettings.from_environment()
        os.environ["HUB_NATIVE_METADATA"] = json.dumps(
            protected_resource_metadata("gitea-all/prod", settings)
        )
        os.environ["HUB_NATIVE_ORIGIN"] = settings.public_origin
        root = Path(os.environ.get("HUB_WEB_ROOT", "/opt/hub/web-dist")).resolve()
        if not (root / "index.html").is_file():
            raise ValueError("built Hub web assets are unavailable")
    elif service != "worker":
        raise ValueError("unsupported service")
    os.execl("/hub-runtime", "hub-runtime", service)  # noqa: S606 - fixed binary and known service
