"""Docker broker process entrypoint."""

from __future__ import annotations

import json
import os
from pathlib import Path
from threading import BoundedSemaphore

from packages.hub_runtime import SecretFileError, read_secret_file

from .broker import (
    SERVICEMAP_INVENTORY_AUDIENCE,
    BrokerApp,
    BrokerError,
    DockerBackend,
    DockerEngineBackend,
    Registration,
    RegistrationStore,
    ServiceMapInventoryApp,
    ServiceTokenVerifier,
    find_container_id,
    make_handler,
)


def _read_secret() -> str:
    path = Path(os.getenv("BROKER_TOKEN_FILE", "/run/secrets/docker_broker_service_token"))
    try:
        return read_secret_file(
            path,
            expected_uid=(
                int(os.environ["SECRET_EXPECTED_UID"]) if os.getenv("SECRET_EXPECTED_UID") else None
            ),
            expected_gid=(
                int(os.environ["SECRET_EXPECTED_GID"]) if os.getenv("SECRET_EXPECTED_GID") else None
            ),
        )
    except (SecretFileError, ValueError):
        raise SystemExit("required broker secret validation failed") from None


def _load_registrations(backend: DockerBackend) -> RegistrationStore:
    """Read the registrations; a target that is absent for now does not stop the broker.

    An invalid file, a duplicate registration or two containers behind one target
    still do.
    """
    path = Path(os.getenv("BROKER_REGISTRATIONS_FILE", "/etc/itworx/registered-targets.json"))
    if not path.is_file():
        return RegistrationStore(())
    try:
        document = json.loads(path.read_text(encoding="utf-8"))
        if document.get("defaultDecision") != "deny":
            raise ValueError("broker registration default must deny")
        registrations = []
        targets = document.get("containers", [])
        containers = backend.containers() if targets else []
        for item in targets:
            match = item["match"]
            compose_project = str(match["composeProject"])
            service = str(match["service"])
            registration = Registration(
                project=str(item["project"]),
                environment=str(item["environment"]),
                registered_id=str(item["registeredId"]),
                container_id=find_container_id(containers, compose_project, service),
                compose_project=compose_project,
                service=service,
                allowed_reads=frozenset(str(value) for value in item.get("allowedReads", [])),
            )
            if registration.container_id is None:
                print(f"registered container {registration.registered_id} is absent", flush=True)
            registrations.append(registration)
        return RegistrationStore(registrations)
    except (BrokerError, json.JSONDecodeError, KeyError, OSError, TypeError, ValueError):
        raise SystemExit("broker registration validation failed") from None


if __name__ == "__main__":
    from http.server import ThreadingHTTPServer
    from socket import socket

    class ServiceMapServer(ThreadingHTTPServer):
        request_queue_size = 16
        slots = BoundedSemaphore(4)

        def get_request(self) -> tuple[socket, tuple[str, int]]:
            request, address = super().get_request()
            request.settimeout(5.0)
            return request, address

        def process_request(
            self, request: socket | tuple[bytes, socket], client_address: tuple[str, int]
        ) -> None:
            if not self.slots.acquire(blocking=False):
                self.shutdown_request(request)
                return
            try:
                super().process_request(request, client_address)
            except BaseException:
                self.slots.release()
                raise

        def process_request_thread(
            self, request: socket | tuple[bytes, socket], client_address: tuple[str, int]
        ) -> None:
            try:
                super().process_request_thread(request, client_address)
            finally:
                self.slots.release()

    mode = os.getenv("BROKER_MODE", "registered")
    if mode == "servicemap-inventory":
        application: BrokerApp = ServiceMapInventoryApp(
            DockerEngineBackend(timeout=5.0),
            ServiceTokenVerifier(_read_secret(), audience=SERVICEMAP_INVENTORY_AUDIENCE),
        )
    elif mode == "registered":
        backend = DockerEngineBackend()
        application = BrokerApp(
            backend, _load_registrations(backend), ServiceTokenVerifier(_read_secret())
        )
    else:
        raise SystemExit("unsupported Docker broker mode")
    server = ServiceMapServer if mode == "servicemap-inventory" else ThreadingHTTPServer
    server(
        ("0.0.0.0", int(os.getenv("BROKER_PORT", "8080"))),  # noqa: S104
        make_handler(application),  # noqa: S104
    ).serve_forever()
