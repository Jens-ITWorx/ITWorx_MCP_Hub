"""Fixed, one-purpose ROMbuilder bootstrap and per-invocation admission.

The Hub owns neither the root signing key nor the managed trust inputs. This
module accepts only a signed first-generation bootstrap intent and short-lived
HMAC-bound admission messages on fixed routes. Diagnostics intentionally omit
request contents, filesystem paths, signatures, keys, and database errors.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import re
import stat
import sys
import threading
from collections.abc import Callable
from contextlib import ExitStack
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import TYPE_CHECKING, Any, NoReturn, cast
from uuid import UUID, uuid4

import httpx

from packages.hub_runtime.rombuilder_managed_inputs import FixedManagedActivationSourceV2

if TYPE_CHECKING:
    from sqlalchemy.orm import Session

    from packages.hub_runtime.rombuilder_activation import ActivationCheckpoint

ADMISSION_KEY_PATH = "/run/secrets/rombuilder_activation_admission_key"
_ADMISSION_DIRECTORY = ("run", "secrets")
ADMISSION_URL = "http://control-api:8080/internal/rombuilder/activation/admit"
BOOTSTRAP_ROUTE = "/internal/rombuilder/activation/bootstrap"
ADMISSION_ROUTE = "/internal/rombuilder/activation/admit"
CONTEXT_ROUTE = "/internal/rombuilder/activation/context"
_CONTEXT_REQUEST_DOMAIN = (
    b"itworx.rombuilder-context-request/v1\nGET\n" + CONTEXT_ROUTE.encode() + b"\n"
)
_CONTEXT_RESPONSE_DOMAIN = b"itworx.rombuilder-context-response/v1\n"
_CONTEXT_NONCES: dict[str, datetime] = {}
_CONTEXT_NONCE_LOCK = threading.Lock()
MAX_BOOTSTRAP_BYTES = 8192
MAX_ADMISSION_BYTES = 8192
MAX_ADMISSION_RESPONSE_BYTES = 4096
ADMISSION_TTL = timedelta(seconds=5)
ADMISSION_FRESHNESS = timedelta(seconds=10)
_O_NOFOLLOW = int(getattr(os, "O_NOFOLLOW", 0))
_O_CLOEXEC = int(getattr(os, "O_CLOEXEC", 0))
_O_NONBLOCK = int(getattr(os, "O_NONBLOCK", 0))
_O_DIRECTORY = int(getattr(os, "O_DIRECTORY", 0))
ROMBUILDER_TOOLS = frozenset(
    {
        "rombuilder.status.get",
        "rombuilder.authoring.search",
        "rombuilder.draft.plan",
        "rombuilder.draft.list",
        "rombuilder.draft.propose",
        "rombuilder.authoring.object.propose",
        "rombuilder.authoring.warp.propose",
        "rombuilder.authoring.trainer.propose",
        "rombuilder.authoring.encounter.propose",
        "rombuilder.authoring.progression.propose",
        "rombuilder.draft.review",
        "rombuilder.draft.revise",
        "rombuilder.draft.discard",
        "rombuilder.build.status",
        "rombuilder.chimera.build.preflight",
        "rombuilder.chimera.build.start",
        "rombuilder.build.cancel",
        "rombuilder.candidate.get",
        "rombuilder.playtest.status",
    }
)

_UUID32 = re.compile(r"^[0-9a-f]{32}$")
_HEX64 = re.compile(r"^[0-9a-f]{64}$")
_KEY_ID = re.compile(r"^[a-z0-9][a-z0-9-]{0,63}$")
_UTC_TEXT = re.compile(r"^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z$")
_TRACE_ID = re.compile(r"^[A-Za-z0-9._:-]{1,128}$")
_IDENTITY_ASSERTION = re.compile(r"^v1:[0-9]{10}:[0-9a-f]{64}$")
_MAC_HEADER = re.compile(r"^v1:[0-9a-f]{64}$")
_BOOTSTRAP_DOMAIN = b"itworx.rombuilder-bootstrap-intent/v1\n"
_REQUEST_DOMAIN = (
    b"itworx.rombuilder-admission-request/v1\nPOST\n" + ADMISSION_ROUTE.encode() + b"\n"
)
_RESPONSE_DOMAIN = b"itworx.rombuilder-admission-response/v1\n"


class ActivationAdmissionError(ValueError):
    """Fixed, safe denial code; never carries untrusted values or raw failures."""

    def __init__(self, code: str = "activation_admission_denied") -> None:
        self.code = (
            code
            if code
            in {
                "activation_admission_denied",
                "activation_bootstrap_denied",
                "activation_key_unavailable",
                "activation_context_denied",
            }
            else "activation_admission_denied"
        )
        super().__init__(self.code)


def _deny(code: str = "activation_admission_denied") -> NoReturn:
    raise ActivationAdmissionError(code) from None


def canonical_json(value: Any) -> bytes:
    return json.dumps(
        value, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False
    ).encode("utf-8")


def _pairs(items: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in items:
        if key in result:
            _deny()
        result[key] = value
    return result


def _invalid_constant(_: str) -> None:
    _deny()


def _parse_object(raw: bytes, limit: int, *, canonical: bool) -> dict[str, Any]:
    if type(raw) is not bytes or not 1 <= len(raw) <= limit:
        _deny()
    try:
        value = json.loads(
            raw.decode("utf-8"), object_pairs_hook=_pairs, parse_constant=_invalid_constant
        )
        if type(value) is not dict:
            _deny()
        if canonical and canonical_json(value) != raw:
            _deny()
        return cast(dict[str, Any], value)
    except ActivationAdmissionError:
        raise
    except Exception:
        _deny()


def _closed(value: Any, keys: set[str]) -> dict[str, Any]:
    if type(value) is not dict or set(value) != keys:
        _deny()
    return cast(dict[str, Any], value)


def _text(value: Any, pattern: re.Pattern[str]) -> str:
    if type(value) is not str or pattern.fullmatch(value) is None:
        _deny()
    return value


def _utc(value: Any) -> datetime:
    raw = _text(value, _UTC_TEXT)
    try:
        return datetime.strptime(raw, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=UTC)
    except ValueError:
        _deny()


def _utc_text(value: datetime) -> str:
    if value.tzinfo is None or value.utcoffset() != timedelta(0):
        _deny()
    return value.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def _now() -> datetime:
    return datetime.now(UTC)


def _canonical_uuid(value: Any) -> str:
    raw = _text(value, _UUID32)
    return raw


def _canonical_client_id(value: Any) -> str:
    if type(value) is not str:
        _deny()
    try:
        parsed = UUID(value)
    except ValueError:
        _deny()
    if str(parsed) != value:
        _deny()
    return value


def _file_identity(value: os.stat_result) -> tuple[int, ...]:
    return (
        value.st_dev,
        value.st_ino,
        value.st_mode,
        value.st_uid,
        value.st_gid,
        value.st_nlink,
        value.st_size,
        value.st_mtime_ns,
        value.st_ctime_ns,
    )


def _has_acl_xattr(fd: int) -> bool:
    listxattr = getattr(os, "listxattr", None)
    if not callable(listxattr):
        _deny("activation_key_unavailable")
    return any("acl" in item.casefold() for item in cast(list[str], listxattr(fd)))


def _require_secure_filesystem_support() -> None:
    if (
        sys.platform != "linux"
        or not hasattr(os, "O_NOFOLLOW")
        or not hasattr(os, "O_DIRECTORY")
        or not hasattr(os, "O_CLOEXEC")
        or not hasattr(os, "O_NONBLOCK")
        or not hasattr(os, "listxattr")
        or os.open not in os.supports_dir_fd
        or os.stat not in os.supports_dir_fd
        or os.stat not in os.supports_follow_symlinks
    ):
        _deny("activation_key_unavailable")


def _admission_key_owner(service: str, uid: int, gid: int) -> tuple[int, int]:
    """Two fixed production recipients, each with its own private key leaf."""
    expected = {
        "control-api": (99, 100),
        "connector-rombuilder": (10001, 10001),
    }.get(service)
    if expected is None or (uid, gid) != expected:
        _deny("activation_key_unavailable")
    return expected


def _secure_admission_key() -> bytes:
    """Read the one mounted key without following links or trusting mutable paths."""
    _require_secure_filesystem_support()
    expected_uid, expected_gid = _admission_key_owner(
        os.environ.get("SERVICE_NAME", ""),
        getattr(os, "geteuid", lambda: -1)(),
        getattr(os, "getegid", lambda: -1)(),
    )
    names = (*_ADMISSION_DIRECTORY, ADMISSION_KEY_PATH.rsplit("/", 1)[-1])
    try:
        with ExitStack() as stack:
            records: list[tuple[int, str, int | None, os.stat_result]] = []

            def open_checked(name: str, parent: int | None, *, directory: bool) -> int:
                before = os.stat(name, dir_fd=parent, follow_symlinks=False)
                if getattr(before, "st_file_attributes", 0) & 0x400:
                    _deny("activation_key_unavailable")
                if directory:
                    if (
                        not stat.S_ISDIR(before.st_mode)
                        or before.st_uid != 0
                        or before.st_gid != 0
                        or stat.S_IMODE(before.st_mode) & 0o7022
                    ):
                        _deny("activation_key_unavailable")
                elif (
                    not stat.S_ISREG(before.st_mode)
                    or before.st_uid != expected_uid
                    or before.st_gid != expected_gid
                    or stat.S_IMODE(before.st_mode) not in {0o400, 0o600}
                    or before.st_nlink != 1
                    or not 32 <= before.st_size <= 8192
                ):
                    _deny("activation_key_unavailable")
                flags = (
                    os.O_RDONLY
                    | _O_NOFOLLOW
                    | _O_CLOEXEC
                    | _O_NONBLOCK
                    | (_O_DIRECTORY if directory else 0)
                )
                fd = os.open(name, flags, dir_fd=parent)
                stack.callback(os.close, fd)
                opened = os.fstat(fd)
                if _file_identity(before) != _file_identity(opened):
                    _deny("activation_key_unavailable")
                if _has_acl_xattr(fd):
                    _deny("activation_key_unavailable")
                records.append((fd, name, parent, opened))
                return fd

            parent = open_checked("/", None, directory=True)
            parent = open_checked(names[0], parent, directory=True)
            parent = open_checked(names[1], parent, directory=True)
            key_fd = open_checked(names[2], parent, directory=False)
            raw = bytearray()
            while len(raw) <= 8192:
                block = os.read(key_fd, min(8192 - len(raw) + 1, 4096))
                if not block:
                    break
                raw.extend(block)
            if not 32 <= len(raw) <= 8192 or len(raw) != os.fstat(key_fd).st_size:
                _deny("activation_key_unavailable")
            for fd, name, captured_parent, captured in records:
                if _has_acl_xattr(fd):
                    _deny("activation_key_unavailable")
                if _file_identity(os.fstat(fd)) != _file_identity(captured) or _file_identity(
                    os.stat(name, dir_fd=captured_parent, follow_symlinks=False)
                ) != _file_identity(captured):
                    _deny("activation_key_unavailable")
            return bytes(raw)
    except ActivationAdmissionError:
        raise
    except Exception:
        _deny("activation_key_unavailable")


def load_admission_key() -> bytes:
    """Load the fixed mounted key on demand; never from environment or startup."""
    return _secure_admission_key()


def activation_context(
    intent_header: str, mac_header: str, *, catalog_root: Path
) -> dict[str, Any]:
    """Authenticated, non-secret runtime facts before lease/bootstrap exists.

    This grants no activation. The single control-api process rejects reused
    nonces in a bounded ten-second window; expiry also fences old requests.
    No database, configuration or persistent checkpoint is written.
    """
    try:
        from services.control_api.catalog import CatalogLoader

        if type(intent_header) is not str or not 1 <= len(intent_header) <= 2048:
            _deny("activation_context_denied")
        raw = base64.b64decode(intent_header, validate=True)
        if base64.b64encode(raw).decode("ascii") != intent_header:
            _deny("activation_context_denied")
        payload = _parse_object(raw, 1024, canonical=True)
        _closed(payload, {"schema", "nonce", "issuedAt", "expiresAt"})
        if payload["schema"] != "itworx.rombuilder-context-request/v1":
            _deny("activation_context_denied")
        nonce = _canonical_uuid(payload["nonce"])
        issued, expires, now = _utc(payload["issuedAt"]), _utc(payload["expiresAt"]), _now()
        if not issued <= now < expires <= issued + timedelta(seconds=10):
            _deny("activation_context_denied")
        key = load_admission_key()
        actual_mac = _text(mac_header, _HEX64)
        expected_mac = hmac.new(key, _CONTEXT_REQUEST_DOMAIN + raw, hashlib.sha256).hexdigest()
        if not hmac.compare_digest(actual_mac, expected_mac):
            _deny("activation_context_denied")
        with _CONTEXT_NONCE_LOCK:
            for prior in list(_CONTEXT_NONCES):
                if _CONTEXT_NONCES[prior] <= now:
                    del _CONTEXT_NONCES[prior]
            if nonce in _CONTEXT_NONCES or len(_CONTEXT_NONCES) >= 256:
                _deny("activation_context_denied")
            _CONTEXT_NONCES[nonce] = expires
        recipient = _canonical_uuid(os.environ.get("ROMBUILDER_RECIPIENT_INSTANCE_ID", ""))
        revision = _text(os.environ.get("HUB_SOURCE_REVISION", ""), re.compile(r"^[0-9a-f]{40}$"))
        if (
            os.environ.get("APP_ENV") != "production"
            or os.environ.get("SERVICE_NAME") != "control-api"
            or os.environ.get("ROMBUILDER_CONNECTOR_ENABLED") != "false"
        ):
            _deny("activation_context_denied")
        public_url = os.environ.get("HUB_PUBLIC_MCP_URL", "")
        if not re.fullmatch(r"https://[a-z0-9](?:[a-z0-9.-]{0,251}[a-z0-9])?", public_url):
            _deny("activation_context_denied")
        bindings_raw = os.environ.get("MCP_CLIENT_BINDINGS_JSON", "")
        if not 0 < len(bindings_raw) <= 65536:
            _deny("activation_context_denied")
        bindings = json.loads(
            bindings_raw, object_pairs_hook=_pairs, parse_constant=_invalid_constant
        )
        if type(bindings) is not list:
            _deny("activation_context_denied")
        configuration = {
            "schema": "itworx.rombuilder-activation-runtime-configuration/v1",
            "service": "control-api",
            "mode": "production",
            "publicMcpUrl": public_url,
            "sourceRevision": revision,
            "recipientInstanceId": recipient,
            "rombuilderFlagEnabled": False,
            "clientBindingsSha256": hashlib.sha256(canonical_json(bindings)).hexdigest(),
        }
        report = CatalogLoader(catalog_root, public_base_url=public_url).load()
        if not report.valid or report.desired_hash is None:
            _deny("activation_context_denied")
        finished = _now()
        if not now <= finished < expires:
            _deny("activation_context_denied")
        response = {
            "schema": "itworx.rombuilder-context-response/v1",
            "nonce": nonce,
            "requestSha256": hashlib.sha256(raw).hexdigest(),
            "observedAt": _utc_text(finished),
            "expiresAt": _utc_text(expires),
            "recipientInstanceId": recipient,
            "catalogRevision": revision,
            "catalogSha256": report.desired_hash,
            "configurationSha256": hashlib.sha256(canonical_json(configuration)).hexdigest(),
        }
        return {
            "payload": response,
            "hmacSha256": hmac.new(
                key, _CONTEXT_RESPONSE_DOMAIN + canonical_json(response), hashlib.sha256
            ).hexdigest(),
        }
    except Exception:
        _deny("activation_context_denied")


def admission_request_mac(key: bytes, payload: dict[str, Any]) -> str:
    return hmac.new(key, _REQUEST_DOMAIN + canonical_json(payload), hashlib.sha256).hexdigest()


def admission_response_mac(key: bytes, payload: dict[str, Any]) -> str:
    return hmac.new(key, _RESPONSE_DOMAIN + canonical_json(payload), hashlib.sha256).hexdigest()


def verify_admission_response(
    raw: bytes,
    *,
    key: bytes,
    request_payload: dict[str, Any],
    now: datetime,
    facts_expires_at: datetime,
    receipt_expires_at: datetime,
    receipt_sha256: str,
) -> dict[str, Any]:
    """Validate one fresh signed success; a response can never be reused."""
    envelope = _parse_object(raw, MAX_ADMISSION_RESPONSE_BYTES, canonical=True)
    _closed(envelope, {"payload", "mac"})
    payload = _closed(
        envelope["payload"],
        {
            "schema",
            "requestSha256",
            "nonce",
            "activationId",
            "generation",
            "receiptSha256",
            "issuedAt",
            "expiresAt",
        },
    )
    if payload["schema"] != "itworx.rombuilder-admission-response/v1":
        _deny()
    mac = _text(envelope["mac"], _HEX64)
    expected = admission_response_mac(key, payload)
    if not hmac.compare_digest(mac, expected):
        _deny()
    request_sha = hashlib.sha256(canonical_json(request_payload)).hexdigest()
    if payload["requestSha256"] != request_sha or payload["nonce"] != request_payload["nonce"]:
        _deny()
    if (
        type(payload["activationId"]) is not str
        or _UUID32.fullmatch(payload["activationId"]) is None
        or type(payload["generation"]) is not int
        or not 1 <= payload["generation"] <= 2**63 - 1
    ):
        _deny()
    if _text(payload["receiptSha256"], _HEX64) != receipt_sha256:
        _deny()
    issued, expires = _utc(payload["issuedAt"]), _utc(payload["expiresAt"])
    if (
        now.tzinfo is None
        or now.utcoffset() != timedelta(0)
        or facts_expires_at.tzinfo is None
        or facts_expires_at.utcoffset() != timedelta(0)
        or receipt_expires_at.tzinfo is None
        or receipt_expires_at.utcoffset() != timedelta(0)
        or issued > now
        or now - issued > ADMISSION_TTL
        or expires <= issued
        or expires > issued + ADMISSION_TTL
        or expires <= now
        or expires > now + ADMISSION_TTL
        or expires > facts_expires_at
        or expires > receipt_expires_at
    ):
        _deny()
    return payload


def request_connector_admission(
    snapshot: Any,
    *,
    client_id: str,
    trace_id: str,
    tool: str,
    identity_assertion: str,
    transport: httpx.BaseTransport | None = None,
) -> None:
    """Make one fixed, fresh admission call; no cached result or caller URL."""
    try:
        issued = _now().replace(microsecond=0)
        payload = {
            "schema": "itworx.rombuilder-admission-request/v1",
            "nonce": uuid4().hex,
            "issuedAt": _utc_text(issued),
            "recipientInstanceId": snapshot.inputs.publication.recipient_instance_id,
            "project": "rombuilder",
            "environment": "prod",
            "clientId": client_id,
            "traceId": trace_id,
            "tool": tool,
            "identityAssertion": identity_assertion,
        }
        _validate_admission_payload(payload, now=issued)
        key = load_admission_key()
        headers = {
            "Accept": "application/json",
            "Content-Type": "application/json",
            "X-ITWorx-ROMBuilder-Admission": f"v1:{admission_request_mac(key, payload)}",
        }
        raw = bytearray()
        with httpx.Client(
            transport=transport,
            timeout=3.0,
            follow_redirects=False,
            trust_env=False,
        ) as client:
            with client.stream(
                "POST", ADMISSION_URL, headers=headers, content=canonical_json(payload)
            ) as response:
                if response.status_code != 200:
                    _deny()
                for chunk in response.iter_bytes(chunk_size=1024):
                    if len(raw) + len(chunk) > MAX_ADMISSION_RESPONSE_BYTES:
                        _deny()
                    raw.extend(chunk)
        receipt = _parse_object(snapshot.inputs.receipt, 32768, canonical=True)
        receipt_payload = receipt.get("payload")
        if type(receipt_payload) is not dict:
            _deny()
        receipt_expires_at = _utc(receipt_payload.get("expiresAt"))
        receipt_sha256 = hashlib.sha256(snapshot.inputs.receipt).hexdigest()
        verify_admission_response(
            bytes(raw),
            key=key,
            request_payload=payload,
            now=_now(),
            facts_expires_at=snapshot.expires_at,
            receipt_expires_at=receipt_expires_at,
            receipt_sha256=receipt_sha256,
        )
    except ActivationAdmissionError:
        raise
    except Exception:
        _deny()


def _bootstrap_payload(raw: bytes) -> tuple[dict[str, Any], str]:
    envelope = _parse_object(raw, MAX_BOOTSTRAP_BYTES, canonical=True)
    _closed(envelope, {"payload", "signature"})
    payload = _closed(
        envelope["payload"],
        {
            "schema",
            "requestId",
            "recipientInstanceId",
            "receiptSha256",
            "issuedAt",
            "expiresAt",
            "keyId",
        },
    )
    signature_text = _text(envelope["signature"], re.compile(r"^[A-Za-z0-9_-]{86}$"))
    if payload["schema"] != "itworx.rombuilder-bootstrap-intent/v1":
        _deny("activation_bootstrap_denied")
    _canonical_uuid(payload["requestId"])
    _canonical_uuid(payload["recipientInstanceId"])
    _text(payload["receiptSha256"], _HEX64)
    _text(payload["keyId"], _KEY_ID)
    return payload, signature_text


def _verify_bootstrap_intent(
    raw: bytes,
    *,
    snapshot: Any,
    now: datetime,
) -> ActivationCheckpoint:
    from packages.hub_runtime.rombuilder_activation import verify_activation_receipt_v2

    payload, signature_text = _bootstrap_payload(raw)
    if (
        now.tzinfo is None
        or now.utcoffset() != timedelta(0)
        or payload["keyId"] != snapshot.inputs.trusted_key_id
        or payload["receiptSha256"] != hashlib.sha256(snapshot.inputs.receipt).hexdigest()
        or payload["recipientInstanceId"] != snapshot.inputs.publication.recipient_instance_id
    ):
        _deny("activation_bootstrap_denied")
    issued, expires = _utc(payload["issuedAt"]), _utc(payload["expiresAt"])
    if not issued < expires <= issued + timedelta(seconds=60) or not issued <= now < expires:
        _deny("activation_bootstrap_denied")
    try:
        signature = base64.urlsafe_b64decode(signature_text + "==")
        if (
            len(signature) != 64
            or base64.urlsafe_b64encode(signature).decode("ascii").rstrip("=") != signature_text
        ):
            _deny("activation_bootstrap_denied")
        message = _BOOTSTRAP_DOMAIN + canonical_json(payload)
        snapshot.inputs.trusted_key.verify(signature, message)
        verified = verify_activation_receipt_v2(
            snapshot.inputs.receipt,
            trusted_key=snapshot.inputs.trusted_key,
            trusted_key_id=snapshot.inputs.trusted_key_id,
            expected_publication=snapshot.inputs.publication,
            expected_network_ids=snapshot.inputs.network_ids,
            checkpoint=None,
            now=snapshot.checked_at,
        )
        verified.require_active()
        receipt_document = _parse_object(snapshot.inputs.receipt, 32768, canonical=True)
        receipt_claims = receipt_document.get("payload")
        if type(receipt_claims) is not dict:
            _deny("activation_bootstrap_denied")
        rollback = receipt_claims.get("rollback")
        if (
            verified.checkpoint.generation != 1
            or verified.checkpoint.rollback_receipt_sha256 is not None
            or type(rollback) is not dict
            or any(
                rollback.get(name) is not None
                for name in (
                    "previousActivationReceiptSha256",
                    "previousImageId",
                    "rollbackReceiptSha256",
                )
            )
            or verified.expires_at <= snapshot.checked_at
        ):
            _deny("activation_bootstrap_denied")
        return verified.checkpoint
    except ActivationAdmissionError:
        raise
    except Exception:
        _deny("activation_bootstrap_denied")


def bootstrap_activation(
    raw: bytes,
    sessions: Callable[[], Session],
    *,
    now: datetime | None = None,
) -> dict[str, str]:
    """Verify an exact signed first-generation intent and INSERT singleton row once."""
    try:
        from sqlalchemy import text

        from services.control_api.persistence.models import RomBuilderActivationCheckpointRow

        instant = now or _now()
        snapshot = FixedManagedActivationSourceV2().load_snapshot()
        desired = _verify_bootstrap_intent(raw, snapshot=snapshot, now=instant)
        row_type = RomBuilderActivationCheckpointRow
        with sessions() as session:
            with session.begin():
                if session.get_bind().dialect.name == "postgresql":
                    session.execute(text("SET LOCAL synchronous_commit = 'on'"))
                    if session.execute(text("SHOW fsync")).scalar_one() != "on":
                        _deny("activation_bootstrap_denied")
                current = session.get(row_type, 1, with_for_update=True)
                if current is None:
                    session.add(
                        row_type(
                            id=1,
                            generation=desired.generation,
                            activation_id=desired.activation_id,
                            receipt_sha256=desired.receipt_sha256,
                            rollback_receipt_sha256=desired.rollback_receipt_sha256,
                        )
                    )
                elif (
                    current.generation,
                    current.activation_id,
                    current.receipt_sha256,
                    current.rollback_receipt_sha256,
                ) != (
                    desired.generation,
                    desired.activation_id,
                    desired.receipt_sha256,
                    desired.rollback_receipt_sha256,
                ):
                    _deny("activation_bootstrap_denied")
        # The transaction has committed. Exceptions above are never auto-retried.
        return {"status": "bootstrapped"}
    except ActivationAdmissionError:
        raise
    except Exception:
        _deny("activation_bootstrap_denied")


def _validate_admission_payload(payload: dict[str, Any], *, now: datetime) -> None:
    _closed(
        payload,
        {
            "schema",
            "nonce",
            "issuedAt",
            "recipientInstanceId",
            "project",
            "environment",
            "clientId",
            "traceId",
            "tool",
            "identityAssertion",
        },
    )
    if (
        payload["schema"] != "itworx.rombuilder-admission-request/v1"
        or payload["project"] != "rombuilder"
        or payload["environment"] != "prod"
        or payload["tool"] not in ROMBUILDER_TOOLS
    ):
        _deny()
    _canonical_uuid(payload["nonce"])
    _canonical_uuid(payload["recipientInstanceId"])
    client_id = _canonical_client_id(payload["clientId"])
    _text(payload["traceId"], _TRACE_ID)
    _text(payload["identityAssertion"], _IDENTITY_ASSERTION)
    issued = _utc(payload["issuedAt"])
    if (
        now.tzinfo is None
        or now.utcoffset() != timedelta(0)
        or issued > now
        or now - issued > ADMISSION_FRESHNESS
        or str(UUID(client_id)) != client_id
    ):
        _deny()


def _client_binding_enabled(sessions: Callable[[], Session], client_id: UUID) -> bool:
    from sqlalchemy import and_, select

    from services.control_api.persistence.models import (
        ClientBindingRow,
        ClientRow,
        EnvironmentRow,
        ProjectRow,
        VirtualServerRow,
        WorkspaceRow,
    )

    statement = (
        select(ClientRow.id)
        .join(
            ClientBindingRow,
            and_(
                ClientBindingRow.client_id == ClientRow.id,
                ClientBindingRow.workspace_id == ClientRow.workspace_id,
            ),
        )
        .join(
            WorkspaceRow,
            WorkspaceRow.id == ClientRow.workspace_id,
        )
        .join(
            ProjectRow,
            and_(
                ProjectRow.id == ClientBindingRow.project_id,
                ProjectRow.workspace_id == ClientBindingRow.workspace_id,
            ),
        )
        .join(
            EnvironmentRow,
            and_(
                EnvironmentRow.workspace_id == ProjectRow.workspace_id,
                EnvironmentRow.project_id == ProjectRow.id,
            ),
        )
        .join(
            VirtualServerRow,
            and_(
                VirtualServerRow.id == ClientBindingRow.virtual_server_id,
                VirtualServerRow.workspace_id == ProjectRow.workspace_id,
                VirtualServerRow.project_id == ProjectRow.id,
                VirtualServerRow.environment_id == EnvironmentRow.id,
            ),
        )
        .where(
            ClientRow.id == client_id,
            ClientRow.client_type == "mcp",
            ClientRow.status == "active",
            ClientRow.revoked_at.is_(None),
            WorkspaceRow.slug == "itworx",
            WorkspaceRow.status == "active",
            ProjectRow.slug == "rombuilder",
            ProjectRow.status == "active",
            EnvironmentRow.name == "prod",
            EnvironmentRow.classification == "production",
            EnvironmentRow.status == "active",
            VirtualServerRow.slug == "rombuilder-prod",
            VirtualServerRow.enabled.is_(True),
            ClientBindingRow.enabled.is_(True),
            ClientBindingRow.capability_pack == "rombuilder-operator",
        )
        .distinct()
    )
    try:
        with sessions() as session:
            ids = session.scalars(statement).all()
        return len(ids) == 1 and ids[0] == client_id
    except Exception:
        return False


def _tool_document(catalog_root: Path, name: str) -> dict[str, Any] | None:
    try:
        import yaml  # type: ignore[import-untyped]

        matches: list[dict[str, Any]] = []
        for path in sorted((catalog_root / "tools").glob("*.yaml")):
            value = yaml.safe_load(path.read_text(encoding="utf-8"))
            if not isinstance(value, dict):
                continue
            spec = value.get("spec")
            if isinstance(spec, dict) and spec.get("canonicalName") == name:
                matches.append(value)
        if len(matches) != 1:
            return None
        return matches[0]
    except Exception:
        return None


def _admit_request_context(payload: dict[str, Any], *, signing_key: bytes, now: datetime) -> Any:
    from services.runtime.common import connector_context

    headers = {
        "x-itworx-project": "rombuilder",
        "x-itworx-environment": "prod",
        "x-itworx-client-id": payload["clientId"],
        "x-itworx-trace-id": payload["traceId"],
        "x-itworx-identity-assertion": payload["identityAssertion"],
    }
    return connector_context(
        headers,
        {"rombuilder"},
        signing_key=signing_key,
        now=int(now.timestamp()),
    )


def _governance_context(client_id: UUID, payload: dict[str, Any], spec: dict[str, Any]) -> Any:
    from packages.hub_policy import Governance

    return Governance.context(
        workspace="itworx",
        project="rombuilder",
        environment="prod",
        principal=str(client_id),
        principal_type="machine",
        client_id=client_id,
        binding_present=True,
        client_enabled=True,
        virtual_server="rombuilder-prod",
        capability="rombuilder-operator",
        tool=payload["tool"],
        connector="rombuilder",
        arguments={},
        resource_type="tool",
        risk_class=str(spec.get("riskClass", "RX")),
        environment_classification="production",
        trace_id=payload["traceId"],
    )


def admit_activation(
    raw: bytes,
    *,
    mac_header: str,
    sessions: Callable[[], Session],
    catalog_root: Path,
    now: datetime | None = None,
) -> dict[str, Any]:
    """Authenticate, authorize from current Hub state, CAS activation, then sign lease."""
    try:
        payload = _parse_object(raw, MAX_ADMISSION_BYTES, canonical=True)
        key = load_admission_key()
        supplied = _text(mac_header, _MAC_HEADER)[3:]
        expected = admission_request_mac(key, payload)
        if not hmac.compare_digest(supplied, expected):
            _deny()
        instant = now or _now()
        _validate_admission_payload(payload, now=instant)

        from packages.hub_policy import Governance, PolicyDenied
        from services.runtime.audit import SqlAlchemyAuditLog
        from services.runtime.common import load_connector_identity_key
        from services.runtime.dataplane import _policy_engine
        from services.runtime.rombuilder_activation_runtime import (
            build_rombuilder_activation_guard,
        )

        signing_key = load_connector_identity_key()
        context = _admit_request_context(payload, signing_key=signing_key, now=instant)
        client_id = context.client_id
        if client_id is None or not _client_binding_enabled(sessions, client_id):
            _deny()
        document = _tool_document(catalog_root, payload["tool"])
        spec = document.get("spec") if document else None
        if (
            not isinstance(spec, dict)
            or spec.get("canonicalName") != payload["tool"]
            or spec.get("connectorType") != "rombuilder"
            or type(spec.get("readOnly")) is not bool
            or re.fullmatch(r"R[0-9]+|RX", str(spec.get("riskClass", ""))) is None
        ):
            _deny()

        governance = Governance(
            _policy_engine(catalog_root),
            SqlAlchemyAuditLog(sessions, issuer="rombuilder-admission"),
        )
        governance_context = _governance_context(client_id, payload, spec)
        try:
            trace, started = governance.begin(governance_context)
        except PolicyDenied:
            _deny()

        try:
            before = FixedManagedActivationSourceV2().load_snapshot()
            if before.inputs.publication.recipient_instance_id != payload["recipientInstanceId"]:
                _deny()
            verified = build_rombuilder_activation_guard(sessions).require_active()
            after = FixedManagedActivationSourceV2().load_snapshot()
            receipt_sha = hashlib.sha256(after.inputs.receipt).hexdigest()
            if (
                before.inputs_sha256 != after.inputs_sha256
                or before.trust_sha256 != after.trust_sha256
                or after.inputs.publication.recipient_instance_id != payload["recipientInstanceId"]
                or verified.checkpoint.receipt_sha256 != receipt_sha
            ):
                _deny()
            expires = min(instant + ADMISSION_TTL, verified.expires_at, after.expires_at)
            expires = expires.replace(microsecond=0)
            issued = instant.replace(microsecond=0)
            if expires <= instant or issued > instant:
                _deny()
        except Exception:
            governance.finish(
                governance_context,
                trace,
                started,
                outcome="error",
                error_code="ROMBUILDER_ACTIVATION_DENIED",
            )
            _deny()

        governance.finish(
            governance_context,
            trace,
            started,
            outcome="success",
            result_summary={"activationGeneration": verified.checkpoint.generation},
        )
        response_payload = {
            "schema": "itworx.rombuilder-admission-response/v1",
            "requestSha256": hashlib.sha256(canonical_json(payload)).hexdigest(),
            "nonce": payload["nonce"],
            "activationId": verified.checkpoint.activation_id,
            "generation": verified.checkpoint.generation,
            "receiptSha256": verified.checkpoint.receipt_sha256,
            "issuedAt": _utc_text(issued),
            "expiresAt": _utc_text(expires),
        }
        return {"payload": response_payload, "mac": admission_response_mac(key, response_payload)}
    except ActivationAdmissionError:
        raise
    except Exception:
        _deny()
