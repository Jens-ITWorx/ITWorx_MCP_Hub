"""Fresh fixed-path public trust inputs for managed ROMbuilder admission.

Only root provisions these files. This reader never creates paths, bootstraps a
checkpoint, derives independent facts from a receipt, or enables publication.
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
import re
import stat
import sys
from collections.abc import Callable
from contextlib import ExitStack
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from .rombuilder_activation import ActivationReceiptError, PublicationBindingV2
from .rombuilder_activation_guard import TrustedActivationInputsV2

_DIRECTORY = ("run", "itworx", "rombuilder-activation")
_FILES = ("trust-anchor.json", "managed-inputs.json")
_LIMIT = 65536


def _deny() -> None:
    raise ActivationReceiptError("activation_managed_inputs_invalid")


def _canonical(value: Any) -> bytes:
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


def _constant(_: str) -> None:
    _deny()


def _document(raw: bytes) -> dict[str, Any]:
    value = json.loads(raw.decode("utf-8"), object_pairs_hook=_pairs, parse_constant=_constant)
    if type(value) is not dict:
        _deny()
    return dict(value)


def _keys(value: dict[str, Any], expected: set[str]) -> None:
    if set(value) != expected:
        _deny()


def _base64(value: Any, *, maximum: int) -> bytes:
    if type(value) is not str or len(value) > 4 * ((maximum + 2) // 3):
        _deny()
    result = base64.b64decode(value, validate=True)
    if not result or len(result) > maximum or base64.b64encode(result).decode("ascii") != value:
        _deny()
    return result


def _time(value: Any) -> datetime:
    if (
        type(value) is not str
        or re.fullmatch(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z", value) is None
    ):
        _deny()
    return datetime.strptime(value, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=UTC)


def _utc_now() -> datetime:
    return datetime.now(UTC)


def _utc(value: datetime) -> datetime:
    if type(value) is not datetime or value.tzinfo is None or value.utcoffset() != timedelta(0):
        _deny()
    return value


def _identity(value: os.stat_result) -> tuple[int, ...]:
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


def _os_attribute(name: str) -> Any:
    return getattr(os, name)


class _LinuxFiles:
    """Module-local syscall seam; production has no caller-selectable filesystem."""

    def supported(self) -> None:
        if (
            sys.platform != "linux"
            or not hasattr(os, "O_NOFOLLOW")
            or not hasattr(os, "O_DIRECTORY")
            or not hasattr(os, "listxattr")
            or not hasattr(os, "O_CLOEXEC")
            or not hasattr(os, "O_NONBLOCK")
            or os.open not in os.supports_dir_fd
            or os.stat not in os.supports_dir_fd
            or os.stat not in os.supports_follow_symlinks
        ):
            _deny()

    def open(self, name: str, parent: int | None, directory: bool) -> int:
        flags = (
            os.O_RDONLY
            | int(_os_attribute("O_NOFOLLOW"))
            | int(_os_attribute("O_CLOEXEC"))
            | int(_os_attribute("O_NONBLOCK"))
        )
        if directory:
            flags |= int(_os_attribute("O_DIRECTORY"))
        return os.open(name, flags, dir_fd=parent)

    def stat(self, name: str, parent: int | None) -> os.stat_result:
        return os.stat(name, dir_fd=parent, follow_symlinks=False)

    def fstat(self, fd: int) -> os.stat_result:
        return os.fstat(fd)

    def acl(self, fd: int) -> None:
        # Fail closed if metadata cannot be read; never assume unsupported means absent.
        if any("acl" in name.casefold() for name in _os_attribute("listxattr")(fd)):
            _deny()

    def read(self, fd: int, count: int) -> bytes:
        return os.read(fd, count)

    def close(self, fd: int) -> None:
        os.close(fd)


_FS = _LinuxFiles()


def _metadata(info: os.stat_result, *, directory: bool, leaf: bool) -> None:
    if info.st_uid != 0 or info.st_gid != 0 or getattr(info, "st_file_attributes", 0) & 0x400:
        _deny()
    mode = stat.S_IMODE(info.st_mode)
    if directory:
        if not stat.S_ISDIR(info.st_mode) or mode & 0o7022 or (leaf and mode != 0o755):
            _deny()
    elif (
        not stat.S_ISREG(info.st_mode)
        or mode != 0o444
        or info.st_nlink != 1
        or not 1 <= info.st_size <= _LIMIT
    ):
        _deny()


def _read_pair() -> tuple[bytes, bytes]:
    _FS.supported()
    with ExitStack() as stack:
        records: list[tuple[int, str, int | None, os.stat_result]] = []

        def opened(name: str, parent: int | None, *, directory: bool, leaf: bool) -> int:
            before = _FS.stat(name, parent)
            _metadata(before, directory=directory, leaf=leaf)
            fd = _FS.open(name, parent, directory)
            stack.callback(_FS.close, fd)
            after = _FS.fstat(fd)
            if _identity(before) != _identity(after):
                _deny()
            _FS.acl(fd)
            records.append((fd, name, parent, after))
            return fd

        parent = opened("/", None, directory=True, leaf=False)
        for index, name in enumerate(_DIRECTORY):
            parent = opened(name, parent, directory=True, leaf=index == len(_DIRECTORY) - 1)
        descriptors = [opened(name, parent, directory=False, leaf=True) for name in _FILES]
        contents = []
        for fd in descriptors:
            raw = bytearray()
            while len(raw) <= _LIMIT:
                chunk = _FS.read(fd, min(8192, _LIMIT + 1 - len(raw)))
                if not chunk:
                    break
                raw.extend(chunk)
            if not 1 <= len(raw) <= _LIMIT or len(raw) != _FS.fstat(fd).st_size:
                _deny()
            contents.append(bytes(raw))
        for fd, name, captured_parent, captured in records:
            _FS.acl(fd)
            if _identity(_FS.fstat(fd)) != _identity(captured) or _identity(
                _FS.stat(name, captured_parent)
            ) != _identity(captured):
                _deny()
        return contents[0], contents[1]


@dataclass(frozen=True)
class ManagedActivationSnapshot:
    inputs: TrustedActivationInputsV2
    inputs_sha256: str
    trust_sha256: str
    observed_at: datetime
    expires_at: datetime
    checked_at: datetime


class FixedManagedActivationSourceV2:
    """Read the fixed production pair afresh; a snapshot is not continuing authority."""

    def __init__(self, *, clock: Callable[[], datetime] = _utc_now) -> None:
        self._clock = clock

    def load(self) -> TrustedActivationInputsV2:
        return self.load_snapshot().inputs

    def load_snapshot(self) -> ManagedActivationSnapshot:
        try:
            before = _utc(self._clock())
            anchor_raw, bundle_raw = _read_pair()
            anchor, bundle = _document(anchor_raw), _document(bundle_raw)
            _keys(anchor, {"schema", "keyId", "algorithm", "publicKeyBase64"})
            if (
                anchor["schema"] != "itworx.rombuilder-activation-trust/v1"
                or anchor["algorithm"] != "Ed25519"
                or type(anchor["keyId"]) is not str
                or re.fullmatch(r"[a-z0-9][a-z0-9-]{0,63}", anchor["keyId"]) is None
            ):
                _deny()
            key_bytes = _base64(anchor["publicKeyBase64"], maximum=32)
            if len(key_bytes) != 32:
                _deny()
            _keys(bundle, {"schema", "receiptBase64", "facts"})
            if bundle["schema"] != "itworx.rombuilder-managed-inputs/v1":
                _deny()
            receipt = _base64(bundle["receiptBase64"], maximum=32768)
            if _canonical(_document(receipt)) != receipt:
                _deny()
            facts = bundle["facts"]
            if type(facts) is not dict:
                _deny()
            _keys(facts, {"observedAt", "expiresAt", "publication", "networkIds"})
            observed, expires = _time(facts["observedAt"]), _time(facts["expiresAt"])
            networks = facts["networkIds"]
            if (
                type(networks) is not list
                or len(networks) != 3
                or any(
                    type(item) is not str or re.fullmatch(r"[0-9a-f]{64}", item) is None
                    for item in networks
                )
                or networks != sorted(set(networks))
            ):
                _deny()
            publication = PublicationBindingV2.model_validate(facts["publication"])
            checked = _utc(self._clock())
            if (
                checked < before
                or not observed <= before <= checked < expires
                or not timedelta(0) < expires - observed <= timedelta(minutes=15)
            ):
                _deny()
            return ManagedActivationSnapshot(
                TrustedActivationInputsV2(
                    receipt,
                    Ed25519PublicKey.from_public_bytes(key_bytes),
                    anchor["keyId"],
                    publication,
                    tuple(networks),
                ),
                hashlib.sha256(_canonical(bundle)).hexdigest(),
                hashlib.sha256(_canonical(anchor)).hexdigest(),
                observed,
                expires,
                checked,
            )
        except Exception:
            raise ActivationReceiptError("activation_managed_inputs_invalid") from None
