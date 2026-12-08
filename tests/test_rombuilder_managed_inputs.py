"""Bounded fixed-input loader checks; native filesystem cases are explicit opt-in."""

from __future__ import annotations

import base64
import copy
import hashlib
import json
import os
import stat
import struct
import sys
import tempfile
import traceback
from dataclasses import dataclass
from datetime import timedelta
from pathlib import Path
from typing import Any

import pytest

from packages.hub_runtime import rombuilder_managed_inputs as managed
from packages.hub_runtime.rombuilder_activation import ActivationReceiptError
from tests.test_rombuilder_activation_receipt_v2 import KEY, NETWORKS, NOW, payload, signed


def documents() -> tuple[dict[str, Any], dict[str, Any]]:
    return (
        {
            "schema": "itworx.rombuilder-activation-trust/v1",
            "keyId": "fixture-controller-v2",
            "algorithm": "Ed25519",
            "publicKeyBase64": base64.b64encode(KEY.public_key().public_bytes_raw()).decode(),
        },
        {
            "schema": "itworx.rombuilder-managed-inputs/v1",
            "receiptBase64": base64.b64encode(signed(payload())).decode(),
            "facts": {
                "observedAt": "2026-10-16T10:00:00Z",
                "expiresAt": "2026-10-16T10:15:00Z",
                "publication": payload()["publication"],
                "networkIds": list(NETWORKS),
            },
        },
    )


def encoded(value: Any) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":")).encode()


@dataclass
class Node:
    st_ino: int
    st_mode: int
    content: bytes = b""
    st_dev: int = 1
    st_uid: int = 0
    st_gid: int = 0
    st_nlink: int = 1
    st_mtime_ns: int = 1
    st_ctime_ns: int = 1
    st_file_attributes: int = 0
    acl: bool = False

    @property
    def st_size(self) -> int:
        return len(self.content)


class Files:
    """In-memory syscall contract double; does not replace process-wide os functions."""

    def __init__(self) -> None:
        anchor, bundle = documents()
        self.nodes = {
            "/": Node(1, stat.S_IFDIR | 0o755),
            "/run": Node(2, stat.S_IFDIR | 0o755),
            "/run/itworx": Node(3, stat.S_IFDIR | 0o755),
            "/run/itworx/rombuilder-activation": Node(4, stat.S_IFDIR | 0o755),
        }
        for index, (name, value) in enumerate(zip(managed._FILES, (anchor, bundle), strict=True)):
            self.nodes[self.path(name)] = Node(5 + index, stat.S_IFREG | 0o444, encoded(value))
        self.fds: dict[int, tuple[str, Node, int]] = {}
        self.opened = 0
        self.reads = 0
        self.support = True
        self.race: str | None = None
        self.error: str | None = None

    def path(self, leaf: str) -> str:
        return "/run/itworx/rombuilder-activation/" + leaf

    def target(self, name: str, parent: int | None) -> str:
        return name if parent is None else self.fds[parent][0].rstrip("/") + "/" + name

    def supported(self) -> None:
        if not self.support:
            raise RuntimeError("private-sentinel unsupported nofollow")

    def stat(self, name: str, parent: int | None) -> Node:
        return copy.copy(self.nodes[self.target(name, parent)])

    def open(self, name: str, parent: int | None, directory: bool) -> int:
        target = self.target(name, parent)
        self.opened += 1
        self.fds[self.opened] = target, self.nodes[target], 0
        return self.opened

    def fstat(self, fd: int) -> Node:
        return copy.copy(self.fds[fd][1])

    def acl(self, fd: int) -> None:
        if self.fds[fd][1].acl:
            raise RuntimeError("private-sentinel ACL")

    def read(self, fd: int, count: int) -> bytes:
        if self.error:
            raise RuntimeError(self.error)
        self.reads += 1
        path, node, offset = self.fds[fd]
        data = node.content[offset : offset + count]
        self.fds[fd] = path, node, offset + len(data)
        if self.race:
            race, self.race = self.race, None
            if race == "parent":
                old = self.nodes["/run/itworx/rombuilder-activation"]
                self.nodes["/run/itworx/rombuilder-activation"] = Node(99, old.st_mode)
            elif race == "leaf":
                self.nodes[path] = Node(99, node.st_mode, node.content)
            elif race == "mutate":
                node.st_ctime_ns += 1
            elif race == "acl":
                node.acl = True
        return data

    def close(self, fd: int) -> None:
        del self.fds[fd]

    def write_documents(self, anchor: dict[str, Any], bundle: dict[str, Any]) -> None:
        for name, value in zip(managed._FILES, (anchor, bundle), strict=True):
            self.nodes[self.path(name)].content = encoded(value)


@pytest.fixture
def files(monkeypatch: pytest.MonkeyPatch) -> Files:
    value = Files()
    monkeypatch.setattr(managed, "_FS", value)
    return value


def load() -> managed.ManagedActivationSnapshot:
    return managed.FixedManagedActivationSourceV2(clock=lambda: NOW).load_snapshot()


def test_fresh_pair_preserves_exact_receipt_and_independent_facts(files: Files) -> None:
    snapshot = load()
    anchor, bundle = documents()
    assert snapshot.inputs.receipt == signed(payload())
    assert (
        snapshot.inputs.publication.dataplane_image_id
        == payload()["publication"]["dataplaneImageId"]
    )
    assert snapshot.inputs.network_ids == NETWORKS
    assert snapshot.inputs_sha256 == hashlib.sha256(encoded(bundle)).hexdigest()
    assert snapshot.trust_sha256 == hashlib.sha256(encoded(anchor)).hexdigest()
    assert not files.fds
    bundle["facts"]["publication"]["dataplaneImageId"] = "sha256:" + "f" * 64
    files.write_documents(anchor, bundle)
    second = load()
    assert second.inputs_sha256 != snapshot.inputs_sha256
    assert second.inputs.receipt == snapshot.inputs.receipt  # Not inferred from receipt.
    assert files.opened == 12


@pytest.mark.parametrize(
    "field,value",
    [
        ("st_uid", 10001),
        ("st_gid", 10001),
        ("st_mode", stat.S_IFREG | 0o644),
        ("st_mode", stat.S_IFLNK | 0o444),
        ("st_mode", stat.S_IFIFO | 0o444),
        ("st_nlink", 2),
        ("st_file_attributes", 0x400),
        ("acl", True),
        ("content", b""),
        pytest.param("content", b"x" * 65537, id="oversize"),
    ],
)
@pytest.mark.parametrize("name", managed._FILES)
def test_unsafe_leaf_denies_before_read(files: Files, name: str, field: str, value: Any) -> None:
    setattr(files.nodes[files.path(name)], field, value)
    with pytest.raises(ActivationReceiptError, match="^activation_managed_inputs_invalid$"):
        load()
    assert files.reads == 0 and not files.fds


@pytest.mark.parametrize(
    "field,value",
    [
        ("st_uid", 10001),
        ("st_gid", 10001),
        ("st_mode", stat.S_IFDIR | 0o777),
        ("st_mode", stat.S_IFDIR | 0o700),
        ("st_mode", stat.S_IFLNK | 0o755),
        ("acl", True),
    ],
)
def test_unsafe_directory(files: Files, field: str, value: Any) -> None:
    setattr(files.nodes["/run/itworx/rombuilder-activation"], field, value)
    with pytest.raises(ActivationReceiptError):
        load()
    assert files.reads == 0 and not files.fds


@pytest.mark.parametrize("race", ["parent", "leaf", "mutate", "acl"])
def test_descriptor_and_path_fences_reject_races(files: Files, race: str) -> None:
    files.race = race
    with pytest.raises(ActivationReceiptError):
        load()
    assert not files.fds


def test_unsupported_nofollow_fails_before_open(files: Files) -> None:
    files.support = False
    with pytest.raises(ActivationReceiptError):
        load()
    assert files.opened == 0


def test_io_error_redaction_and_descriptor_cleanup(files: Files) -> None:
    files.error = "private-sentinel file secret"
    with pytest.raises(ActivationReceiptError) as error:
        load()
    assert "private-sentinel" not in "".join(traceback.format_exception(error.value))
    assert not files.fds


@pytest.mark.parametrize(
    "mutation",
    [
        "schema",
        "unknown",
        "facts_unknown",
        "publication_unknown",
        "dataplane_missing",
        "network_duplicate",
        "network_unsorted",
        "network_count",
        "network_upper",
        "network_type",
        "future",
        "expired",
        "zero_lease",
        "long_lease",
        "offset",
        "fraction",
        "calendar",
        "receipt_padding",
        "receipt_space",
        "receipt_oversize",
        "receipt_duplicate",
        "receipt_nan",
        "anchor_schema",
        "anchor_unknown",
        "algorithm",
        "key_id",
        "key_size",
        "key_padding",
    ],
)
def test_closed_wire_and_time_contract(files: Files, mutation: str) -> None:
    anchor, bundle = documents()
    facts = bundle["facts"]
    if mutation == "schema":
        bundle["schema"] = "v2"
    elif mutation == "unknown":
        bundle["private-sentinel"] = "secret"
    elif mutation == "facts_unknown":
        facts["unknown"] = 1
    elif mutation == "publication_unknown":
        facts["publication"]["unknown"] = 1
    elif mutation == "dataplane_missing":
        del facts["publication"]["dataplaneImageId"]
    elif mutation == "network_duplicate":
        facts["networkIds"][1] = NETWORKS[0]
    elif mutation == "network_unsorted":
        facts["networkIds"].reverse()
    elif mutation == "network_count":
        facts["networkIds"].pop()
    elif mutation == "network_upper":
        facts["networkIds"][0] = "A" * 64
    elif mutation == "network_type":
        facts["networkIds"][0] = 1
    elif mutation == "future":
        facts["observedAt"] = "2026-10-16T10:00:01Z"
    elif mutation == "expired":
        facts["expiresAt"] = facts["observedAt"] = "2026-10-16T09:59:59Z"
    elif mutation == "zero_lease":
        facts["expiresAt"] = facts["observedAt"]
    elif mutation == "long_lease":
        facts["expiresAt"] = "2026-10-16T10:15:01Z"
    elif mutation == "offset":
        facts["observedAt"] = "2026-10-16T10:00:00+00:00"
    elif mutation == "fraction":
        facts["observedAt"] = "2026-10-16T10:00:00.000Z"
    elif mutation == "calendar":
        facts["observedAt"] = "2026-02-30T10:00:00Z"
    elif mutation == "receipt_padding":
        bundle["receiptBase64"] += "="
    elif mutation.startswith("receipt_"):
        raw = {
            "receipt_space": b" " + signed(payload()),
            "receipt_oversize": b"x" * 32769,
            "receipt_duplicate": b'{"payload":{},"payload":{}}',
            "receipt_nan": b'{"payload":NaN}',
        }[mutation]
        bundle["receiptBase64"] = base64.b64encode(raw).decode()
    elif mutation == "anchor_schema":
        anchor["schema"] = "v2"
    elif mutation == "anchor_unknown":
        anchor["path"] = "/private-sentinel"
    elif mutation == "algorithm":
        anchor["algorithm"] = "RSA"
    elif mutation == "key_id":
        anchor["keyId"] = "BAD"
    elif mutation == "key_size":
        anchor["publicKeyBase64"] = base64.b64encode(b"x" * 31).decode()
    elif mutation == "key_padding":
        anchor["publicKeyBase64"] += "="
    files.write_documents(anchor, bundle)
    with pytest.raises(ActivationReceiptError, match="^activation_managed_inputs_invalid$"):
        load()


@pytest.mark.parametrize("name", managed._FILES)
@pytest.mark.parametrize("raw", [b'{"schema":1,"schema":2}', b'{"x":NaN}', b"[]", b"\xff"])
def test_strict_json(files: Files, name: str, raw: bytes) -> None:
    files.nodes[files.path(name)].content = raw
    with pytest.raises(ActivationReceiptError):
        load()


@pytest.mark.parametrize(
    "times",
    [
        (NOW, NOW - timedelta(seconds=1)),
        (NOW, NOW + timedelta(minutes=15)),
        (NOW.replace(tzinfo=None), NOW),
    ],
)
def test_clock_checked_before_and_after_read(files: Files, times: tuple[Any, Any]) -> None:
    values = iter(times)
    with pytest.raises(ActivationReceiptError):
        managed.FixedManagedActivationSourceV2(clock=lambda: next(values)).load()


_NATIVE = (
    sys.platform == "linux"
    and getattr(os, "geteuid", lambda: -1)() == 0
    and os.environ.get("ITWORX_ROM_NATIVE_FS_TESTS") == "1"
)


@pytest.mark.skipif(not _NATIVE, reason="requires explicit isolated Linux root metadata fixture")
@pytest.mark.parametrize("failure", [None, "mode", "symlink", "hardlink", "acl"])
def test_native_linux_descriptor_metadata(
    monkeypatch: pytest.MonkeyPatch, failure: str | None
) -> None:
    # Private test data under root-owned /run; never touches the production directory.
    with tempfile.TemporaryDirectory(prefix="itworx-rom-test-", dir="/run") as temporary:
        directory = Path(temporary)
        directory.chmod(0o755)
        monkeypatch.setattr(managed, "_DIRECTORY", directory.parts[1:])
        for name, value in zip(managed._FILES, documents(), strict=True):
            leaf = directory / name
            leaf.write_bytes(encoded(value))
            leaf.chmod(0o444)
        target = directory / managed._FILES[0]
        if failure == "mode":
            target.chmod(0o644)
        elif failure == "symlink":
            target.rename(directory / "saved")
            target.symlink_to(directory / "saved")
        elif failure == "hardlink":
            os.link(target, directory / "extra")
        elif failure == "acl":
            acl = struct.pack("<I", 2) + b"".join(
                struct.pack("<HHI", tag, 4, uid)
                for tag, uid in [
                    (1, 0xFFFFFFFF),
                    (2, 10001),
                    (4, 0xFFFFFFFF),
                    (16, 0xFFFFFFFF),
                    (32, 0xFFFFFFFF),
                ]
            )
            os.setxattr(target, "system.posix_acl_access", acl)
        if failure is None:
            assert load().inputs.receipt == signed(payload())
        else:
            with pytest.raises(ActivationReceiptError):
                load()


def test_initial_clock_exception_is_redacted(files: Files) -> None:
    def clock() -> Any:
        raise ActivationReceiptError("private-clock-sentinel")

    with pytest.raises(ActivationReceiptError) as error:
        managed.FixedManagedActivationSourceV2(clock=clock).load()
    assert "private-clock-sentinel" not in "".join(traceback.format_exception(error.value))
    assert files.opened == 0


def test_open_identity_race_is_rejected_and_closed(
    files: Files, monkeypatch: pytest.MonkeyPatch
) -> None:
    original = files.open

    def changed(name: str, parent: int | None, directory: bool) -> int:
        fd = original(name, parent, directory)
        if name == "managed-inputs.json":
            files.fds[fd][1].st_ino += 1
        return fd

    monkeypatch.setattr(files, "open", changed)
    with pytest.raises(ActivationReceiptError):
        load()
    assert files.reads == 0 and not files.fds


def test_ancestor_symlink_never_followed(files: Files) -> None:
    files.nodes["/run/itworx"].st_mode = stat.S_IFLNK | 0o755
    with pytest.raises(ActivationReceiptError):
        load()
    assert files.opened == 2 and not files.fds
