"""Verify a frozen Git archive without inventing a checkout or CI identity."""

from __future__ import annotations

import hashlib
import os
import re
import stat
import sys
from pathlib import Path

MAX_FILES = 10_000
MAX_FILE_BYTES = 16 * 1024**2
MAX_TOTAL_BYTES = 256 * 1024**2
MAX_DEPTH = 32
MAX_NODES = 20_000
PROTECTED_ROOT = Path("/controller-hub-releases/releases")
ATTRIBUTES_SHA256 = "65bc0dad1d0a01b885b33931ee2630c9e15a8e44ddbf0198bcb1869fe6c8ac3d"
RETAINED_BYTES = "evidence/WP-400/database-image-candidate-20261003/"


class SourceRejected(ValueError):
    """Only bounded diagnostic codes leave the source verifier."""


def _fingerprint(value: os.stat_result) -> tuple[int, ...]:
    return (
        value.st_dev,
        value.st_ino,
        value.st_mode,
        value.st_uid,
        value.st_gid,
        value.st_nlink,
        value.st_size,
        value.st_mtime_ns,
    )


def _metadata(path: Path, *, root_owned: bool) -> os.stat_result:
    value = path.lstat()
    if not (stat.S_ISREG(value.st_mode) or stat.S_ISDIR(value.st_mode)):
        raise SourceRejected("controller_source_node_invalid")
    if stat.S_ISREG(value.st_mode) and value.st_nlink != 1:
        raise SourceRejected("controller_source_hardlink_invalid")
    if root_owned:
        if value.st_uid != 0 or value.st_gid != 0 or value.st_mode & 0o022:
            raise SourceRejected("controller_source_ownership_invalid")
        if not hasattr(os, "listxattr"):
            raise SourceRejected("controller_source_acl_unavailable")
        attributes = os.listxattr(path, follow_symlinks=False)
        if any(name.startswith("system.posix_acl_") for name in attributes):
            raise SourceRejected("controller_source_acl_invalid")
    return value


def git_tree_id(root: Path, *, require_root_owner: bool = True) -> str:
    """Hash every actual file and mode; no exclusions or metadata-only trust."""
    root = Path(root)
    initial = _metadata(root, root_owned=require_root_owner)
    if not stat.S_ISDIR(initial.st_mode):
        raise SourceRejected("controller_source_root_invalid")
    attributes = root / ".gitattributes"
    _metadata(attributes, root_owned=require_root_owner)
    if hashlib.sha256(attributes.read_bytes()).hexdigest() != ATTRIBUTES_SHA256:
        raise SourceRejected("controller_source_attributes_unreviewed")
    files = total = nodes = 0

    def visit(directory: Path, depth: int) -> bytes:
        nonlocal files, total, nodes
        before = _metadata(directory, root_owned=require_root_owner)
        if depth > MAX_DEPTH or before.st_dev != initial.st_dev:
            raise SourceRejected("controller_source_directory_bound")
        entries: list[tuple[bytes, bytes, bytes]] = []
        for child in directory.iterdir():
            nodes += 1
            if nodes > MAX_NODES:
                raise SourceRejected("controller_source_node_bound")
            name = child.name.encode("utf-8")
            if (
                len(name) > 255
                or name in {b".git", b".", b".."}
                or (name == b".gitattributes" and child != attributes)
            ):
                raise SourceRejected("controller_source_name_invalid")
            value = _metadata(child, root_owned=require_root_owner)
            if value.st_dev != initial.st_dev:
                raise SourceRejected("controller_source_device_changed")
            if stat.S_ISDIR(value.st_mode):
                identifier = visit(child, depth + 1)
                mode, ordering = b"40000", name + b"/"
            else:
                files += 1
                total += value.st_size
                if files > MAX_FILES or value.st_size > MAX_FILE_BYTES or total > MAX_TOTAL_BYTES:
                    raise SourceRejected("controller_source_file_bound")
                # SHA-1 is the existing Git object format, not a new security seal.
                windows_text = child.suffix in {".ps1", ".bat", ".cmd"} and not child.relative_to(
                    root
                ).as_posix().startswith(RETAINED_BYTES)
                blob = hashlib.sha1(usedforsecurity=False)
                normalized = bytearray()
                if not windows_text:
                    blob.update(f"blob {value.st_size}\0".encode("ascii"))
                flags = os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOFOLLOW", 0)
                descriptor = os.open(child, flags)
                with os.fdopen(descriptor, "rb") as stream:
                    if _fingerprint(os.fstat(stream.fileno())) != _fingerprint(value):
                        raise SourceRejected("controller_source_file_changed")
                    read = 0
                    while chunk := stream.read(1024 * 1024):
                        read += len(chunk)
                        if read > value.st_size:
                            raise SourceRejected("controller_source_file_changed")
                        if windows_text:
                            normalized.extend(chunk)
                        else:
                            blob.update(chunk)
                    if read != value.st_size or _fingerprint(
                        os.fstat(stream.fileno())
                    ) != _fingerprint(value):
                        raise SourceRejected("controller_source_file_changed")
                if _fingerprint(child.lstat()) != _fingerprint(value):
                    raise SourceRejected("controller_source_file_changed")
                if windows_text:
                    # Only these three conversions exist in the hash-pinned
                    # attributes policy. Retained evidence is explicitly -text.
                    raw = bytes(normalized).replace(b"\r\n", b"\n")
                    blob.update(f"blob {len(raw)}\0".encode("ascii"))
                    blob.update(raw)
                identifier = blob.digest()
                mode = b"100755" if value.st_mode & 0o111 else b"100644"
                ordering = name
            entries.append((ordering, mode + b" " + name + b"\0", identifier))
        if _fingerprint(directory.lstat()) != _fingerprint(before):
            raise SourceRejected("controller_source_directory_changed")
        payload = b"".join(header + identifier for _, header, identifier in sorted(entries))
        tree = hashlib.sha1(usedforsecurity=False)
        tree.update(f"tree {len(payload)}\0".encode("ascii"))
        tree.update(payload)
        return tree.digest()

    return visit(root, 0).hex()


def validate_source_tree(root: Path, expected_tree: str, *, require_root_owner: bool = True) -> str:
    if not isinstance(expected_tree, str) or re.fullmatch("[0-9a-f]{40}", expected_tree) is None:
        raise SourceRejected("controller_source_expected_tree_invalid")
    root = Path(root)
    ancestors: dict[Path, tuple[int, ...]] = {}
    if require_root_owner:
        if (
            root.parent != PROTECTED_ROOT
            or re.fullmatch("[0-9a-f]{40}", root.name) is None
            or root.resolve(strict=True) != root
        ):
            raise SourceRejected("controller_source_context_invalid")
        for parent in (PROTECTED_ROOT.parent, PROTECTED_ROOT):
            value = _metadata(parent, root_owned=True)
            if not stat.S_ISDIR(value.st_mode):
                raise SourceRejected("controller_source_ancestor_invalid")
            ancestors[parent] = _fingerprint(value)
    actual = git_tree_id(root, require_root_owner=require_root_owner)
    for parent, fingerprint in ancestors.items():
        if _fingerprint(_metadata(parent, root_owned=True)) != fingerprint:
            raise SourceRejected("controller_source_ancestor_changed")
    if actual != expected_tree:
        raise SourceRejected("controller_source_tree_mismatch")
    return actual


def main() -> int:
    try:
        source = Path(__file__).absolute().parents[1]
        get_euid = getattr(os, "geteuid", None)
        if (
            len(sys.argv) != 2
            or os.name != "posix"
            or not callable(get_euid)
            or get_euid() != 0
            or source.parent != PROTECTED_ROOT
            or re.fullmatch("[0-9a-f]{40}", source.name) is None
            or source.name != os.environ.get("APPOPS_SOURCE_REVISION")
            or source.resolve(strict=True) != source
        ):
            raise SourceRejected("controller_source_context_invalid")
        print(validate_source_tree(source, sys.argv[1]))
        return 0
    except (OSError, ValueError):
        print("controller source denied: frozen source verification failed", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
