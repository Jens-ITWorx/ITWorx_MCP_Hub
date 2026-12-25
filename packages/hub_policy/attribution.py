"""Work attribution: which repository, branch, PR and commit a tool call touched.

Tool manifests name the input arguments that carry these values. Only those
values are extracted, each is checked against a pattern, and anything that
fails a check is dropped. Attribution never makes a call fail.
"""

from __future__ import annotations

import re
from collections.abc import Mapping
from typing import Any
from urllib.parse import unquote, urlparse

from pydantic import BaseModel, ConfigDict, Field

_FALLBACK_PATTERN = r"^[A-Za-z0-9][A-Za-z0-9._/-]{0,299}$"
_COMMIT_SHA = re.compile(r"^[0-9a-f]{40}$")
# The Gitea connector also resolves "owner/name"; a ref-only input pattern would drop it.
_OWNER_NAME = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9_.-]{0,99}/[A-Za-z0-9_][A-Za-z0-9_.-]{0,99}$")
_URI_REPOSITORY = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")
# audit_events.pull_request is a 32-bit integer; larger values must not reach it.
MAX_PULL_REQUEST = 2_147_483_647
_MANIFEST_KEYS = {
    "repository": "repository",
    "branch": "branch",
    "pullRequest": "pull_request",
    "commit": "commit",
    "ref": "ref",
    "fileUri": "file_uri",
}


class ToolAttribution(BaseModel):
    """Which input argument of one tool carries which attribution field."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    repository: str | None = None
    branch: str | None = None
    pull_request: str | None = None
    commit: str | None = None
    ref: str | None = None
    file_uri: str | None = None
    patterns: Mapping[str, str] = Field(default_factory=dict)


class WorkAttribution(BaseModel):
    """The checked attribution values of one call."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    repository_ref: str | None = Field(default=None, max_length=300)
    branch: str | None = Field(default=None, max_length=300)
    pull_request: int | None = Field(default=None, ge=1, le=MAX_PULL_REQUEST)
    commit_sha: str | None = Field(default=None, pattern=r"^[0-9a-f]{40}$")


def _checked_text(
    mapping: ToolAttribution, name: str | None, arguments: Mapping[str, Any]
) -> str | None:
    if name is None:
        return None
    value = arguments.get(name)
    if not isinstance(value, str):
        return None
    try:
        matched = re.fullmatch(mapping.patterns.get(name, _FALLBACK_PATTERN), value)
    except re.error:
        return None
    if matched is None or len(value) > 300:
        return None
    return value


def _checked_repository(
    mapping: ToolAttribution, name: str | None, arguments: Mapping[str, Any]
) -> str | None:
    checked = _checked_text(mapping, name, arguments)
    if checked is not None or name is None:
        return checked
    value = arguments.get(name)
    if isinstance(value, str) and _OWNER_NAME.fullmatch(value):
        return value
    return None


def _repository_of_file_uri(name: str | None, arguments: Mapping[str, Any]) -> str | None:
    """The repository segment of an itworx-git://<project>/<repository>/<path> URI."""
    value = arguments.get(name) if name is not None else None
    if not isinstance(value, str) or len(value) > 2048:
        return None
    try:
        parsed = urlparse(value)
    except ValueError:
        return None
    if (
        parsed.scheme != "itworx-git"
        or parsed.query
        or parsed.fragment
        or parsed.username
        or parsed.password
    ):
        return None
    segments = [unquote(part) for part in parsed.path.split("/") if part]
    if len(segments) < 2 or not _URI_REPOSITORY.fullmatch(segments[0]):
        return None
    return segments[0]


def _checked_pull_request(name: str | None, arguments: Mapping[str, Any]) -> int | None:
    if name is None:
        return None
    value = arguments.get(name)
    if isinstance(value, bool) or not isinstance(value, int) or not 1 <= value <= MAX_PULL_REQUEST:
        return None
    return value


def extract_attribution(
    mapping: ToolAttribution, arguments: Mapping[str, Any]
) -> WorkAttribution | None:
    repository = _checked_repository(mapping, mapping.repository, arguments)
    if repository is None:
        repository = _repository_of_file_uri(mapping.file_uri, arguments)
    branch = _checked_text(mapping, mapping.branch, arguments)
    commit = _checked_text(mapping, mapping.commit, arguments)
    commit_sha = commit if commit is not None and _COMMIT_SHA.fullmatch(commit) else None
    ref = _checked_text(mapping, mapping.ref, arguments)
    if ref is not None:
        if _COMMIT_SHA.fullmatch(ref):
            commit_sha = commit_sha or ref
        elif branch is None:
            branch = ref
    pull_request = _checked_pull_request(mapping.pull_request, arguments)
    if repository is None and branch is None and pull_request is None and commit_sha is None:
        return None
    return WorkAttribution(
        repository_ref=repository,
        branch=branch,
        pull_request=pull_request,
        commit_sha=commit_sha,
    )


def tool_attribution_from_spec(spec: Mapping[str, Any]) -> ToolAttribution | None:
    declared = spec.get("attribution")
    if not isinstance(declared, Mapping) or not declared:
        return None
    input_schema = spec.get("inputSchema")
    properties = input_schema.get("properties", {}) if isinstance(input_schema, Mapping) else {}
    fields: dict[str, str] = {}
    patterns: dict[str, str] = {}
    for manifest_key, argument in declared.items():
        field = _MANIFEST_KEYS.get(manifest_key)
        if field is None or not isinstance(argument, str):
            raise ValueError(f"tool attribution key is invalid: {manifest_key}")
        fields[field] = argument
        schema = properties.get(argument) if isinstance(properties, Mapping) else None
        if isinstance(schema, Mapping) and isinstance(schema.get("pattern"), str):
            patterns[argument] = schema["pattern"]
    return ToolAttribution(**fields, patterns=patterns)
