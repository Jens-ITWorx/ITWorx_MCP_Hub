"""Operator-owned, exact-identity merge policy; never a tool-call argument."""

from __future__ import annotations

import hashlib
import json
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from types import MappingProxyType
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator

from packages.connector_kit import GiteaError, RegisteredRepository


class GiteaMergePolicy(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True, strict=True)

    owner: str = Field(pattern=r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,119}$")
    name: str = Field(pattern=r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,119}$")
    repository_id: int = Field(gt=0, le=2**63 - 1)
    default_branch: str = Field(pattern=r"^[A-Za-z0-9][A-Za-z0-9._/-]{0,299}$")
    validation_mode: Literal["ci_v1", "protected_source"]
    # Optional controller pre-merge check required on the exact PR head.
    required_status_context: Literal["AppOps verify / pr"] | None = None

    @field_validator("default_branch")
    @classmethod
    def safe_branch(cls, value: str) -> str:
        if (
            ".." in value
            or "//" in value
            or value.endswith(("/", "."))
            or any(part.startswith(".") or part.endswith(".lock") for part in value.split("/"))
        ):
            raise ValueError("merge policy branch is invalid")
        return value

    @property
    def identity(self) -> str:
        return f"{self.owner}/{self.name}".casefold()

    @property
    def digest(self) -> str:
        # exclude_none keeps the digest of policies predating optional fields.
        canonical = json.dumps(
            self.model_dump(exclude_none=True), sort_keys=True, separators=(",", ":")
        )
        return hashlib.sha256(canonical.encode()).hexdigest()


class MergePolicyRegistry:
    def __init__(self, policies: Sequence[GiteaMergePolicy] = ()) -> None:
        if len(policies) > 256:
            raise ValueError("merge policy inventory exceeds its bound")
        rows: dict[str, GiteaMergePolicy] = {}
        identifiers: set[int] = set()
        for policy in policies:
            if (
                not isinstance(policy, GiteaMergePolicy)
                or policy.identity in rows
                or policy.repository_id in identifiers
            ):
                raise ValueError("merge policy inventory has conflicting identities")
            rows[policy.identity] = policy
            identifiers.add(policy.repository_id)
        self._policies = MappingProxyType(rows)

    def is_configured(self, repository: RegisteredRepository) -> bool:
        return repository.qualified_name.casefold() in self._policies

    @property
    def policies(self) -> tuple[GiteaMergePolicy, ...]:
        return tuple(self._policies.values())

    def resolve(
        self, repository: RegisteredRepository, metadata: Mapping[str, Any]
    ) -> GiteaMergePolicy | None:
        policy = self._policies.get(repository.qualified_name.casefold())
        if policy is None:
            return None
        drifted = policy_drift(policy, metadata)
        if drifted:
            raise GiteaError(
                "GITEA_MERGE_POLICY_MISMATCH",
                "operator merge policy identity changed; drifted field(s): " + ", ".join(drifted),
                expected_state="pinned-identity",
                actual_state="drifted:" + ",".join(drifted),
                recovery_hint=_recovery_hint(drifted),
            )
        return policy

    def drift_report(
        self, fetch: Callable[[GiteaMergePolicy], Mapping[str, Any]]
    ) -> dict[str, Any]:
        """Compare every pinned policy with authenticated Gitea metadata, read-only.

        Reports repository names and drifted field names only; never metadata values,
        upstream messages or credentials. A lookup failure is reported by its stable
        connector error code. This never re-pins, widens or relaxes a policy.
        """

        drifted: list[dict[str, Any]] = []
        unverified: list[dict[str, str]] = []
        for policy in self.policies:
            repository = f"{policy.owner}/{policy.name}"
            try:
                fields = policy_drift(policy, fetch(policy))
            except GiteaError as error:
                unverified.append({"repository": repository, "code": error.code})
                continue
            except Exception:  # noqa: BLE001 - a probe never surfaces raw exceptions.
                unverified.append({"repository": repository, "code": "GITEA_UNAVAILABLE"})
                continue
            if fields:
                drifted.append({"repository": repository, "fields": list(fields)})
        if not self._policies:
            status = "NOT_CONFIGURED"
        elif drifted:
            status = "DRIFT"
        elif unverified:
            status = "UNVERIFIED"
        else:
            status = "READY"
        return {
            "status": status,
            "checkedPolicies": len(self._policies),
            "driftedRepositories": drifted,
            "unverifiedRepositories": unverified,
            "source": "GITEA_MERGE_VALIDATION_POLICIES_JSON",
        }


# Ordered identity fields; names (not values) are safe to surface to operators.
DRIFT_FIELDS = ("repository_id", "owner", "name", "full_name", "default_branch")


def policy_drift(policy: GiteaMergePolicy, metadata: Mapping[str, Any]) -> tuple[str, ...]:
    """Return the names of pinned identity fields that differ from Gitea metadata."""

    owner = metadata.get("owner")
    repository_id = metadata.get("id")
    checks = {
        "repository_id": type(repository_id) is not int or repository_id != policy.repository_id,
        "owner": not isinstance(owner, dict)
        or str(owner.get("login", "")).casefold() != policy.owner.casefold(),
        "name": str(metadata.get("name", "")).casefold() != policy.name.casefold(),
        "full_name": str(metadata.get("full_name", "")).casefold() != policy.identity,
        "default_branch": metadata.get("default_branch") != policy.default_branch,
    }
    return tuple(field for field in DRIFT_FIELDS if checks[field])


def _recovery_hint(drifted: Sequence[str]) -> str:
    if set(drifted) == {"default_branch"}:
        return (
            "the repository default branch no longer matches the pinned policy; an operator "
            "must correct default_branch in GITEA_MERGE_VALIDATION_POLICIES_JSON and promote "
            "the connector configuration (see GITEA_CONNECTOR_RUNTIME.md)"
        )
    return (
        "the repository identity no longer matches the pinned policy; it is never "
        "auto-trusted: an operator must verify the repository and replace the policy entry"
    )


def parse_merge_policies(raw: str) -> tuple[GiteaMergePolicy, ...]:
    """Parse managed configuration without echoing malformed values or secrets."""

    def unique_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        value: dict[str, Any] = {}
        for key, item in pairs:
            if key in value:
                raise ValueError("duplicate key")
            value[key] = item
        return value

    try:
        if len(raw.encode()) > 65536:
            raise ValueError("too large")
        value = json.loads(raw, object_pairs_hook=unique_object)
        if not isinstance(value, list) or len(value) > 256:
            raise ValueError("invalid inventory")
        policies = tuple(GiteaMergePolicy.model_validate(row) for row in value)
        MergePolicyRegistry(policies)
        return policies
    except (ValueError, TypeError):
        raise ValueError("GITEA_MERGE_VALIDATION_POLICIES_JSON is invalid") from None


@dataclass(frozen=True)
class MergeEligibility:
    repository: RegisteredRepository
    base_sha: str
    base_ref: str
    validation_run_id: int | None
    validation_mode: Literal["ci_v1", "protected_source"] = "ci_v1"
    validation_policy_digest: str | None = None
    required_status_context: str | None = None
    heavy_job_slot: str = "disabled"
    heavy_job_slot_reason: str | None = None
