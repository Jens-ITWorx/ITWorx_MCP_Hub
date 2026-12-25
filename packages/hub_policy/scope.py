"""What each project may reach, derived from the catalog the gateway publishes from."""

from __future__ import annotations

import fnmatch
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from typing import Any

# Tools the Hub answers itself. They have no connector binding to check.
CONTROL_CONNECTOR = "control"
# Protocol requests such as initialize and tools/list name no tool. The router
# labels them with its own connector type; the client binding is their scope.
PROTOCOL_CONNECTOR = "dataplane-router"


def _matches(names: Iterable[str], patterns: Iterable[str]) -> bool:
    patterns = tuple(patterns)
    return any(fnmatch.fnmatchcase(name, pattern) for name in names for pattern in patterns)


@dataclass(frozen=True)
class PackScope:
    """The part of a capability pack that decides whether it covers a tool."""

    risk_classes: frozenset[str]
    allow: tuple[str, ...]
    deny: tuple[str, ...] = ()

    def covers(self, tool: str, risk_class: str) -> bool:
        return (
            risk_class in self.risk_classes
            and _matches((tool,), self.allow)
            and not _matches((tool,), self.deny)
        )


@dataclass(frozen=True)
class ProjectScope:
    """One project environment: published tools, capability packs and bound connectors."""

    tool_patterns: tuple[str, ...]
    connectors: frozenset[str]
    packs: tuple[PackScope, ...]

    def publishes(self, names: Iterable[str]) -> bool:
        return _matches(names, self.tool_patterns)

    def pack_covers(self, tool: str, risk_class: str) -> bool:
        return any(pack.covers(tool, risk_class) for pack in self.packs)

    def binds(self, connector: str) -> bool:
        return connector == CONTROL_CONNECTOR or connector in self.connectors


@dataclass(frozen=True)
class CatalogScope:
    """Project scopes plus the names under which a gateway may publish each tool."""

    projects: Mapping[tuple[str, str], ProjectScope]
    exposed_names: Mapping[str, tuple[str, ...]] = field(default_factory=dict)

    def project(self, slug: str, environment: str) -> ProjectScope | None:
        return self.projects.get((slug, environment))

    def names(self, tool: str) -> tuple[str, ...]:
        return (tool, *self.exposed_names.get(tool, ()))

    def with_projects(
        self,
        projects: Mapping[tuple[str, str], ProjectScope],
    ) -> CatalogScope:
        """Add projects that are published outside the catalog; never replace one."""
        clash = set(projects) & set(self.projects)
        if clash:
            raise ValueError(f"project scope is already defined: {sorted(clash)}")
        return CatalogScope({**self.projects, **projects}, self.exposed_names)


def _strings(value: Any, what: str) -> tuple[str, ...]:
    if value is None:
        return ()
    if not isinstance(value, list) or not all(isinstance(item, str) and item for item in value):
        raise ValueError(f"{what} must be a list of names")
    return tuple(value)


def _slug_and_spec(document: Mapping[str, Any], what: str) -> tuple[str, Mapping[str, Any]]:
    metadata = document.get("metadata")
    spec = document.get("spec")
    slug = metadata.get("slug") if isinstance(metadata, Mapping) else None
    if not isinstance(slug, str) or not slug or not isinstance(spec, Mapping):
        raise ValueError(f"{what} catalog document is invalid")
    return slug, spec


def catalog_scope(
    *,
    projects: Sequence[Mapping[str, Any]],
    packs: Sequence[Mapping[str, Any]],
    connectors: Sequence[Mapping[str, Any]],
    tools: Sequence[Mapping[str, Any]],
) -> CatalogScope:
    """Build the scopes from catalog documents. An unknown reference is an error."""
    connector_types: dict[str, str] = {}
    for document in connectors:
        slug, spec = _slug_and_spec(document, "connector")
        connector_types[slug] = str(spec["connectorType"])

    pack_scopes: dict[str, PackScope] = {}
    for document in packs:
        slug, spec = _slug_and_spec(document, "capability pack")
        pack_scopes[slug] = PackScope(
            risk_classes=frozenset(_strings(spec.get("allowedRiskClasses"), "allowedRiskClasses")),
            allow=_strings(spec.get("toolAllowPatterns"), "toolAllowPatterns"),
            deny=_strings(spec.get("toolDenyPatterns"), "toolDenyPatterns"),
        )

    scopes: dict[tuple[str, str], ProjectScope] = {}
    for document in projects:
        slug, spec = _slug_and_spec(document, "project")
        project_packs = []
        for pack in _strings(spec.get("capabilityPacks"), "capabilityPacks"):
            if pack not in pack_scopes:
                raise ValueError(f"project {slug} uses an unknown capability pack: {pack}")
            project_packs.append(pack_scopes[pack])
        bound: dict[str, set[str]] = {}
        for binding in spec.get("connectorBindings") or ():
            reference = str(binding.get("ref"))
            if reference not in connector_types:
                raise ValueError(f"project {slug} binds an unknown connector: {reference}")
            for environment in _strings(binding.get("environments"), "binding environments"):
                bound.setdefault(environment, set()).add(connector_types[reference])
        patterns: dict[str, list[str]] = {}
        for server in spec.get("virtualServers") or ():
            patterns.setdefault(str(server.get("environment")), []).extend(
                _strings(server.get("toolAllowPatterns"), "toolAllowPatterns")
            )
        for environment, allowed in patterns.items():
            scopes[(slug, environment)] = ProjectScope(
                tool_patterns=tuple(allowed),
                connectors=frozenset(bound.get(environment, ())),
                packs=tuple(project_packs),
            )

    exposed: dict[str, tuple[str, ...]] = {}
    for spec in tools:
        names = _strings(spec.get("exposedNames"), "exposedNames")
        if names:
            exposed[str(spec["canonicalName"])] = names
    return CatalogScope(scopes, exposed)
