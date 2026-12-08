"""Catalog file loading, JSON Schema validation, and safe normalization."""

from __future__ import annotations

import copy
import hashlib
import json
import re
from functools import lru_cache
from pathlib import Path
from typing import Any, cast
from urllib.parse import urlsplit

import yaml  # type: ignore[import-untyped]
from jsonschema import Draft202012Validator, RefResolver  # type: ignore[import-untyped]
from pydantic import AnyHttpUrl, BaseModel, ConfigDict, TypeAdapter, ValidationError

from services.control_api.contextforge.models import GatewayDesiredState

from .models import CatalogDocument, CatalogIssue, CatalogSource, CatalogState, ValidationReport

SCHEMA_BY_DIRECTORY = {
    "workspaces": "workspace.schema.json",
    "projects": "project.schema.json",
    "connectors": "connector-manifest.schema.json",
    "capability-packs": "capability-pack.schema.json",
    "policies": "policy.schema.json",
    "prompts": "prompt-manifest.schema.json",
    "resources": "resource-manifest.schema.json",
    "tools": "tool-manifest.schema.json",
}
ALLOWED_REFERENCE = re.compile(
    r"^(?:docker-secret|service-identity|authentik-client|config)://[^\s]+$"
)
SENSITIVE_KEY = re.compile(
    r"(?:password|secret|token|private[_-]?key|credential|authorization|cookie)", re.I
)


_YAML_LOADER = getattr(yaml, "CSafeLoader", yaml.SafeLoader)


@lru_cache(maxsize=4096)
def _parsed(text: str) -> Any:
    return yaml.load(text, Loader=_YAML_LOADER)  # noqa: S506 - only SafeLoader or CSafeLoader


def load_document(path: Path) -> Any:
    """Return a private copy of the parsed file; each distinct content is parsed once."""

    return copy.deepcopy(_parsed(path.read_text(encoding="utf-8")))


class _Envelope(BaseModel):
    model_config = ConfigDict(extra="forbid")

    apiVersion: str
    kind: str
    metadata: dict[str, Any]
    spec: dict[str, Any]


def _canonical(value: Any) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


def _pointer(parts: list[Any]) -> str:
    escaped = [str(part).replace("~", "~0").replace("/", "~1") for part in parts]
    return "/" + "/".join(escaped) if escaped else "/"


class CatalogLoader:
    """Loads only the configured catalog root; caller-controlled paths are rejected."""

    def __init__(
        self,
        catalog_root: Path,
        *,
        schema_root: Path | None = None,
        public_base_url: str = "https://mcp.example.com",
    ) -> None:
        self.root = catalog_root.resolve()
        self.schema_root = (schema_root or self.root.parent / "contracts" / "schemas").resolve()
        self.public_base_url = str(TypeAdapter(AnyHttpUrl).validate_python(public_base_url)).rstrip(
            "/"
        )

    def _issue(self, code: str, message: str, path: Path, pointer: str = "/") -> CatalogIssue:
        return CatalogIssue(
            code=code,
            message=message,
            source=CatalogSource(file=path.relative_to(self.root).as_posix(), pointer=pointer),
        )

    def _secret_issues(
        self, value: Any, path: Path, pointer_parts: list[Any], key: str | None = None
    ) -> list[CatalogIssue]:
        issues: list[CatalogIssue] = []
        pointer = _pointer(pointer_parts)
        if isinstance(value, dict):
            for child_key, child_value in value.items():
                issues.extend(
                    self._secret_issues(
                        child_value, path, [*pointer_parts, child_key], str(child_key)
                    )
                )
        elif isinstance(value, list):
            for index, child_value in enumerate(value):
                issues.extend(self._secret_issues(child_value, path, [*pointer_parts, index], key))
        elif isinstance(value, str):
            parsed = urlsplit(value)
            if parsed.username is not None or parsed.password is not None:
                issues.append(
                    self._issue(
                        "secret_value", "catalog URLs must not contain userinfo", path, pointer
                    )
                )
            if (
                key
                and SENSITIVE_KEY.search(key)
                and value
                and not ALLOWED_REFERENCE.fullmatch(value)
            ):
                issues.append(
                    self._issue(
                        "secret_value",
                        "secret-bearing fields must contain a reference URI, not a value",
                        path,
                        pointer,
                    )
                )
        return issues

    def _safe_payload(self, value: Any, key: str | None = None) -> Any:
        if isinstance(value, dict):
            return {
                str(child_key): self._safe_payload(child_value, str(child_key))
                for child_key, child_value in value.items()
            }
        if isinstance(value, list):
            return [self._safe_payload(child_value, key) for child_value in value]
        if isinstance(value, str):
            if key and SENSITIVE_KEY.search(key) and not ALLOWED_REFERENCE.fullmatch(value):
                return "<redacted>"
            parsed = urlsplit(value)
            if parsed.username is not None or parsed.password is not None:
                return "<redacted-url>"
        return value

    def _schema(self, schema_name: str) -> dict[str, Any]:
        return cast(
            dict[str, Any], json.loads((self.schema_root / schema_name).read_text(encoding="utf-8"))
        )

    def _schema_store(self) -> dict[str, Any]:
        store: dict[str, Any] = {}
        for schema_path in self.schema_root.glob("*.schema.json"):
            schema = cast(dict[str, Any], json.loads(schema_path.read_text(encoding="utf-8")))
            schema_id = schema.get("$id")
            if isinstance(schema_id, str):
                store[schema_id] = schema
        return store

    def load(self) -> ValidationReport:
        issues: list[CatalogIssue] = []
        documents: list[CatalogDocument] = []
        source_files: list[str] = []
        seen: set[tuple[str, str]] = set()
        schema_store: dict[str, Any] | None = None
        # One validator per schema for this load; a catalog has hundreds of documents
        # but only a handful of schemas, and the schema files are read once per load.
        validators: dict[str, Draft202012Validator] = {}
        if not self.root.is_dir():
            return ValidationReport(
                valid=False,
                issues=(
                    self._issue("catalog_root_missing", "catalog root does not exist", self.root),
                ),
            )
        for path in sorted(self.root.rglob("*")):
            if not path.is_file() or path.suffix.lower() not in {".yaml", ".yml", ".json"}:
                continue
            relative = path.relative_to(self.root)
            directory = relative.parts[0] if relative.parts else ""
            schema_name = SCHEMA_BY_DIRECTORY.get(directory)
            if schema_name is None:
                issues.append(
                    self._issue(
                        "unsupported_catalog_path",
                        "catalog file is outside a supported catalog directory",
                        path,
                    )
                )
                continue
            source_files.append(relative.as_posix())
            try:
                raw = load_document(path)
            except (OSError, yaml.YAMLError) as exc:
                issues.append(
                    self._issue(
                        "parse_error",
                        f"catalog document could not be parsed: {type(exc).__name__}",
                        path,
                    )
                )
                continue
            if not isinstance(raw, dict):
                issues.append(
                    self._issue("document_type", "catalog document must be an object", path)
                )
                continue
            issues.extend(self._secret_issues(raw, path, []))
            validator = validators.get(schema_name)
            if validator is None:
                schema = self._schema(schema_name)
                if schema_store is None:
                    schema_store = self._schema_store()
                resolver = RefResolver.from_schema(schema, store=schema_store)
                validator = Draft202012Validator(schema, resolver=resolver)
                validators[schema_name] = validator
            for error in sorted(
                validator.iter_errors(raw),
                key=lambda item: list(item.path),
            ):
                issues.append(
                    self._issue(
                        "schema_error",
                        error.message[:480],
                        path,
                        _pointer(list(error.absolute_path)),
                    )
                )
            try:
                envelope = _Envelope.model_validate(raw)
                metadata = envelope.metadata
                slug = metadata.get("slug")
                name = metadata.get("name")
                if not isinstance(slug, str) or not isinstance(name, str):
                    raise ValueError("metadata.name and metadata.slug are required")
                identity = (envelope.kind, slug)
                if identity in seen:
                    issues.append(
                        self._issue(
                            "duplicate_identity",
                            f"duplicate catalog identity {envelope.kind}/{slug}",
                            path,
                            "/metadata/slug",
                        )
                    )
                seen.add(identity)
                documents.append(
                    CatalogDocument(
                        kind=envelope.kind,
                        name=name,
                        slug=slug,
                        payload=self._safe_payload(raw),
                        source=CatalogSource(file=relative.as_posix()),
                    )
                )
            except (ValidationError, ValueError) as exc:
                issues.append(self._issue("typed_validation", str(exc).splitlines()[0][:480], path))
        issues.extend(self._cross_reference_issues(documents))
        if issues:
            return ValidationReport(
                valid=False,
                documents=tuple(sorted(documents, key=lambda item: (item.kind, item.slug))),
                issues=tuple(issues),
                source_files=tuple(source_files),
            )
        documents_tuple = tuple(sorted(documents, key=lambda item: (item.kind, item.slug)))
        gateways = self._gateway_desired(documents_tuple)
        gateway_slugs = [gateway.slug for gateway in gateways]
        if len(gateway_slugs) != len(set(gateway_slugs)):
            duplicate = next(slug for slug in gateway_slugs if gateway_slugs.count(slug) > 1)
            issue = self._issue(
                "duplicate_gateway_identity",
                f"duplicate virtual server gateway identity {duplicate}",
                self.root / documents_tuple[0].source.file,
                "/spec/virtualServers",
            )
            return ValidationReport(
                valid=False,
                documents=documents_tuple,
                issues=(issue,),
                source_files=tuple(source_files),
            )
        desired_material = {
            "documents": [document.payload for document in documents_tuple],
            "gateways": [item.model_dump(mode="json") for item in gateways],
        }
        desired_hash = hashlib.sha256(_canonical(desired_material).encode("utf-8")).hexdigest()
        return ValidationReport(
            valid=True,
            desired_hash=desired_hash,
            documents=documents_tuple,
            source_files=tuple(source_files),
        )

    def state(self) -> CatalogState:
        report = self.load()
        if not report.valid or report.desired_hash is None:
            raise ValueError(
                "catalog is invalid: " + "; ".join(issue.message for issue in report.issues[:5])
            )
        gateways = self._gateway_desired(report.documents)
        return CatalogState(
            documents=report.documents,
            gateways=gateways,
            desired_hash=report.desired_hash,
            source_files=report.source_files,
        )

    def _cross_reference_issues(self, documents: list[CatalogDocument]) -> list[CatalogIssue]:
        known = {(document.kind, document.slug) for document in documents}
        issues: list[CatalogIssue] = []
        for document in documents:
            if document.kind != "Project":
                continue
            spec = document.payload["spec"]
            for field, kind in (
                ("capabilityPacks", "CapabilityPack"),
                ("connectorBindings", "ConnectorTemplate"),
            ):
                values = spec.get(field, [])
                refs = [
                    value
                    if isinstance(value, str)
                    else value.get("ref")
                    if isinstance(value, dict)
                    else None
                    for value in values
                ]
                for ref in refs:
                    if isinstance(ref, str) and (kind, ref) not in known:
                        issues.append(
                            self._issue(
                                "missing_reference",
                                f"{field} references unknown {kind}/{ref}",
                                self.root / document.source.file,
                                f"/spec/{field}",
                            )
                        )
        return issues

    def _gateway_desired(
        self, documents: tuple[CatalogDocument, ...]
    ) -> tuple[GatewayDesiredState, ...]:
        projects = [document for document in documents if document.kind == "Project"]
        result: list[GatewayDesiredState] = []
        for project in projects:
            spec = project.payload["spec"]
            for virtual_server in spec["virtualServers"]:
                endpoint = virtual_server["endpointAlias"]
                url = f"{self.public_base_url}{endpoint}"
                result.append(
                    GatewayDesiredState.model_validate(
                        {
                            "slug": virtual_server["slug"],
                            "url": url,
                            "description": (
                                f"{project.name} {virtual_server['environment']} virtual server"
                            ),
                            "transport": "STREAMABLEHTTP",
                            "enabled": True,
                        }
                    )
                )
        return tuple(sorted(result, key=lambda item: item.slug))
