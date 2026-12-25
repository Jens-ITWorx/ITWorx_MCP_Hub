"""Shared connector SDK. Load each integration only when first requested."""

from importlib import import_module
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from .contracts import (
        ConnectorContext,
        HealthSnapshot,
        PageRequest,
        ResourcePublication,
        ResultEnvelope,
        ResultMeta,
        ToolPublication,
    )
    from .gitea import (
        FileTokenProvider,
        GiteaError,
        GiteaRepositoryRegistry,
        GiteaSettings,
        RegisteredRepository,
        StaticTokenProvider,
        decode_file_payload,
        decode_file_window,
        discover_repositories,
        latest_commit_status,
    )
    from .gitea_resilient import GiteaClient
    from .knowledge import (
        ChunkRecord,
        DeterministicChunker,
        DocumentNotFound,
        DocumentRecord,
        IndexReport,
        IndexStatus,
        InMemoryKnowledgeIndex,
        KnowledgeRefreshJob,
        ParserRegistry,
        PathEscapeError,
        RegisteredSource,
        SearchHit,
        SearchPage,
        SourceStatus,
        SourceType,
    )
    from .mobilityops import (
        DEFAULT_KNOWLEDGE_LOCALE,
        KNOWLEDGE_LOCALES,
        MobilityOpsClient,
        MobilityOpsError,
        MobilityOpsSettings,
    )
    from .mobilityops import FileTokenProvider as MobilityOpsFileTokenProvider
    from .mobilityops import StaticTokenProvider as MobilityOpsStaticTokenProvider
    from .pagination import Cursor, InvalidCursor, decode_cursor, encode_cursor
    from .redaction import (
        is_secret_like,
        normalize_text,
        redact_sensitive_text,
        safe_content,
        safe_snippet,
    )
    from .rombuilder import FileTokenProvider as ROMbuilderFileTokenProvider
    from .rombuilder import ROMbuilderClient, ROMbuilderError, ROMbuilderSettings
    from .rombuilder import StaticTokenProvider as ROMbuilderStaticTokenProvider

__all__ = [
    "ConnectorContext",
    "SourceType",
    "SourceStatus",
    "SearchPage",
    "SearchHit",
    "RegisteredSource",
    "PathEscapeError",
    "ParserRegistry",
    "KnowledgeRefreshJob",
    "InMemoryKnowledgeIndex",
    "IndexStatus",
    "IndexReport",
    "DocumentRecord",
    "DocumentNotFound",
    "DeterministicChunker",
    "ChunkRecord",
    "Cursor",
    "HealthSnapshot",
    "InvalidCursor",
    "PageRequest",
    "ResourcePublication",
    "ResultEnvelope",
    "ResultMeta",
    "ToolPublication",
    "decode_cursor",
    "encode_cursor",
    "is_secret_like",
    "normalize_text",
    "redact_sensitive_text",
    "safe_content",
    "safe_snippet",
    "FileTokenProvider",
    "GiteaClient",
    "GiteaError",
    "GiteaRepositoryRegistry",
    "GiteaSettings",
    "RegisteredRepository",
    "StaticTokenProvider",
    "decode_file_payload",
    "decode_file_window",
    "discover_repositories",
    "latest_commit_status",
    "MobilityOpsClient",
    "MobilityOpsError",
    "MobilityOpsFileTokenProvider",
    "MobilityOpsSettings",
    "MobilityOpsStaticTokenProvider",
    "KNOWLEDGE_LOCALES",
    "DEFAULT_KNOWLEDGE_LOCALE",
    "ROMbuilderClient",
    "ROMbuilderError",
    "ROMbuilderFileTokenProvider",
    "ROMbuilderSettings",
    "ROMbuilderStaticTokenProvider",
]

_EXPORTS = {
    "ConnectorContext": ("contracts", "ConnectorContext"),
    "HealthSnapshot": ("contracts", "HealthSnapshot"),
    "PageRequest": ("contracts", "PageRequest"),
    "ResourcePublication": ("contracts", "ResourcePublication"),
    "ResultEnvelope": ("contracts", "ResultEnvelope"),
    "ResultMeta": ("contracts", "ResultMeta"),
    "ToolPublication": ("contracts", "ToolPublication"),
    "FileTokenProvider": ("gitea", "FileTokenProvider"),
    "GiteaError": ("gitea", "GiteaError"),
    "GiteaRepositoryRegistry": ("gitea", "GiteaRepositoryRegistry"),
    "GiteaSettings": ("gitea", "GiteaSettings"),
    "RegisteredRepository": ("gitea", "RegisteredRepository"),
    "StaticTokenProvider": ("gitea", "StaticTokenProvider"),
    "decode_file_payload": ("gitea", "decode_file_payload"),
    "decode_file_window": ("gitea", "decode_file_window"),
    "discover_repositories": ("gitea", "discover_repositories"),
    "latest_commit_status": ("gitea", "latest_commit_status"),
    "GiteaClient": ("gitea_resilient", "GiteaClient"),
    "DEFAULT_KNOWLEDGE_LOCALE": ("mobilityops", "DEFAULT_KNOWLEDGE_LOCALE"),
    "KNOWLEDGE_LOCALES": ("mobilityops", "KNOWLEDGE_LOCALES"),
    "MobilityOpsClient": ("mobilityops", "MobilityOpsClient"),
    "MobilityOpsError": ("mobilityops", "MobilityOpsError"),
    "MobilityOpsSettings": ("mobilityops", "MobilityOpsSettings"),
    "MobilityOpsFileTokenProvider": ("mobilityops", "FileTokenProvider"),
    "MobilityOpsStaticTokenProvider": ("mobilityops", "StaticTokenProvider"),
    "Cursor": ("pagination", "Cursor"),
    "InvalidCursor": ("pagination", "InvalidCursor"),
    "decode_cursor": ("pagination", "decode_cursor"),
    "encode_cursor": ("pagination", "encode_cursor"),
    "is_secret_like": ("redaction", "is_secret_like"),
    "normalize_text": ("redaction", "normalize_text"),
    "redact_sensitive_text": ("redaction", "redact_sensitive_text"),
    "safe_content": ("redaction", "safe_content"),
    "safe_snippet": ("redaction", "safe_snippet"),
    "ROMbuilderFileTokenProvider": ("rombuilder", "FileTokenProvider"),
    "ROMbuilderClient": ("rombuilder", "ROMbuilderClient"),
    "ROMbuilderError": ("rombuilder", "ROMbuilderError"),
    "ROMbuilderSettings": ("rombuilder", "ROMbuilderSettings"),
    "ROMbuilderStaticTokenProvider": ("rombuilder", "StaticTokenProvider"),
    "ChunkRecord": ("knowledge", "ChunkRecord"),
    "DeterministicChunker": ("knowledge", "DeterministicChunker"),
    "DocumentNotFound": ("knowledge", "DocumentNotFound"),
    "DocumentRecord": ("knowledge", "DocumentRecord"),
    "IndexReport": ("knowledge", "IndexReport"),
    "IndexStatus": ("knowledge", "IndexStatus"),
    "InMemoryKnowledgeIndex": ("knowledge", "InMemoryKnowledgeIndex"),
    "KnowledgeRefreshJob": ("knowledge", "KnowledgeRefreshJob"),
    "ParserRegistry": ("knowledge", "ParserRegistry"),
    "PathEscapeError": ("knowledge", "PathEscapeError"),
    "RegisteredSource": ("knowledge", "RegisteredSource"),
    "SearchHit": ("knowledge", "SearchHit"),
    "SearchPage": ("knowledge", "SearchPage"),
    "SourceStatus": ("knowledge", "SourceStatus"),
    "SourceType": ("knowledge", "SourceType"),
}


def __getattr__(name: str) -> Any:
    try:
        module, symbol = _EXPORTS[name]
    except KeyError:
        raise AttributeError(f"module {__name__!r} has no attribute {name!r}") from None
    value = getattr(import_module(f".{module}", __name__), symbol)
    globals()[name] = value
    return value


def __dir__() -> list[str]:
    return sorted(set(globals()).union(__all__))
