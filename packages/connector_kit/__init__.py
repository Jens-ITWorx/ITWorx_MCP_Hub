"""Shared connector SDK primitives."""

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
    latest_commit_status,
)
from .gitea_resilient import GiteaClient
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
