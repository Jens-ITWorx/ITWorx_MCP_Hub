# Error Model

## Stable categories

- `AUTHENTICATION_REQUIRED`
- `AUTHENTICATION_UNAVAILABLE`: the identity provider or the database behind it did
  not answer (HTTP 503, retryable). The token may be fine, so do not log in again;
- `TOKEN_INVALID`
- `ACCESS_DENIED`
- `PROJECT_NOT_FOUND`
- `RESOURCE_NOT_REGISTERED`
- `CONNECTOR_DISABLED`
- `CONNECTOR_UNAVAILABLE`
- `TARGET_UNAVAILABLE`
- `VALIDATION_FAILED`
- `RATE_LIMITED`
- `TIMEOUT`
- `RESULT_TOO_LARGE`
- `UPSTREAM_PROTOCOL_ERROR`
- `INTERNAL_ERROR`

## Response rules

- do not reveal whether a forbidden resource exists when that leaks scope;
- include a trace ID;
- use retryability metadata;
- keep user-facing messages useful but sanitized;
- log detailed internal exceptions only in protected logs;
- translate target-specific errors into stable categories while preserving a safe diagnostic code.
- separate `retryable` from `safeToRetry`: transient writes may be retryable only
  after their exact state is reconciled, never by blind transport replay;
- identify the failed operation and subsystem without returning target URLs,
  credentials, raw headers or stack traces;
- include expected/actual state and a bounded recovery hint when optimistic state
  changed;
- keep the stateless MCP session usable after an operation error.

Example:

```json
{
  "error": {
    "code": "CONNECTOR_UNAVAILABLE",
    "category": "transient",
    "message": "The Unraid inventory connector is temporarily unavailable.",
    "operation": "unraid.container.health",
    "subsystem": "upstream_unraid",
    "retryable": true,
    "safeToRetry": true,
    "correlationId": "...",
    "sessionId": null,
    "upstreamStatus": 503,
    "expectedState": null,
    "actualState": null,
    "recoveryHint": "Retry the unchanged read after the bounded backoff."
  }
}
```

## Tool errors

A connector reports an expected failure as a tool result with `isError: true`. The
same object is in `structuredContent` and, as JSON, in the text block:

```json
{
  "code": "INVALID_ARGUMENTS",
  "message": "knowledge.document.search arguments are invalid",
  "operation": "knowledge.document.search",
  "unknownArguments": [],
  "missingArguments": [],
  "invalidArguments": [{ "argument": "limit", "rule": "maximum", "expected": 20 }],
  "allowedArguments": ["cursor", "limit", "query", "sourceTypes"]
}
```

It is a result and not a JSON-RPC error because ContextForge passes a JSON-RPC error
on as one line of text; the code would then reach neither the model nor the audit
log. Codes shared by the connectors are `INVALID_ARGUMENTS`, `INVALID_CURSOR`,
`NOT_FOUND` and `ACCESS_DENIED`; upstream failures keep their connector prefix, such
as `GITEA_NOT_FOUND`. A rejected value is never repeated in the message. An
unexpected exception stays in the server log and reads `Error executing tool`.

## Stdio bridge

`scripts/mcp_stdio_bridge.py` answers its own failures as JSON-RPC errors with the
request id and the stable name in `error.data.code`. Notifications get no answer.

The dataplane retries only MCP protocol reads and idempotent catalogued R1 tools, once.
Connector-local Gitea GETs use at most three bounded attempts. R2, R3 and unknown
operations are never automatically retried.
