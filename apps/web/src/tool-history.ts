/** Browser-local history contains only the identifiers needed to reopen a
 * tool's project scope. Invocation arguments, output and error text stay out
 * of storage. */
export const TOOL_HISTORY_KEY = "itworx-tool-history-v1";
export const TOOL_HISTORY_EVENT = "itworx:tool-history-updated";
export const MAX_TOOL_RUNS = 20;

export interface ToolRunMetadata {
  tool: string;
  project: string;
  environment: string;
  ok: boolean;
  traceId: string;
  at: string;
}

type HistoryStorage = Pick<Storage, "getItem" | "setItem">;

function browserSessionStorage(): HistoryStorage | null {
  try {
    return typeof window === "undefined" ? null : window.sessionStorage;
  } catch {
    return null;
  }
}

function boundedString(value: unknown, maxLength: number, pattern: RegExp): string | null {
  if (typeof value !== "string") return null;
  const normalized = value.trim();
  return normalized.length > 0 && normalized.length <= maxLength && pattern.test(normalized)
    ? normalized
    : null;
}

function normalizeToolRun(value: unknown): ToolRunMetadata | null {
  if (typeof value !== "object" || value === null || Array.isArray(value)) return null;
  const candidate = value as Record<string, unknown>;
  const tool = boundedString(candidate.tool, 192, /^[A-Za-z0-9][A-Za-z0-9._:-]*$/);
  const project = boundedString(candidate.project, 63, /^[a-z0-9][a-z0-9-]*$/);
  const environment = boundedString(candidate.environment, 32, /^[a-z0-9][a-z0-9-]*$/);
  const traceId = boundedString(candidate.traceId, 256, /^[A-Za-z0-9][A-Za-z0-9._:-]*$/);
  const timestamp = typeof candidate.at === "string" ? Date.parse(candidate.at) : Number.NaN;
  if (!tool || !project || !environment || !traceId || typeof candidate.ok !== "boolean" || !Number.isFinite(timestamp)) return null;

  return {
    tool,
    project,
    environment,
    ok: candidate.ok,
    traceId,
    at: new Date(timestamp).toISOString(),
  };
}

export function readToolHistory(storage = browserSessionStorage()): ToolRunMetadata[] {
  if (!storage) return [];
  try {
    const raw = storage.getItem(TOOL_HISTORY_KEY);
    if (!raw) return [];
    const parsed: unknown = JSON.parse(raw);
    if (!Array.isArray(parsed)) return [];
    return parsed.slice(0, MAX_TOOL_RUNS).flatMap((entry) => {
      const normalized = normalizeToolRun(entry);
      return normalized ? [normalized] : [];
    });
  } catch {
    return [];
  }
}

export function recordToolRun(value: ToolRunMetadata, storage = browserSessionStorage()): void {
  if (!storage) return;
  const run = normalizeToolRun(value);
  if (!run) return;
  try {
    const history = readToolHistory(storage).filter((entry) => entry.traceId !== run.traceId);
    storage.setItem(TOOL_HISTORY_KEY, JSON.stringify([run, ...history].slice(0, MAX_TOOL_RUNS)));
    if (typeof window !== "undefined") window.dispatchEvent(new Event(TOOL_HISTORY_EVENT));
  } catch {
    // Browser history is optional; never turn a completed invocation into a failure.
  }
}
