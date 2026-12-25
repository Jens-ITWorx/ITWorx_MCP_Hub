import type { CatalogPreview, ClientActionResult, ClientOnboardingResult, ClientOnboardingStatus, ConnectorDetailInfo, DashboardSnapshot, ManagementApiClient, ManagementRole, OnboardingClientKind, OperationsCheck, OperationsSummary, PageQuery, PolicySimulation, ProjectDetailInfo, ResourceKind, ResourcePage, ToolDefinition, ToolInvocationResult, ToolReadinessResult } from "./contracts";

export class ApiError extends Error {
  readonly status: number;
  constructor(status: number, detail?: string) { super(apiErrorMessage(status, detail)); this.name = "ApiError"; this.status = status; }
}
function apiErrorMessage(status: number, detail?: string): string {
  if (status === 401) return "Your management session has expired.";
  if (status === 403) return "Your current account is not permitted to perform this action.";
  if (status >= 400 && status < 500) return detail ? detail : `The request was rejected (${status}).`;
  return "The control API is unavailable.";
}
const MAX_DETAIL_LENGTH = 300;
/** Extract a short, human-readable FastAPI `detail` from a 4xx body. Bodies
 * are data only: we take plain strings, never markup, and cap the length. */
export function errorDetail(body: unknown): string | undefined {
  if (!body || typeof body !== "object") return undefined;
  const detail = (body as { detail?: unknown }).detail;
  let text: string | undefined;
  if (typeof detail === "string") text = detail;
  else if (Array.isArray(detail)) {
    const messages = detail.map((item) => {
      if (!item || typeof item !== "object") return null;
      const msg = (item as { msg?: unknown }).msg;
      if (typeof msg !== "string") return null;
      const loc = (item as { loc?: unknown }).loc;
      const field = Array.isArray(loc) ? loc.filter((part) => typeof part === "string" && part !== "body" && part !== "query").join(".") : "";
      return field ? `${field}: ${msg}` : msg;
    }).filter((value): value is string => Boolean(value));
    text = messages.length ? messages.join("; ") : undefined;
  } else if (detail && typeof detail === "object" && typeof (detail as { message?: unknown }).message === "string") text = (detail as { message: string }).message;
  const trimmed = text?.trim();
  if (!trimmed) return undefined;
  return trimmed.length > MAX_DETAIL_LENGTH ? `${trimmed.slice(0, MAX_DETAIL_LENGTH - 1)}…` : trimmed;
}
type UnauthorizedListener = () => void;
const unauthorizedListeners = new Set<UnauthorizedListener>();
/** Register a callback for any 401 seen by the API client; returns an unsubscribe function. */
export function onUnauthorized(listener: UnauthorizedListener): () => void {
  unauthorizedListeners.add(listener);
  return () => { unauthorizedListeners.delete(listener); };
}
function sessionGone(): ApiError {
  unauthorizedListeners.forEach((listener) => { try { listener(); } catch { /* listeners must not mask the API error */ } });
  return new ApiError(401);
}
async function failure(response: Response): Promise<ApiError> {
  if (response.status === 401) return sessionGone();
  let detail: string | undefined;
  if (response.status >= 400 && response.status < 500 && response.status !== 403) {
    try { detail = errorDetail(await response.json()); } catch { detail = undefined; }
  }
  return new ApiError(response.status, detail);
}
async function postJson<T>(path: string, body: unknown, csrfToken: string | null): Promise<T> { if (!csrfToken) throw sessionGone(); const response = await fetch(path, { method: "POST", credentials: "same-origin", headers: { Accept: "application/json", "Content-Type": "application/json", "X-CSRF-Token": csrfToken }, body: JSON.stringify(body) }); if (!response.ok) throw await failure(response); return (await response.json()) as T; }
async function getJson<T>(path: string, signal?: AbortSignal): Promise<T> {
  const response = await fetch(path, { credentials: "same-origin", headers: { Accept: "application/json" }, ...(signal ? { signal } : {}) });
  if (!response.ok) throw await failure(response);
  return (await response.json()) as T;
}
export async function logoutSession(): Promise<void> {
  const session = await getJson<{ csrf_token?: string }>("/auth/session");
  const csrfToken = session.csrf_token;
  if (!csrfToken) throw sessionGone();
  const response = await fetch("/auth/logout", {
    method: "POST",
    credentials: "same-origin",
    headers: { Accept: "application/json", "X-CSRF-Token": csrfToken },
  });
  if (!response.ok) throw await failure(response);
}
export function createApiClient(): ManagementApiClient {
  let csrfToken: string | null = null;
  let dashboardRequest: Promise<DashboardSnapshot> | undefined;
  return {
  session: async () => { const raw = await getJson<{ authenticated: boolean; csrf_token?: string; session?: { subject: string; client_id: string | null; kind: string; roles: string[]; expires_at: string } }>("/auth/session"); csrfToken = raw.csrf_token ?? null; return { authenticated: raw.authenticated, csrf_token: raw.csrf_token, session: raw.session ? { subject: raw.session.subject, clientId: raw.session.client_id, kind: raw.session.kind as "management_user" | "machine_client", roles: raw.session.roles as ManagementRole[], expiresAt: raw.session.expires_at } : undefined }; },
  dashboard: () => dashboardRequest ??= getJson<DashboardSnapshot>("/api/dashboard").finally(() => { dashboardRequest = undefined; }),
  resource: (kind: ResourceKind, query: PageQuery, signal?: AbortSignal) => { const params = new URLSearchParams({ q: query.filter, limit: String(query.limit) }); if (query.cursor) params.set("cursor", query.cursor); if (query.project) params.set("project", query.project); if (query.environment) params.set("environment", query.environment); if (query.system) params.set("system", query.system); return getJson<ResourcePage>(`/api/${kind}?${params.toString()}`, signal); },
  projectDetail: (slug) => getJson<ProjectDetailInfo>(`/api/projects/${encodeURIComponent(slug)}`),
  connectorDetail: (slug, scope) => { const params = new URLSearchParams(); if (scope) { params.set("project", scope.project); params.set("environment", scope.environment); } const value = params.toString(); const query = value ? `?${value}` : ""; return getJson<ConnectorDetailInfo>(`/api/connectors/${encodeURIComponent(slug)}${query}`); },
  simulatePolicy: (input) => postJson<PolicySimulation>("/api/policies/simulate", input, csrfToken),
  testTool: (input) => postJson<ToolReadinessResult>("/api/tools/test", input, csrfToken),
  toolDefinition: (canonicalName) => getJson<ToolDefinition>(`/api/tool-definitions/${encodeURIComponent(canonicalName)}`),
  invokeTool: (input) => postJson<ToolInvocationResult>("/api/tools/invoke", input, csrfToken),
  operationsSummary: () => getJson<OperationsSummary>("/api/operations/summary"),
  platformReadiness: () => postJson<import("./platform-operations").PlatformReadinessSnapshot>("/api/operations/appops-readiness", {}, csrfToken),
  releaseProgress: () => getJson<import("./platform-operations").ReleaseProgressSnapshot>("/api/operations/release-progress"),
  runOperationsCheck: () => postJson<OperationsCheck>("/api/operations/check", {}, csrfToken),
  previewCatalog: (input) => postJson<CatalogPreview>(`/api/catalog/projects/${encodeURIComponent(input.project)}/preview`, {}, csrfToken),
  applyCatalog: (input) => postJson<ClientActionResult>(`/api/catalog/projects/${encodeURIComponent(input.project)}/apply`, { planHash: input.planHash }, csrfToken),
  clientAction: async (id, action) => { await postJson(`/api/client-management/${encodeURIComponent(id)}/${action}`, {}, csrfToken); return { accepted: true, message: `Client ${action} completed.` }; },
  createClient: (input: { name: string; project: string; environment: string; kind: OnboardingClientKind }) => postJson<ClientOnboardingResult>("/api/client-management", input, csrfToken),
  generatedConfig: async (id) => {
    const raw = await getJson<ClientOnboardingResult["config"]>(`/api/client-management/${encodeURIComponent(id)}/config`);
    return {
      clientId: raw.clientId,
      kind: raw.kind,
      protocolVersion: raw.protocolVersion,
      endpoint: raw.endpoint,
      transport: raw.transport,
      scopes: raw.scopes,
      ...(typeof raw.environmentVariable === "string" ? { environmentVariable: raw.environmentVariable } : {}),
      ...(typeof raw.bridgeCommand === "string" ? { bridgeCommand: raw.bridgeCommand } : {}),
    };
  },
  clientOnboardingStatus: (id) => getJson<ClientOnboardingStatus>(`/api/client-management/${encodeURIComponent(id)}/onboarding-status`),
  verifyClientOnboarding: (id) => postJson<ClientOnboardingStatus>(`/api/client-management/${encodeURIComponent(id)}/verify`, {}, csrfToken),
}; }
export function safeApiMessage(error: unknown): string { return error instanceof ApiError ? error.message : "The control API returned no usable data."; }
