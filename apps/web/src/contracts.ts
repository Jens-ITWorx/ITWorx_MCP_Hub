export type Health = "healthy" | "degraded" | "unavailable" | "unknown";
export type SessionStatus = "checking" | "authenticated" | "unauthenticated" | "expired";

export type ManagementRole = "viewer" | "auditor" | "operator" | "admin";
export type PrincipalKind = "management_user" | "machine_client";
export interface SessionMetadata { subject: string; clientId: string | null; kind: PrincipalKind; roles: ManagementRole[]; expiresAt: string; }
export interface SessionInfo { authenticated: boolean; csrf_token?: string; session?: SessionMetadata; }
export interface ProjectStatus { slug: string; name: string; environment: string; health: Health; detail: string; }
export interface ConnectorToolCounts { total: number; writing: number; highRisk: number; }
export interface ConnectorStatus {
  id: string; name: string; project: string; state: Health; detail: string;
  /** Catalog connector type and the tool counts routed through it (absent on older control APIs). */
  connectorType?: string; tools?: ConnectorToolCounts;
  registrationState: "registered" | "invalid";
  readiness: { state: Health; detail: string; observedAt: string | null; source: string };
}
/** One project using one connector, as the catalog declares it. */
export interface ProjectConnectorLink { project: string; connector: string; environments: string[]; verification: string; }
export interface DashboardSnapshot {
  generatedAt: string; staleAfterSeconds: number;
  /** `hub` is the measured readiness of the policy router and worker; `detail` describes the gateway. */
  health: { hub: Health; hubDetail?: string; gateway: Health; detail: string };
  projects: ProjectStatus[]; connectors: ConnectorStatus[];
  /** Which project uses which connector (absent on older control APIs). */
  bindings?: ProjectConnectorLink[];
  /** Whole-catalog counts from the same documents as `connectors[].tools`. */
  catalog?: { tools: number; readOnly: number; byRisk: Record<string, number> };
  denials: { count: number; window: string; latestTool?: string };
  drift: { count: number; projects: string[]; known: boolean; detail: string }; activeClients: number;
  backup: { state: Health; lastSuccessfulAt: string | null; detail: string; restoreVerified?: boolean; artifactCount?: number };
  version: { application: string; schema: string };
}
export interface ApiClient { session(): Promise<SessionInfo>; dashboard(): Promise<DashboardSnapshot>; }
export type ResourceKind = "projects" | "servers" | "tools" | "connectors" | "clients" | "policies" | "audit";
export interface PageQuery { filter: string; cursor?: string; limit: number; project?: string; environment?: string; /** Tools only: connector type. */ system?: string; }
export interface PageInfo { nextCursor?: string; total: number; /** Audit only: the server-side row cap (latest 1000 events) was reached. */ capped?: boolean; }
export interface ResourceRecord { id: string; name: string; status: Health; summary: string; project?: string; environment?: string; risk?: string; decision?: string; traceId?: string; canonicalName?: string; onboardingStage?: string;
  /** Tools, connectors and audit rows: the connector type that owns the tool. */ connectorType?: string | null;
  /** Clients only. */ clientKind?: string; lastSeenAt?: string | null;
  /** Audit rows only: ISO-8601 UTC event time, tool, raw outcome ("success", "denied", "error", …) and client display name. */
  occurredAt?: string; tool?: string | null; outcome?: string; client?: string | null; }
export interface ResourcePage { kind: ResourceKind; generatedAt: string; rows: ResourceRecord[]; page: PageInfo; }
export type PolicyDecision = "allow" | "allow_with_preview" | "allow_with_approval" | "allow_if_conditions" | "enforce" | "deny" | "deny_and_alert";
export interface PolicyTraceStep { phase: string; rule: string | null; matched: boolean; reason: string; }
export interface PolicySimulation { decision: PolicyDecision; allowed: boolean; matchedPolicies: string[]; reasons: string[]; reasonCode: string; traceId: string; requiredScopes: string[]; steps: PolicyTraceStep[]; }
export interface ToolReadinessResult {
  ready: boolean; tool: string; project: string; environment: string; note: string;
  checks: {
    catalog: { valid: boolean; readOnly: boolean; connectorType: string };
    input: { valid: boolean; errors: string[] };
    binding: { valid: boolean; detail: string };
    policy: { allowed: boolean; decision: PolicyDecision; reasonCode: string; traceId: string };
    connector: { reachable: boolean; status: string; detail: string };
  };
}
export interface ToolDefinition { canonicalName: string; connectorType?: string; description: string; readOnly: boolean; riskClass: string; inputSchema: { type?: string; required?: string[]; properties?: Record<string, { type?: string | string[]; title?: string; description?: string; default?: unknown; enum?: unknown[]; minimum?: number; maximum?: number; minLength?: number; maxLength?: number }> }; limits: { timeoutMs?: number; maxOutputBytes?: number; maxItems?: number }; }
export interface ToolInvocationResult { ok: boolean; traceId: string; tool: string; content?: Array<{ type?: string; text?: string }>; structuredContent?: unknown; warnings?: string[]; error?: { code: string; message: string }; }
export interface OperationsSummary { generatedAt: string; backup: DashboardSnapshot["backup"]; audit24h: { success: number; denied: number; error: number; rate_limited: number }; trend: Array<{ hour: string; success: number; denied: number; error: number; rate_limited: number }>; alerts: Array<{ severity: "info" | "warning"; code: string; message: string }>; }
export interface OperationsCheck { generatedAt: string; healthy: boolean; connectors: Record<string, { reachable: boolean; status: string; detail: string; connectorRefs?: Array<{ id: string; name: string }>; connectorRefsTruncated?: boolean }>; }
export interface CatalogPreview { valid: boolean; changes: string[]; errors: string[]; planHash?: string; scope?: "project"; }
export interface ClientActionResult { accepted: boolean; message: string; }
export type OnboardingClientKind = "native-2026" | "compatibility-2025" | "stdio-bridge" | "inspector";
export interface GeneratedClientConfig {
  clientId: string; kind: OnboardingClientKind; protocolVersion: string; endpoint: string;
  transport: string; scopes: string[]; environmentVariable?: string | null; bridgeCommand?: string | null;
}
export interface ClientOnboardingResult {
  client: { id: string; name: string; project: string; environment: string; status: string };
  bootstrap: { reference: string; delivery: string; expiresAt: string };
  config: GeneratedClientConfig & { credentialReference: string };
  provisioning: { status: string; subject: string | null; issuer: string; oauthUsername: string; tokenEndpoint: string; oauthClientId: string; steps: string[] };
}
export interface ProjectEnvironment { name: string; classification: string | null; }
export interface ProjectConnectorBinding { ref: string; connectorType: string | null; environments: string[]; verification: string | null; }
export interface ProjectMcpServer {
  slug: string; environment: string; endpointAlias: string; protocolRevisions: string[];
  defaultDecision: string; runtimeState: string; enabled: boolean | null; stateSource: "persisted" | "catalog-only";
  stateDetail: string;
}
export interface ProjectKnowledgeSource {
  id: string; uri: string; include: string[]; verification: string; maxDocumentBytes: number | null;
  indexesSecrets: boolean; accessBoundary: string;
}
export interface ProjectDetailInfo {
  slug: string; name: string; description: string; environments: ProjectEnvironment[];
  capabilityPacks: string[]; connectorBindings: ProjectConnectorBinding[];
  mcpServers: ProjectMcpServer[]; knowledgeSources: ProjectKnowledgeSource[];
  virtualServerCount: number; clientCount: number; activeClientCount: number;
}
export interface ConnectorDetailInfo {
  id: string; name: string; connectorType: string; description: string;
  registration: { state: "registered" | "invalid"; detail: string };
  readiness: { reachable: boolean | null; status: string; detail: string; observedAt: string | null; source: "direct-probe" | "persisted" | "unavailable"; stale?: boolean };
  bindings: Array<{ project: string; environment: string; verification: string }>;
  relatedTools: Array<{ canonicalName: string; name: string; summary: string; risk: string; readOnly: boolean }>;
}
export type OnboardingCheckState = "ready" | "pending" | "blocked" | "degraded" | "healthy" | "unavailable" | "unknown";
export interface ClientOnboardingStatus {
  clientId: string; project: string; environment: string;
  clientStatus: "pending" | "enabled" | "disabled" | "revoked";
  provisioning: { status: string; subject: string | null; issuer: string; oauthUsername: string; tokenEndpoint: string; oauthClientId: string; steps: string[] };
  checks: {
    externalSubject: { state: OnboardingCheckState; detail: string };
    externalScope: { state: "unavailable"; detail: string };
    hubBinding: { state: OnboardingCheckState; detail: string };
    catalog: { state: OnboardingCheckState; detail: string };
    connector: { state: OnboardingCheckState; detail: string; observedAt: string | null };
    mcpProof: { state: "unavailable"; detail: string };
  };
  verification: { checkedAt: string | null; checkedByManagement: boolean; verifiedByManagement: boolean; hubChecksPassed: boolean; detail: string };
}
export interface ManagementApiClient extends ApiClient {
  resource(kind: ResourceKind, query: PageQuery, signal?: AbortSignal): Promise<ResourcePage>;
  projectDetail(slug: string): Promise<ProjectDetailInfo>;
  connectorDetail(slug: string, scope?: { project: string; environment: string }): Promise<ConnectorDetailInfo>;
  simulatePolicy(input: { project: string; environment: string; tool: string; clientId?: string; capability?: string; scopes?: string[]; bindingPresent?: boolean; clientEnabled?: boolean }): Promise<PolicySimulation>;
  testTool(input: { project: string; environment: string; tool: string; arguments: Record<string, unknown> }): Promise<ToolReadinessResult>;
  toolDefinition(canonicalName: string): Promise<ToolDefinition>;
  invokeTool(input: { project: string; environment: string; tool: string; arguments: Record<string, unknown> }): Promise<ToolInvocationResult>;
  operationsSummary(): Promise<OperationsSummary>;
  platformReadiness?(): Promise<import("./platform-operations").PlatformReadinessSnapshot>;
  releaseProgress?(): Promise<import("./platform-operations").ReleaseProgressSnapshot>;
  runOperationsCheck(): Promise<OperationsCheck>;
  previewCatalog(input: { project: string }): Promise<CatalogPreview>;
  applyCatalog(input: { project: string; planHash?: string }): Promise<ClientActionResult>;
  clientAction(id: string, action: "disable" | "revoke"): Promise<ClientActionResult>;
  createClient(input: { name: string; project: string; environment: string; kind: OnboardingClientKind }): Promise<ClientOnboardingResult>;
  generatedConfig(id: string): Promise<GeneratedClientConfig>;
  clientOnboardingStatus(id: string): Promise<ClientOnboardingStatus>;
  verifyClientOnboarding(id: string): Promise<ClientOnboardingStatus>;
}
export function isSnapshotStale(snapshot: DashboardSnapshot, now = Date.now()): boolean {
  const generated = Date.parse(snapshot.generatedAt);
  return !Number.isFinite(generated) || now - generated > snapshot.staleAfterSeconds * 1000;
}
export function routeTitle(pathname: string): string {
  const route = pathname.replace(/\/$/, "") || "/";
  if (route === "/") return "Overview";
  if (route.startsWith("/projects/")) return "Project detail";
  if (route.startsWith("/connectors/")) return "Connector detail";
  return ({ "/projects": "Projects", "/servers": "MCP Servers", "/tools": "Catalog", "/connectors": "Connectors", "/clients": "Clients", "/policies": "Policies", "/operations": "Operations", "/audit": "Audit", "/settings": "Account" } as Record<string, string>)[route] ?? "Not found";
}
