export type PlatformEvidenceStatus = "healthy" | "degraded" | "unknown";
export type PlatformLayerId = "source" | "connector" | "gateway" | "public" | "client";
export interface PlatformReadinessLayer {
  id: PlatformLayerId;
  status: PlatformEvidenceStatus;
  expectedCount: number;
  observedCount: number | null;
  missingTools: string[];
  unexpectedTools: string[];
  observedAt: string | null;
  sourceRevision: string | null;
  detail: string;
  nextAction: string;
}
export interface PlatformReadinessSnapshot {
  generatedAt: string;
  project: string;
  environment: string;
  status: PlatformEvidenceStatus;
  layers: PlatformReadinessLayer[];
}
export interface ReleaseProgressPhase {
  id: string;
  label: string;
  state: "pending" | "running" | "passed" | "failed" | "unknown";
  detail: string;
  observedAt: string | null;
  jobId: string | null;
  owner?: string;
  blocker?: string;
}
export interface ReleaseProgressSnapshot {
  generatedAt: string;
  sourceRevision: string | null;
  deployedRevision: string | null;
  status: PlatformEvidenceStatus;
  phases: ReleaseProgressPhase[];
  nextAction: string;
}
export interface EvidencePanelProps<T> {
  snapshot: T | null;
  loading: boolean;
  error: string | null;
  onRefresh: () => void;
}

export const platformLayerLabels: Record<PlatformLayerId, string> = {
  source: "Source contract", connector: "Running connector", gateway: "Hub catalog",
  public: "Public MCP route", client: "Client binding",
};
export function evidenceIsStale(value: string | null, now = Date.now()): boolean {
  const timestamp = value ? Date.parse(value) : NaN;
  return !Number.isFinite(timestamp) || now - timestamp > 60_000 || timestamp > now + 5_000;
}
export function layerEvidenceStatus(layer: PlatformReadinessLayer, now = Date.now()): PlatformEvidenceStatus {
  if (layer.status === "degraded") return "degraded";
  if (layer.status === "unknown" || evidenceIsStale(layer.observedAt, now) || layer.observedCount === null) return "unknown";
  if (layer.missingTools.length || layer.unexpectedTools.length || layer.observedCount !== layer.expectedCount) return "degraded";
  return "healthy";
}
export function readinessEvidenceStatus(snapshot: PlatformReadinessSnapshot | null, unavailable = false): PlatformEvidenceStatus {
  if (!snapshot || unavailable) return "unknown";
  const states = snapshot.layers.map((layer) => layerEvidenceStatus(layer));
  if (snapshot.status === "degraded" || states.includes("degraded")) return "degraded";
  if (snapshot.status === "unknown" || evidenceIsStale(snapshot.generatedAt) || states.includes("unknown") ||
    Object.keys(platformLayerLabels).some((id) => !snapshot.layers.some((layer) => layer.id === id))) return "unknown";
  return "healthy";
}
export function phaseEvidenceState(phase: ReleaseProgressPhase): ReleaseProgressPhase["state"] {
  return phase.state === "passed" && (!phase.observedAt || !Number.isFinite(Date.parse(phase.observedAt))) ? "unknown" : phase.state;
}
export function releaseEvidenceStatus(snapshot: ReleaseProgressSnapshot | null, unavailable = false): PlatformEvidenceStatus {
  if (!snapshot || unavailable) return "unknown";
  if (snapshot.status === "degraded" || snapshot.phases.some((phase) => phase.state === "failed")) return "degraded";
  if (snapshot.status === "unknown" || evidenceIsStale(snapshot.generatedAt) || !snapshot.phases.length ||
    snapshot.phases.some((phase) => phaseEvidenceState(phase) !== "passed") ||
    !safeRevision(snapshot.sourceRevision) || !safeRevision(snapshot.deployedRevision)) return "unknown";
  return snapshot.sourceRevision === snapshot.deployedRevision ? "healthy" : "degraded";
}
export function safeRevision(value: string | null): string | null {
  return value && /^(?:[a-f0-9]{40}|[a-f0-9]{64})$/i.test(value) ? value : null;
}
export function safeJobReference(value: string | null): string | null {
  return value && /^(?:[0-9]{1,20}|job-[a-f0-9]{12,64}|[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12})$/i.test(value) ? value : null;
}
export function safeToolNames(values: string[]): string[] {
  return [...new Set(values.filter((value) => value.length <= 160 && /^[a-z][a-z0-9_]*(?:[.-][a-z0-9_]+)+$/.test(value)))].slice(0, 100);
}

const evidenceMessages: Record<string, string> = {
  IMAGE_INVENTORY_INCOMPLETE: "The complete release image inventory has not been verified.",
  NONE: "No action required by the current evidence.", EVIDENCE_UNAVAILABLE: "No observation is available for this layer.", DISCOVERY_INCOMPLETE: "Discovery did not return a complete tool set.", EVIDENCE_STALE: "The evidence is too old to confirm the current state.", EVIDENCE_INVALID: "The evidence could not be verified.", CAPABILITY_DRIFT: "The observed tools differ from the allowed contract.", CAPABILITIES_MATCH: "The observed tools match the allowed contract.",
  VERIFY_SOURCE_DISCOVERY: "Verify the allowed source contract for this scope.", VERIFY_CONNECTOR_DISCOVERY: "Verify the running connector's tool discovery and deployed revision.", VERIFY_GATEWAY_DISCOVERY: "Reconcile and verify the Hub catalog through its controlled workflow.", VERIFY_PUBLIC_DISCOVERY: "Verify authenticated discovery through the public MCP route.", VERIFY_CLIENT_DISCOVERY: "Refresh the existing client binding after public discovery passes.",
  RELEASE_RECORD_UNAVAILABLE: "No usable release record is available.", SOURCE_REVISION_RECORDED: "An immutable source revision is recorded.", SOURCE_REVISION_UNAVAILABLE: "The source revision has not been recorded.", IMAGE_PROVENANCE_VERIFIED: "The image digests match the recorded source revision.", IMAGE_PROVENANCE_UNAVAILABLE: "Image provenance has not been verified.", IMAGE_SOURCE_MISMATCH: "The images were built from a different source revision.", OBSERVATION_SOURCE_MISMATCH: "This observation belongs to a different source revision.", SOURCE_MISMATCH: "The observed source does not match this release.", DEPLOYED_REVISION_CONFLICT: "Deployed components report different source revisions.", DEPLOYED_REVISION_UNAVAILABLE: "The deployed revision has not been verified.",
  RECORD_SOURCE_COMMIT: "Record the immutable source revision.", RECORD_CI_RESULT: "Record the required CI result for this revision.", WAIT_FOR_CI: "Wait for the running CI checks to finish.", INVESTIGATE_CI: "Investigate the failed CI check before continuing.", VERIFY_IMAGE_PROVENANCE: "Verify image digests and their source revision.", RECORD_PROMOTION_RESULT: "Record the controlled promotion result.", WAIT_FOR_PROMOTION: "Wait for the existing promotion job to finish.", INVESTIGATE_PROMOTION: "Investigate the failed promotion through its recovery workflow.", VERIFY_RUNTIME: "Verify the deployed revision and runtime health.", RECORD_RUNTIME_RESULT: "Record the runtime verification result for this revision.", WAIT_FOR_RUNTIME: "Wait for the existing runtime verification to finish.", INVESTIGATE_RUNTIME: "Investigate the failed runtime verification before continuing.", RENDER_FRESH_RECORD: "Generate a fresh release record from verified evidence.",
};
for (const [code, label] of [["CI", "Required CI"], ["PROMOTION", "Controlled promotion"], ["RUNTIME", "Runtime verification"]]) {
  for (const [state, description] of [["PENDING", "is pending"], ["RUNNING", "is running"], ["PASSED", "passed"], ["FAILED", "failed"], ["EVIDENCE_UNAVAILABLE", "has no recorded result"]]) evidenceMessages[`${code}_${state}`] = `${label} ${description}.`;
}
export function evidenceMessage(code: string | undefined): string { return code && Object.hasOwn(evidenceMessages, code) ? evidenceMessages[code]! : "Refresh the evidence and inspect the controlled workflow for this step."; }
export function evidenceOwner(code: string | undefined): string {
  const owners: Record<string, string> = { CI: "CI maintainer", RELEASE: "Release operator", RUNTIME: "Runtime operator", OPERATOR: "Platform operator", NONE: "No action owner required" };
  return code && Object.hasOwn(owners, code) ? owners[code]! : "Not recorded";
}
