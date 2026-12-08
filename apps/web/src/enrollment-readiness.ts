import type { ToolInvocationResult } from "./contracts";

export const ENROLLMENT_SCOPE = { project: "server-ops", environment: "prod" } as const;
export const CAPABILITIES_TOOL = "server.deployment.capabilities";
export const PREFLIGHT_TOOL = "server.deployment.enrollment.preflight";
export const MAX_PLAN_CHARACTERS = 16_384;
export const PREFLIGHT_MAX_AGE_MS = 60_000;
export type EnrollmentCheckState = "passed" | "blocked" | "warning" | "unknown";
export type SafeEnrollmentCheck = { label: string; state: EnrollmentCheckState };
export type EnrollmentProjection = { status: "ready" | "blocked" | "unknown"; checks: SafeEnrollmentCheck[] };
export type ParsedEnrollmentPlan = { plan: Record<string, unknown> | null; error: "empty" | "malformed" | "too_large" | "secret_values" | null };
function record(value: unknown): Record<string, unknown> | null { return value !== null && typeof value === "object" && !Array.isArray(value) ? value as Record<string, unknown> : null; }

export function parseEnrollmentPlan(raw: string): ParsedEnrollmentPlan {
  if (!raw.trim()) return { plan: null, error: "empty" };
  if (raw.length > MAX_PLAN_CHARACTERS) return { plan: null, error: "too_large" };
  try {
    const plan = record(JSON.parse(raw));
    if (!plan) return { plan: null, error: "malformed" };
    // Reject obvious secret-value fields before invoking any remote tool. The
    // official EnrollmentPlanV1 remains authoritative for schema and policy.
    const inspect = (value: unknown, depth = 0): boolean => {
      if (depth > 16) return false;
      if (Array.isArray(value)) return value.every((item) => inspect(item, depth + 1));
      const object = record(value);
      return !object || Object.entries(object).every(([key, item]) => !/^(?:password|token|access_token|refresh_token|client_secret|secret_value|authorization|private_key|api_key)$/i.test(key) && inspect(item, depth + 1));
    };
    if (!inspect(plan)) return { plan: null, error: "secret_values" };
    return { plan, error: null };
  } catch { return { plan: null, error: "malformed" }; }
}

export function enrollmentFieldGuidance(plan: Record<string, unknown> | null): Array<{ label: string; present: boolean; guidance: string }> {
  const object = plan ?? {};
  const target = record(object.target), artifact = record(object.artifact), storage = record(object.storage), network = record(object.network), secrets = record(object.secrets), auth = record(object.authentication);
  return [
    { label: "Application and source", present: Boolean(object.application_id && object.repository && object.revision && object.profile), guidance: "Use the reviewed application identity, repository, full Git revision and supported profile." },
    { label: "Deployment manifest", present: Boolean(target?.compose_file && target?.target_identity), guidance: "Commit the reviewed .itworx/deployment.yml or deploy/appops/compose.yml manifest and select its exact target." },
    { label: "Release image and health", present: Boolean(artifact?.release_version && artifact?.image_repository && artifact?.image_tag && artifact?.health_path), guidance: "Supply the reviewed release image and health path. Immutable image provenance is verified by the controlled release workflow." },
    { label: "Storage ownership", present: Boolean(storage?.runtime_uid && storage?.runtime_gid), guidance: "Declare the approved runtime UID and GID for managed application data." },
    { label: "Private network", present: Boolean(network?.docker_network && network?.internal_port), guidance: "Select an approved private network and internal port. Enrollment does not permit host publishing." },
    { label: "Secret references", present: Boolean(secrets && Array.isArray(secrets.additional_secret_refs)), guidance: "Use reference names only. Secret values belong in the approved secret store, never in this plan." },
    { label: "Authentication and exposure", present: object.profile === "internal-service" || Boolean(record(object.exposure) && auth?.mode && (object.profile !== "internal-webapp-oidc" || (auth.redirect_path && record(auth.roles)))), guidance: "For an OIDC application, include the managed hostname, relative callback path and approved role model. The official preflight verifies provider readiness." },
  ];
}

function toolPayload(result: ToolInvocationResult, tool: string): Record<string, unknown> | null {
  if (result.ok !== true || result.tool !== tool) return null;
  const structured = record(result.structuredContent);
  if (structured) return structured;
  if (result.content?.length !== 1 || result.content[0]?.type !== "text") return null;
  const text = result.content[0].text;
  if (!text || text.length > 65_536) return null;
  try { return record(JSON.parse(text)); } catch { return null; }
}

const capabilityLabels: Record<string, string> = { trust: "Enrollment trust", targetEnrollment: "Target enrollment", secretBootstrap: "Secret storage", runtimeDeployment: "Runtime deployment", reverseProxyProvisioning: "Managed reverse proxy", tlsProvisioning: "TLS provisioning", oidcProvisioning: "OIDC provisioning", policyProvisioning: "Exact target policy", rollback: "Rollback", verification: "Runtime verification" };
export function projectEnrollmentCapabilities(result: ToolInvocationResult): SafeEnrollmentCheck[] {
  const payload = toolPayload(result, CAPABILITIES_TOOL);
  return Object.entries(capabilityLabels).map(([key, label]) => {
    const value = payload?.apiVersion === "itworx.enrollment-capabilities/v1" ? record(payload[key])?.status : undefined;
    return { label, state: value === "ready" ? "passed" : value === "unavailable" ? "blocked" : "unknown" };
  });
}

const checkLabels: Record<string, string> = {
  enrollment_trust: "Enrollment trust", enrollment_trust_not_configured: "Enrollment trust", controller_identity: "Controller identity", deployment_executor_unavailable: "Deployment executor", network: "Approved network", network_unavailable: "Approved network", autonomous_profile: "Approved profile", policy_template_unavailable: "Policy template", deployment_profile: "Deployment profile", application_identity: "Application identity", enrollment_replay: "Existing matching enrollment", target_already_exists: "Target identity collision", container_inventory_unavailable: "Container inventory", unmanaged_resource_collision: "Existing resource collision", container_identity: "Container identity", hostname_suffix: "Allowed hostname", hostname_not_allowed: "Allowed hostname", npm_credentials_missing: "Proxy credentials", npm_executor_unavailable: "Proxy inventory", hostname_collision: "Hostname ownership", oidc_profile_unavailable: "OIDC profile", oidc_role_model: "OIDC role model", oidc_provider: "OIDC provider", oidc_role_groups: "OIDC groups", secret_store: "Production secret store", controller_bootstrap_secret: "Controller secret reference", controller_target: "Controller preflight", repopulse_gitea_token_unavailable: "Repository token reference", repopulse_maintenance_token_collision: "Maintenance token collision", repopulse_maintenance_token: "Maintenance token provisioning", repopulse_access_list_unavailable: "Proxy access list",
};
export function projectEnrollmentPreflight(result: ToolInvocationResult, plan: Record<string, unknown>): EnrollmentProjection {
  const payload = toolPayload(result, PREFLIGHT_TOOL);
  if (!payload || !Array.isArray(payload.checks) || !payload.checks.length || payload.checks.length > 64 || !Array.isArray(payload.blockers)) return { status: "unknown", checks: [] };
  const seen = new Set<string>();
  const checks = payload.checks.map((raw): SafeEnrollmentCheck => {
    const item = record(raw);
    const code = typeof item?.code === "string" ? item.code : "";
    const known = Object.hasOwn(checkLabels, code) && !seen.has(code);
    seen.add(code);
    const state = known && ["passed", "blocked", "warning"].includes(String(item?.status)) ? item!.status as EnrollmentCheckState : "unknown";
    return { label: known ? checkLabels[code]! : "Unrecognized preflight check", state };
  });
  const required = ["enrollment_trust", "controller_identity", "network", "autonomous_profile", "deployment_profile", "container_identity", "secret_store", "controller_bootstrap_secret", "controller_target"];
  if (!seen.has("application_identity") && !seen.has("enrollment_replay")) required.push("application_identity");
  if (plan.exposure) required.push("hostname_suffix", "hostname_collision");
  if (record(plan.authentication)?.mode === "native-oidc") required.push("oidc_role_model", "oidc_provider", "oidc_role_groups");
  if (plan.profile === "repopulse-authenticated") required.push("repopulse_gitea_token_unavailable", "repopulse_maintenance_token", "repopulse_access_list_unavailable");
  const complete = required.every((code) => seen.has(code));
  if (payload.status === "blocked" || payload.blockers.length || checks.some((check) => check.state === "blocked")) return { status: "blocked", checks };
  if (payload.status !== "ready" || !complete || checks.some((check) => check.state === "unknown")) return { status: "unknown", checks };
  return { status: "ready", checks };
}
