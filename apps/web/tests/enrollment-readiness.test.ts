import { describe, expect, it } from "vitest";
import type { ToolInvocationResult } from "../src/contracts";
import { CAPABILITIES_TOOL, MAX_PLAN_CHARACTERS, PREFLIGHT_TOOL, enrollmentFieldGuidance, parseEnrollmentPlan, projectEnrollmentCapabilities, projectEnrollmentPreflight } from "../src/enrollment-readiness";

const required = ["enrollment_trust", "controller_identity", "network", "autonomous_profile", "deployment_profile", "application_identity", "container_identity", "secret_store", "controller_bootstrap_secret", "controller_target"];
const plan = { profile: "internal-service" };
function result(payload: unknown, tool = PREFLIGHT_TOOL): ToolInvocationResult { return { ok: true, tool, traceId: "test", structuredContent: payload }; }
function ready() { return { status: "ready", blockers: [], checks: required.map((code) => ({ code, status: "passed", detail: "PRIVATE-CANARY" })) }; }

describe("enrollment plan input", () => {
  it("accepts a JSON object without pretending to validate the official schema", () => {
    expect(parseEnrollmentPlan('{"profile":"internal-service"}')).toEqual({ plan, error: null });
    expect(enrollmentFieldGuidance(plan).some((field) => !field.present)).toBe(true);
  });
  it.each(["[]", "null", "42", "{broken"])("rejects malformed or non-object input %s without reflection", (raw) => {
    expect(parseEnrollmentPlan(raw)).toEqual({ plan: null, error: "malformed" });
  });
  it("rejects oversized input and explicit secret-value fields before invocation", () => {
    expect(parseEnrollmentPlan("x".repeat(MAX_PLAN_CHARACTERS + 1)).error).toBe("too_large");
    expect(parseEnrollmentPlan('{"authentication":{"client_secret":"PRIVATE-CANARY"}}')).toEqual({ plan: null, error: "secret_values" });
    expect(parseEnrollmentPlan('{"secrets":{"additional_secret_refs":["APP_TOKEN"],"oidc_client_secret_required":true}}').error).toBeNull();
  });
});
describe("authoritative enrollment result projection", () => {
  it("requires all expected server checks before showing ready", () => {
    expect(projectEnrollmentPreflight(result(ready()), plan).status).toBe("ready");
    const incomplete = ready(); incomplete.checks.pop();
    expect(projectEnrollmentPreflight(result(incomplete), plan).status).toBe("unknown");
    expect(projectEnrollmentPreflight(result({ status: "ready", blockers: [], checks: [] }), plan).status).toBe("unknown");
  });
  it("requires conditional hostname and OIDC checks", () => {
    const oidc = { profile: "internal-webapp-oidc", exposure: {}, authentication: { mode: "native-oidc" } };
    expect(projectEnrollmentPreflight(result(ready()), oidc).status).toBe("unknown");
    const payload = ready();
    for (const code of ["hostname_suffix", "hostname_collision", "oidc_role_model", "oidc_provider", "oidc_role_groups"]) payload.checks.push({ code, status: "passed", detail: "PRIVATE-CANARY" });
    expect(projectEnrollmentPreflight(result(payload), oidc).status).toBe("ready");
  });
  it("cannot show ready for blocked, unknown, duplicate or failed invocation data", () => {
    const blocked = ready(); blocked.checks[0]!.status = "blocked";
    expect(projectEnrollmentPreflight(result(blocked), plan).status).toBe("blocked");
    const unknown = ready(); unknown.checks.push({ code: "PRIVATE-CANARY", status: "passed", detail: "secret" });
    expect(projectEnrollmentPreflight(result(unknown), plan).status).toBe("unknown");
    const duplicate = ready(); duplicate.checks.push(duplicate.checks[0]!);
    expect(projectEnrollmentPreflight(result(duplicate), plan).status).toBe("unknown");
    expect(projectEnrollmentPreflight({ ...result(ready()), ok: false }, plan).status).toBe("unknown");
    expect(projectEnrollmentPreflight(result(ready(), CAPABILITIES_TOOL), plan).status).toBe("unknown");
  });
  it("never reflects upstream details, blocker contents or unknown codes", () => {
    const projection = projectEnrollmentPreflight(result({ ...ready(), blockers: ["PRIVATE-CANARY"], reason: "SECRET", plannedResources: { token: "SECRET" } }), plan);
    expect(projection.status).toBe("blocked");
    expect(JSON.stringify(projection)).not.toContain("PRIVATE-CANARY");
    expect(JSON.stringify(projection)).not.toContain("SECRET");
  });
  it("supports a single bounded MCP text result and rejects malformed text", () => {
    expect(projectEnrollmentPreflight({ ok: true, tool: PREFLIGHT_TOOL, traceId: "test", content: [{ type: "text", text: JSON.stringify(ready()) }] }, plan).status).toBe("ready");
    expect(projectEnrollmentPreflight({ ok: true, tool: PREFLIGHT_TOOL, traceId: "test", content: [{ type: "text", text: "PRIVATE-CANARY" }] }, plan).status).toBe("unknown");
  });
  it("projects capabilities only through known labels and statuses", () => {
    const checks = projectEnrollmentCapabilities(result({ apiVersion: "itworx.enrollment-capabilities/v1", trust: { status: "ready", detail: "PRIVATE-CANARY" }, targetEnrollment: { status: "unavailable" } }, CAPABILITIES_TOOL));
    expect(checks[0]).toEqual({ label: "Enrollment trust", state: "passed" });
    expect(checks[1]).toEqual({ label: "Target enrollment", state: "blocked" });
    expect(checks[2]!.state).toBe("unknown");
    expect(JSON.stringify(checks)).not.toContain("PRIVATE-CANARY");
  });
});
