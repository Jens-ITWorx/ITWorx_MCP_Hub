import { useState } from "react";
import { createRoot } from "react-dom/client";
import { PlatformReadinessPanel } from "../src/components/PlatformReadinessPanel";
import { ReleaseProgressPanel } from "../src/components/ReleaseProgressPanel";
import { SessionMenu } from "../src/components/SessionMenu";
import { ErrorPanel } from "../src/components/ErrorPanel";
import { ApplicationOnboardingPanel } from "../src/components/ApplicationOnboardingPanel";
import { CAPABILITIES_TOOL } from "../src/enrollment-readiness";
import type { ManagementApiClient } from "../src/contracts";
import type { PlatformReadinessSnapshot, ReleaseProgressSnapshot } from "../src/platform-operations";
import "../src/styles.css";

const mode = new URLSearchParams(location.search).get("mode");
const at = new Date(Date.now() - (mode === "stale" ? 120_000 : 0)).toISOString();
const revision = "a".repeat(40);
const snapshot: PlatformReadinessSnapshot = {
  generatedAt: at, project: "server-operations", environment: "production", status: "degraded",
  layers: [{ id: "connector", status: "degraded", expectedCount: 29, observedCount: 25, missingTools: ["server.appops.deployment.status", "server.appops.self_upgrade.preflight", "server.appops.self_upgrade.apply", "server.appops.self_upgrade.status"], unexpectedTools: [], observedAt: at, sourceRevision: revision, detail: "Four allowed tools are absent from the observed connector.", nextAction: "Promote the qualified connector through the controlled deployment route." },
    { id: "client", status: "unknown", expectedCount: 29, observedCount: null, missingTools: [], unexpectedTools: [], observedAt: null, sourceRevision: null, detail: "No client observation has been recorded.", nextAction: "Verify the existing client binding after public discovery passes." }],
};
const release: ReleaseProgressSnapshot = {
  generatedAt: at, sourceRevision: revision, deployedRevision: "b".repeat(40), status: "unknown",
  phases: [{ id: "ci", label: "Required CI", state: "running", detail: "The backend check is still running.", observedAt: at, jobId: "22923" }, { id: "runtime", label: "Runtime verification", state: "unknown", detail: "Runtime acceptance has not been recorded.", observedAt: null, jobId: null }],
  nextAction: "WAIT_FOR_CI",
};
function Fixture() {
  const [refreshes, setRefreshes] = useState(0);
  const [loading, setLoading] = useState(mode === "loading");
  const onRefresh = () => { setLoading(true); window.setTimeout(() => { setRefreshes((value) => value + 1); setLoading(false); }, 150); };
  const error = mode === "error" ? "Authorization: Bearer PRIVATE-CANARY" : null;
  if (mode?.startsWith("enrollment")) {
    const api: Pick<ManagementApiClient, "invokeTool"> = { invokeTool: async (input) => {
      if (input.project !== "server-ops" || input.environment !== "prod") throw new Error("Wrong test scope");
      setRefreshes((value) => value + 1);
      await new Promise((resolve) => window.setTimeout(resolve, 100));
      if (mode === "enrollment-error") throw new Error("PRIVATE-CANARY");
      const capability = input.tool === CAPABILITIES_TOOL;
      const payload = capability ? { apiVersion: "itworx.enrollment-capabilities/v1", trust: { status: "ready" } } : { status: "ready", blockers: [], checks: ["enrollment_trust", "controller_identity", "network", "autonomous_profile", "deployment_profile", "application_identity", "container_identity", "secret_store", "controller_bootstrap_secret", "controller_target"].map((code) => ({ code, status: "passed", detail: "PRIVATE-CANARY" })) };
      return { ok: true, tool: input.tool, traceId: "test", structuredContent: payload };
    } };
    return <main style={{ maxWidth: 1200, margin: "auto", padding: 16 }}><h1>Onboarding component tests</h1><h2>Application onboarding</h2><ApplicationOnboardingPanel api={api} canInvoke={mode !== "enrollment-viewer"} /><p role="status">Tool calls: {refreshes}</p></main>;
  }
  if (mode === "session") return <main style={{ maxWidth: 1200, margin: "auto", padding: 16 }}><header className="topbar"><button className="nav-trigger" type="button" aria-label="Open navigation"><span /><span /><span /></button><div className="topbar-title"><h1>Overview</h1></div><div className="topbar-actions"><button className="command-trigger" type="button" aria-label="Open quick jump">⌕</button><SessionMenu subject="test-account-without-management-role" roles={[]} /></div></header><ErrorPanel message="Access denied" forbidden subject="test-account-without-management-role" roles={[]} retry={() => setRefreshes((value) => value + 1)} /><p role="status">Session checks: {refreshes}</p></main>;
  return <main style={{ maxWidth: 1200, margin: "auto", padding: 16 }}><h1>Platform component tests</h1><h2>Operational evidence</h2><p role="status">Refresh completions: {refreshes}</p><div className="resource-stack"><PlatformReadinessPanel snapshot={mode === "empty" || mode === "loading" ? null : snapshot} loading={loading} error={error} onRefresh={onRefresh} /><ReleaseProgressPanel snapshot={mode === "empty" || mode === "loading" ? null : release} loading={loading} error={error} onRefresh={onRefresh} /></div></main>;
}
createRoot(document.getElementById("root")!).render(<Fixture />);
