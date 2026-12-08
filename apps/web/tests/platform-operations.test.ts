import { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { afterEach, describe, expect, it, vi } from "vitest";
import { PlatformReadinessPanel } from "../src/components/PlatformReadinessPanel";
import { ReleaseProgressPanel } from "../src/components/ReleaseProgressPanel";
import { evidenceIsStale, evidenceMessage, evidenceOwner, layerEvidenceStatus, phaseEvidenceState, readinessEvidenceStatus, releaseEvidenceStatus, safeJobReference, safeRevision, safeToolNames, type PlatformReadinessSnapshot, type ReleaseProgressSnapshot } from "../src/platform-operations";

const at = "2026-10-11T00:00:00Z";
const revision = "a".repeat(40);
function readiness(): PlatformReadinessSnapshot {
  return { generatedAt: at, project: "server-ops", environment: "prod", status: "healthy", layers: ["source", "connector", "gateway", "public", "client"].map((id) => ({ id: id as PlatformReadinessSnapshot["layers"][number]["id"], status: "healthy", expectedCount: 29, observedCount: 29, missingTools: [], unexpectedTools: [], observedAt: at, sourceRevision: revision, detail: "Exact scoped tool set observed.", nextAction: "Continue monitoring." })) };
}
function release(): ReleaseProgressSnapshot {
  return { generatedAt: at, sourceRevision: revision, deployedRevision: revision, status: "healthy", phases: [{ id: "runtime", label: "Runtime verification", state: "passed", detail: "Revision verified.", observedAt: at, jobId: "22923" }], nextAction: "Continue monitoring." };
}
function setClock() { vi.useFakeTimers(); vi.setSystemTime(new Date(at)); }
afterEach(() => vi.useRealTimers());

describe("platform evidence truthfulness", () => {
  it("maps only known diagnostic codes and owners into display text", () => {
    expect(evidenceMessage("VERIFY_CONNECTOR_DISCOVERY")).toContain("running connector");
    expect(evidenceMessage("PRIVATE-CANARY")).not.toContain("PRIVATE-CANARY");
    expect(evidenceOwner("CI")).toBe("CI maintainer");
    expect(evidenceOwner("PRIVATE-CANARY")).toBe("Not recorded");
  });
  it("reports healthy only with all five fresh, observed, matching layers", () => {
    setClock();
    expect(readinessEvidenceStatus(readiness())).toBe("healthy");
    const missing = readiness(); missing.layers.pop();
    expect(readinessEvidenceStatus(missing)).toBe("unknown");
    expect(readinessEvidenceStatus(null)).toBe("unknown");
    expect(readinessEvidenceStatus(readiness(), true)).toBe("unknown");
  });
  it("finds missing tools even when total counts match", () => {
    setClock(); const snapshot = readiness();
    snapshot.layers[1]!.missingTools = ["server.appops.deployment.status"];
    snapshot.layers[1]!.unexpectedTools = ["server.appops.unexpected"];
    expect(layerEvidenceStatus(snapshot.layers[1]!)).toBe("degraded");
    expect(readinessEvidenceStatus(snapshot)).toBe("degraded");
  });
  it("does not convert missing observations, stale or future evidence to healthy", () => {
    setClock(); const snapshot = readiness();
    snapshot.layers[4]!.observedCount = null;
    expect(readinessEvidenceStatus(snapshot)).toBe("unknown");
    expect(evidenceIsStale(null)).toBe(true);
    expect(evidenceIsStale("invalid")).toBe(true);
    expect(evidenceIsStale("2026-10-11T00:01:00Z")).toBe(true);
    vi.advanceTimersByTime(60_001);
    expect(readinessEvidenceStatus(readiness())).toBe("unknown");
    expect(releaseEvidenceStatus(release())).toBe("unknown");
  });
  it("retains an explicit failure even when observation freshness expires", () => {
    setClock(); const snapshot = readiness();
    snapshot.layers[1]!.status = "degraded";
    vi.advanceTimersByTime(60_001);
    expect(readinessEvidenceStatus(snapshot)).toBe("degraded");
  });
  it("keeps source and deployed revision distinct and incomplete phases unproven", () => {
    setClock(); expect(releaseEvidenceStatus(release())).toBe("healthy");
    const mismatch = release(); mismatch.deployedRevision = "b".repeat(40);
    expect(releaseEvidenceStatus(mismatch)).toBe("degraded");
    mismatch.deployedRevision = null;
    expect(releaseEvidenceStatus(mismatch)).toBe("unknown");
    const pending = release(); pending.phases[0]!.state = "running";
    expect(releaseEvidenceStatus(pending)).toBe("unknown");
    pending.phases[0]!.state = "failed";
    expect(releaseEvidenceStatus(pending)).toBe("degraded");
  });
  it("does not mark a passed phase without an observation as verified", () => {
    setClock(); const snapshot = release(); snapshot.phases[0]!.observedAt = null;
    expect(phaseEvidenceState(snapshot.phases[0]!)).toBe("unknown");
    expect(releaseEvidenceStatus(snapshot)).toBe("unknown");
  });
  it("allows only bounded tool names, immutable revisions and job references", () => {
    expect(safeToolNames(["server.appops.deployment.status", "server.appops.deployment.status", "Authorization: Bearer secret", "https://host/?token=secret"])).toEqual(["server.appops.deployment.status"]);
    expect(safeRevision("main")).toBeNull();
    expect(safeRevision(revision)).toBe(revision);
    expect(safeJobReference("22923")).toBe("22923");
    expect(safeJobReference("job-c671cf0fe3e5")).toBe("job-c671cf0fe3e5");
    expect(safeJobReference("2e7114d9-5157-4533-974f-d75a987df35d")).toBeTruthy();
    expect(safeJobReference("https://host/?token=secret")).toBeNull();
  });
});

describe("platform panel semantic output", () => {
  it("renders scope, mismatch, exact missing tool, next step and observation time", () => {
    setClock(); const snapshot = readiness(); snapshot.layers[1]!.observedCount = 25;
    snapshot.layers[1]!.missingTools = ["server.appops.deployment.status"];
    snapshot.layers[1]!.nextAction = "VERIFY_CONNECTOR_DISCOVERY";
    const html = renderToStaticMarkup(createElement(PlatformReadinessPanel, { snapshot, loading: false, error: null, onRefresh: vi.fn() }));
    expect(html).toContain("server-ops"); expect(html).toContain("prod");
    expect(html).toContain("Allowed tools expected</dt><dd>29");
    expect(html).toContain("Tools observed</dt><dd>25");
    expect(html).toContain("server.appops.deployment.status");
    expect(html).toContain("Verify the running connector");
    expect(html).toContain(revision); expect(html).toContain("11 Oct 2026");
    expect(html).toContain("aria-labelledby"); expect(html).toContain("<ol");
  });
  it("hides raw failure payloads and cannot retain healthy status after an error", () => {
    setClock();
    for (const [component, snapshot] of [[PlatformReadinessPanel, readiness()], [ReleaseProgressPanel, release()]] as const) {
      const html = component === PlatformReadinessPanel
        ? renderToStaticMarkup(createElement(component, { snapshot: snapshot as PlatformReadinessSnapshot, loading: false, error: "Authorization: Bearer PRIVATE-CANARY", onRefresh: vi.fn() }))
        : renderToStaticMarkup(createElement(ReleaseProgressPanel, { snapshot: snapshot as ReleaseProgressSnapshot, loading: false, error: "Authorization: Bearer PRIVATE-CANARY", onRefresh: vi.fn() }));
      expect(html).not.toContain("PRIVATE-CANARY"); expect(html).toContain('role="alert"');
      expect(html).toContain('aria-label="Status: Unknown"');
    }
  });
  it("exposes loading state and disables duplicate refresh", () => {
    const html = renderToStaticMarkup(createElement(PlatformReadinessPanel, { snapshot: null, loading: true, error: null, onRefresh: vi.fn() }));
    expect(html).toContain('aria-busy="true"'); expect(html).toContain('aria-disabled="true"');
    expect(html).toContain("Loading capability observations");
    expect(html).toContain('aria-label="Status: Unknown"');
  });
  it("renders only evidence refresh controls with source and deployed revisions separately", () => {
    setClock(); const snapshot = release(); snapshot.deployedRevision = "b".repeat(40);
    const html = renderToStaticMarkup(createElement(ReleaseProgressPanel, { snapshot, loading: false, error: null, onRefresh: vi.fn() }));
    expect(html).toContain("Source revision"); expect(html).toContain("Deployed revision");
    expect(html).toContain(revision); expect(html).toContain("b".repeat(40));
    expect(html).toContain("Job reference</dt><dd><code>22923");
    expect(html.match(/<button/g)).toHaveLength(1);
    expect(html).not.toContain("href=");
  });
});
