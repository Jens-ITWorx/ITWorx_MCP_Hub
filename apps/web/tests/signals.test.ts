import { describe, expect, it } from "vitest";
import type { ConnectorStatus, DashboardSnapshot, OperationsCheck } from "../src/contracts";
import { deriveSignals, readingChanges, lensCount, matchesLens, orderRoutes, postureSummary } from "../src/signals";

function connector(id: string, state: ConnectorStatus["state"], tools = { total: 4, writing: 1, highRisk: 0 }, observedAt: string | null = null): ConnectorStatus {
  return { id, name: id, project: "registered", state, detail: `${id} detail`, connectorType: id, tools, registrationState: "registered", readiness: { state, detail: "", observedAt, source: state === "unknown" ? "not-probed" : "probed" } };
}

const snapshot: DashboardSnapshot = {
  generatedAt: "2026-12-01T10:00:00Z", staleAfterSeconds: 60,
  health: { hub: "healthy", gateway: "healthy", detail: "ok" },
  projects: [],
  connectors: [connector("gitea", "healthy", { total: 58, writing: 30, highRisk: 4 }, "2026-12-01T09:59:00Z"), connector("unraid", "unknown"), connector("appops", "degraded", { total: 2, writing: 2, highRisk: 0 }, "2026-12-01T09:58:00Z")],
  catalog: { tools: 64, readOnly: 30, byRisk: { R1: 40, R2: 20, R3: 4 } },
  denials: { count: 0, window: "24h" },
  drift: { count: 0, projects: [], known: true, detail: "" },
  activeClients: 1, backup: { state: "healthy", lastSuccessfulAt: null, detail: "" },
  version: { application: "1", schema: "1" },
};

describe("system signals", () => {
  it("tallies every route exactly once", () => {
    const { tally } = deriveSignals(snapshot, false);
    expect(tally).toEqual({ total: 3, healthy: 1, unobserved: 1, attention: 1, down: 0 });
    expect(tally.healthy + tally.unobserved + tally.attention + tally.down).toBe(tally.total);
  });

  it("raises attention for a degraded route but not for an unobserved one", () => {
    expect(deriveSignals(snapshot, false).posture).toBe("attention");
    const quiet = { ...snapshot, connectors: [snapshot.connectors[0]!, snapshot.connectors[1]!] };
    expect(deriveSignals(quiet, false).posture).toBe("calm");
    // Calm, but the strip must not call unmeasured routes nominal.
    expect(postureSummary(deriveSignals(quiet, false))).toBe("Path up · 1 not observed");
    const measured = { ...snapshot, connectors: [snapshot.connectors[0]!] };
    expect(postureSummary(deriveSignals(measured, false))).toBe("Request path nominal");
    // The strip names the cause instead of blaming the whole path.
    const down = { ...snapshot, connectors: [snapshot.connectors[0]!, connector("unraid", "unavailable"), connector("jira", "unavailable")] };
    expect(postureSummary(deriveSignals(down, false))).toBe("2 routes unavailable");
    expect(postureSummary(deriveSignals({ ...down, health: { ...down.health, gateway: "unavailable" } }, false))).toBe("Request path interrupted");
  });

  it("does not call the path up while the policy gate or gateway is not measured", () => {
    const measured = { ...snapshot, connectors: [snapshot.connectors[0]!] };
    const gate = deriveSignals({ ...measured, health: { ...measured.health, hub: "unknown" } }, false);
    expect(gate.posture).toBe("attention");
    expect(postureSummary(gate)).toBe("Policy gate not measured");
    const gateway = deriveSignals({ ...measured, health: { ...measured.health, gateway: "unknown" } }, false);
    expect(postureSummary(gateway)).toBe("Gateway not measured");
  });

  it("makes every route unknown and the posture stale when the snapshot is stale", () => {
    const signals = deriveSignals(snapshot, true);
    expect(signals.posture).toBe("stale");
    expect(signals.routes.every((route) => route.state === "unknown")).toBe(true);
    expect(signals.tally.unobserved).toBe(3);
  });

  it("lets a newer live check override the snapshot for the routes it measured", () => {
    const check: OperationsCheck = { generatedAt: "2026-12-01T10:05:00Z", healthy: false, connectors: {
      unraid: { reachable: false, status: "error", detail: "timeout", connectorRefs: [{ id: "unraid", name: "unraid" }] },
      appops: { reachable: true, status: "ready", detail: "ok", connectorRefs: [{ id: "appops", name: "appops" }] },
    } };
    const signals = deriveSignals(snapshot, false, check);
    const byId = Object.fromEntries(signals.routes.map((route) => [route.id, route]));
    expect(byId.unraid?.state).toBe("unavailable");
    expect(byId.unraid?.source).toBe("live-check");
    expect(byId.appops?.state).toBe("healthy");
    expect(byId.gitea?.source).toBe("snapshot");
    expect(signals.posture).toBe("alarm");
    expect(signals.tally).toEqual({ total: 3, healthy: 2, unobserved: 0, attention: 0, down: 1 });
  });

  it("ignores a live check that is older than the route's own observation", () => {
    const check: OperationsCheck = { generatedAt: "2026-12-01T09:00:00Z", healthy: false, connectors: {
      gitea: { reachable: false, status: "error", detail: "old", connectorRefs: [{ id: "gitea", name: "gitea" }] },
    } };
    expect(deriveSignals(snapshot, false, check).routes.find((route) => route.id === "gitea")?.state).toBe("healthy");
  });

  it("filters routes through lenses and orders problems first", () => {
    const { routes } = deriveSignals(snapshot, false);
    expect(lensCount(routes, "attention")).toBe(1);
    expect(lensCount(routes, "unobserved")).toBe(1);
    expect(lensCount(routes, "high-risk")).toBe(1);
    expect(routes.filter((route) => matchesLens(route, "writing")).map((route) => route.id)).toEqual(["gitea", "unraid", "appops"]);
    expect(orderRoutes(routes).map((route) => route.id)).toEqual(["appops", "unraid", "gitea"]);
  });
});

describe("status change feedback", () => {
  const compare = (next: DashboardSnapshot) => readingChanges(snapshot, next, deriveSignals(snapshot, false), deriveSignals(next, false));
  it("reports core failures even if connector states are unchanged", () => {
    const changed = compare({ ...snapshot, health: { ...snapshot.health, gateway: "unavailable" } });
    expect(changed.messages).toEqual(["Gateway unavailable"]);
    expect(changed.routes).toEqual([]);
  });
  it("distinguishes changing evidence and route removal from a clock tick", () => {
    expect(compare({ ...snapshot, generatedAt: "2026-12-01T10:00:30Z" }).messages).toEqual([]);
    const changed = compare({ ...snapshot, backup: { ...snapshot.backup, state: "degraded" },
      connectors: snapshot.connectors.slice(1), drift: { ...snapshot.drift, count: 2 } });
    expect(changed.messages).toEqual(["1 route removed", "Backup degraded", "Catalog drift · 2"]);
  });
});
