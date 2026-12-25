import type { ConnectorToolCounts, DashboardSnapshot, Health, OperationsCheck } from "./contracts";

/**
 * One derivation for everything the shell and the overview say about the
 * governed request path. The route matrix, its tally, the ambient posture and
 * the lens counts all read from `deriveSignals`, so they can never disagree.
 */

export type RouteSource = "snapshot" | "live-check";
export interface RouteSignal {
  id: string;
  name: string;
  type: string | null;
  state: Health;
  /** False until a probe or live check has observed this route. */
  observed: boolean;
  source: RouteSource;
  observedAt: string | null;
  detail: string;
  registered: boolean;
  tools: ConnectorToolCounts | null;
}

export type Posture = "calm" | "attention" | "alarm" | "stale";
export interface RouteTally { total: number; healthy: number; unobserved: number; attention: number; down: number; }
export interface SystemSignals {
  stale: boolean;
  hub: Health;
  gateway: Health;
  routes: RouteSignal[];
  tally: RouteTally;
  posture: Posture;
  /** The strip's one-line verdict, naming the actual cause. */
  summary: string;
  checkedAt: string | null;
}

export type Lens = "all" | "healthy" | "attention" | "unobserved" | "writing" | "high-risk";
export const lenses: Array<{ id: Lens; label: string; hint: string; key: string }> = [
  { id: "all", label: "All systems", hint: "Every registered connector route", key: "1" },
  { id: "healthy", label: "Healthy", hint: "Routes observed healthy", key: "2" },
  { id: "attention", label: "Attention", hint: "Degraded or unavailable routes", key: "3" },
  { id: "unobserved", label: "Not observed", hint: "Routes without a probe or live check", key: "4" },
  { id: "writing", label: "Can write", hint: "Routes that carry tools able to change state", key: "5" },
  { id: "high-risk", label: "Highest risk", hint: "Routes that carry highest-risk tools", key: "6" },
];

const severity: Record<Health, number> = { unavailable: 0, degraded: 1, unknown: 2, healthy: 3 };

function time(value: string | null | undefined): number {
  const parsed = value ? Date.parse(value) : Number.NaN;
  return Number.isFinite(parsed) ? parsed : Number.NEGATIVE_INFINITY;
}

/** Live check readings keyed by connector id, newest first wins. */
function checkReadings(check: OperationsCheck | null): Map<string, { reachable: boolean; detail: string }> {
  const readings = new Map<string, { reachable: boolean; detail: string }>();
  if (!check) return readings;
  for (const item of Object.values(check.connectors)) {
    for (const ref of item.connectorRefs ?? []) readings.set(ref.id, { reachable: item.reachable, detail: `${item.status} · ${item.detail}` });
  }
  return readings;
}

export function deriveSignals(snapshot: DashboardSnapshot, stale: boolean, check: OperationsCheck | null = null): SystemSignals {
  const readings = checkReadings(check);
  const checkTime = time(check?.generatedAt);
  const routes: RouteSignal[] = snapshot.connectors.map((connector): RouteSignal => {
    const observedAt = connector.readiness?.observedAt ?? null;
    const reading = readings.get(connector.id);
    const base: RouteSignal = {
      id: connector.id,
      name: connector.name,
      type: connector.connectorType ?? null,
      state: connector.state,
      observed: connector.state !== "unknown" && connector.readiness?.source !== "not-probed",
      source: "snapshot",
      observedAt,
      detail: connector.detail,
      registered: connector.registrationState !== "invalid",
      tools: connector.tools ?? null,
    };
    // A live check newer than the snapshot's own observation takes over: the
    // operator just measured it, so the overview must show that measurement.
    if (reading && check && checkTime > time(observedAt)) {
      const measured: RouteSignal = { ...base, state: reading.reachable ? "healthy" : "unavailable", observed: true, source: "live-check", observedAt: check.generatedAt, detail: reading.detail };
      return measured;
    }
    return base;
  }).map((route) => (stale ? { ...route, state: "unknown" as const } : route));

  const tally: RouteTally = { total: routes.length, healthy: 0, unobserved: 0, attention: 0, down: 0 };
  for (const route of routes) {
    if (route.state === "healthy") tally.healthy += 1;
    else if (route.state === "unknown") tally.unobserved += 1;
    else if (route.state === "degraded") tally.attention += 1;
    else tally.down += 1;
  }
  const hub = stale ? "unknown" : snapshot.health.hub;
  const gateway = stale ? "unknown" : snapshot.health.gateway;
  const core = [hub, gateway];
  const posture: Posture = stale
    ? "stale"
    : core.includes("unavailable") || tally.down > 0
      ? "alarm"
      : core.includes("degraded") || core.includes("unknown") || tally.attention > 0 || (snapshot.drift.known && snapshot.drift.count > 0) || ["degraded", "unavailable"].includes(snapshot.backup.state)
        ? "attention"
        : "calm";
  const routesWord = (count: number) => `${count} ${count === 1 ? "route" : "routes"}`;
  const summary = stale ? "Snapshot out of date"
    : core.includes("unavailable") ? "Request path interrupted"
      : tally.down > 0 ? `${routesWord(tally.down)} unavailable`
        : core.includes("degraded") ? "Request path degraded"
          : tally.attention > 0 ? `${routesWord(tally.attention)} degraded`
            : hub === "unknown" ? "Policy gate not measured"
            : gateway === "unknown" ? "Gateway not measured"
            : snapshot.drift.known && snapshot.drift.count > 0 ? "Catalog drift detected"
              : ["degraded", "unavailable"].includes(snapshot.backup.state) ? "Backup needs attention"
                : tally.total > 0 && tally.unobserved === tally.total ? "Path up · routes not observed"
                  : tally.unobserved > 0 ? `Path up · ${tally.unobserved} not observed`
                    : "Request path nominal";
  return { stale, hub, gateway, routes, tally, posture, summary, checkedAt: check?.generatedAt ?? null };
}

export function matchesLens(route: RouteSignal, lens: Lens): boolean {
  switch (lens) {
    case "all": return true;
    case "healthy": return route.state === "healthy";
    case "attention": return route.state === "degraded" || route.state === "unavailable";
    case "unobserved": return route.state === "unknown";
    case "writing": return (route.tools?.writing ?? 0) > 0;
    case "high-risk": return (route.tools?.highRisk ?? 0) > 0;
  }
}

/** Problems first, then by tool volume, then by name: stable and meaningful. */
export function orderRoutes(routes: RouteSignal[]): RouteSignal[] {
  return [...routes].sort((left, right) => severity[left.state] - severity[right.state]
    || (right.tools?.total ?? 0) - (left.tools?.total ?? 0)
    || left.name.localeCompare(right.name));
}

export function lensCount(routes: RouteSignal[], lens: Lens): number {
  return routes.filter((route) => matchesLens(route, lens)).length;
}

export const postureLabel: Record<Posture, string> = {
  calm: "Request path nominal",
  attention: "Attention on the request path",
  alarm: "Request path interrupted",
  stale: "Snapshot out of date",
};

/** The strip's one-line verdict; a calm path with unmeasured routes says so. */
export function postureSummary(signals: SystemSignals): string {
  return signals.summary || postureLabel[signals.posture];
}

/** Compare observations, excluding the time of collection itself. */
export function readingChanges(before: DashboardSnapshot, after: DashboardSnapshot, previous: SystemSignals, current: SystemSignals) {
  const messages: string[] = [];
  if (previous.gateway !== current.gateway) messages.push(`Gateway ${current.gateway}`);
  if (previous.hub !== current.hub) messages.push(`Hub ${current.hub}`);
  const old = new Map(previous.routes.map(route => [route.id, route.state]));
  const routes = current.routes.filter(route => old.get(route.id) !== route.state);
  const remaining = new Set(current.routes.map(route => route.id));
  const removed = previous.routes.filter(route => !remaining.has(route.id));
  if (routes.length === 1 && routes[0]) messages.push(`${routes[0].name} ${routes[0].state}`);
  else if (routes.length) messages.push(`${routes.length} routes changed`);
  if (removed.length) messages.push(`${removed.length} route${removed.length === 1 ? "" : "s"} removed`);
  if (before.backup.state !== after.backup.state) messages.push(`Backup ${after.backup.state}`);
  else if (before.backup.lastSuccessfulAt !== after.backup.lastSuccessfulAt || before.backup.restoreVerified !== after.backup.restoreVerified) messages.push("Backup evidence updated");
  if (after.drift.known !== before.drift.known || after.drift.count !== before.drift.count || after.drift.projects.join() !== before.drift.projects.join()) {
    messages.push(!after.drift.known ? "Catalog drift unknown" : after.drift.count ? `Catalog drift · ${after.drift.count}` : "Catalog in sync");
  }
  if (before.denials.count !== after.denials.count) messages.push(`${after.denials.count} recent denials`);
  if (before.activeClients !== after.activeClients) messages.push(`${after.activeClients} active clients`);
  if (before.catalog?.tools !== after.catalog?.tools) messages.push("Tool count changed");
  if (JSON.stringify(before.projects) !== JSON.stringify(after.projects)) messages.push("Project status updated");
  return { messages, routes: routes.map(route => route.id) };
}
