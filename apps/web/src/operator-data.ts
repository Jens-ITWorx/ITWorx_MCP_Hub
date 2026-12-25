import type { ConnectorDetailInfo, DashboardSnapshot, Health, OperationsSummary } from "./contracts";
import type { RouteSignal } from "./signals";

export interface ActionSignal { title: string; detail: string; impact: string; nextStep: string; status: Health; href: string; subsystem: string; project?: string; observedAt: string | null; }

export function actionInbox(snapshot: DashboardSnapshot, stale: boolean, canReadAudit: boolean): ActionSignal[] {
  const signals: ActionSignal[] = [];
  const add = (signal: Omit<ActionSignal, "observedAt">) => signals.push({ ...signal, observedAt: snapshot.generatedAt });
  if (stale) add({ title: "Operational data is stale", detail: "Health information has exceeded its freshness window.", impact: "Current availability is unknown until refreshed.", nextStep: "Refresh status before acting", status: "degraded", href: "/operations", subsystem: "Freshness" });
  for (const [subsystem, status, detail] of [["Hub", snapshot.health.hub, snapshot.health.hubDetail ?? snapshot.health.detail], ["Gateway", snapshot.health.gateway, "Trusted ContextForge route availability is not healthy."]] as const) {
    if (status !== "healthy") add({ title: `${subsystem} needs investigation`, detail, impact: "Governed requests may be unavailable.", nextStep: "Inspect operational checks", status, href: "/operations?section=checks", subsystem });
  }
  // Routes that were measured and failed are actionable. Several in the same
  // state become one grouped signal that opens the attention lens; a route
  // nobody has measured is information, not an action, and stays out.
  for (const state of ["unavailable", "degraded"] as const) {
    const group = snapshot.connectors.filter((item) => item.state === state);
    if (group.length === 1) {
      const connector = group[0]!;
      const href = connector.id ? `/connectors/${encodeURIComponent(connector.id)}` : `/connectors?q=${encodeURIComponent(connector.name)}`;
      add({ title: `${connector.name} · ${state}`, detail: connector.detail, impact: "Tools using this integration may be affected.", nextStep: "Inspect connector and scoped bindings", status: state, href, subsystem: connector.name, project: connector.project === "registered" ? undefined : connector.project });
    } else if (group.length > 1) {
      const names = group.map((item) => item.name);
      add({ title: `${group.length} routes ${state}`, detail: `${names.slice(0, 3).join(", ")}${names.length > 3 ? ` and ${names.length - 3} more` : ""}`, impact: state === "unavailable" ? "Tools on these routes cannot be reached." : "Tools on these routes may respond unreliably.", nextStep: "Review them in the attention lens", status: state, href: "/?lens=attention", subsystem: "Routes" });
    }
  }
  if (!snapshot.drift.known || snapshot.drift.count > 0) add({ title: "Catalog reconciliation needs attention", detail: snapshot.drift.known ? `${snapshot.drift.count} drifted gateway(s): ${snapshot.drift.projects.join(", ") || "Inspect reconciliation"}` : snapshot.drift.detail, impact: snapshot.drift.known ? "Published discovery may differ from the intended catalog." : "Published catalog parity is unknown.", nextStep: "Review catalog checks", status: snapshot.drift.known ? "degraded" : "unknown", href: "/operations?section=checks", subsystem: "Catalog" });
  if (snapshot.backup.state !== "healthy") add({ title: "Backup freshness needs attention", detail: snapshot.backup.detail, impact: "Recovery confidence requires a verified backup and restore record.", nextStep: "Inspect recovery evidence", status: snapshot.backup.state, href: "/operations?section=recovery", subsystem: "Recovery" });
  if (snapshot.denials.count > 0) add({ title: "Recent authorization denials", detail: `${snapshot.denials.count} in the ${snapshot.denials.window}${snapshot.denials.latestTool ? ` · latest ${snapshot.denials.latestTool}` : ""}`, impact: "Requests were blocked by governance; the cause requires authorized audit inspection.", nextStep: canReadAudit ? "Inspect matching audit activity" : "Inspect operational alerts; detailed audit requires auditor access", status: "unknown", href: canReadAudit ? `/audit${snapshot.denials.latestTool ? `?q=${encodeURIComponent(snapshot.denials.latestTool)}` : ""}` : "/operations?section=alerts", subsystem: "Authorization" });
  return signals;
}

export function alertDestination(code: string, canReadAudit: boolean): string {
  if (/BACKUP|RESTORE|RECOVERY/i.test(code)) return "/operations?section=recovery";
  if (/DRIFT|CATALOG|RECONCIL/i.test(code)) return "/tools";
  if (/DENI|AUTH/i.test(code) && canReadAudit) return "/audit";
  return "/operations?section=checks";
}

type Readiness = Omit<ConnectorDetailInfo["readiness"], "source"> & { source: string };
/** The registry's own observation while it is current. Without one, or once it is
 * too old, the route state applies: the reading the overview and the list show. */
export function currentReadiness(recorded: ConnectorDetailInfo["readiness"], route: RouteSignal | undefined): Readiness {
  if ((recorded.source !== "unavailable" && !recorded.stale) || !route?.observed) return recorded;
  return { reachable: route.state === "healthy" ? true : route.state === "unavailable" ? false : null, status: route.state, detail: route.detail, observedAt: route.observedAt, source: route.source === "live-check" ? "Live check" : "Background readiness probe" };
}

export type TrendBucket = OperationsSummary["trend"][number] & { endHour: string };
export function aggregateTrend(trend: OperationsSummary["trend"], size: number): TrendBucket[] {
  const buckets: TrendBucket[] = [];
  const width = Math.max(1, Math.floor(size));
  for (let index = 0; index < trend.length; index += width) {
    const group = trend.slice(index, index + width);
    const first = group[0];
    const last = group[group.length - 1];
    if (!first || !last) continue;
    buckets.push({ hour: first.hour, endHour: last.hour, success: group.reduce((total, item) => total + item.success, 0), denied: group.reduce((total, item) => total + item.denied, 0), error: group.reduce((total, item) => total + item.error, 0), rate_limited: group.reduce((total, item) => total + item.rate_limited, 0) });
  }
  return buckets;
}
