import type { DashboardSnapshot, Health, ProjectConnectorLink } from "./contracts";
import type { RouteSignal, SystemSignals } from "./signals";

/**
 * The web of projects and the systems they use. Every page that shows a
 * relation reads it from here, so the map, the lists and the records agree.
 */
export interface SystemNode {
  id: string;
  label: string;
  route: RouteSignal;
  /** Slugs of the projects that use this system. */
  projects: string[];
}
export interface ProjectNode {
  slug: string;
  name: string;
  environments: string[];
  health: Health;
  detail: string;
  /** Ids of the systems this project uses. */
  systems: string[];
}
export interface Ecosystem {
  /** False when the control API did not report links: never draw "no links" then. */
  known: boolean;
  projects: ProjectNode[];
  systems: SystemNode[];
  links: ProjectConnectorLink[];
}

const labels: Record<string, string> = {
  appops: "AppOps",
  authentik: "Authentik",
  control: "Hub control",
  database: "Database metadata",
  deployment: "Deployments",
  gitea: "Gitea",
  ingestion: "Knowledge intake",
  knowledge: "Knowledge",
  mobilityops: "Fleet Ops",
  "nginx-proxy-manager": "Nginx Proxy Manager",
  observability: "Observability",
  opencode: "OpenCode jobs",
  "opencode-readonly": "OpenCode analysis",
  projectbrain: "ProjectBrain",
  rombuilder: "ROMbuilder",
  stitch: "Google Stitch",
  devrunbook: "DevRunbook",
  unraid: "Unraid",
};

/** A short system name; unknown types keep the name their catalog entry gives. */
export function systemLabel(type: string | null | undefined, fallback = ""): string {
  return (type ? labels[type] : undefined) ?? (fallback || type || "Unknown system");
}

function mean(values: number[]): number { return values.reduce((total, value) => total + value, 0) / values.length; }

/**
 * Order both columns so linked nodes sit near each other: each side takes the
 * average position of its neighbours until the order settles. Unlinked nodes
 * go last. The result depends only on the data, so the map never reshuffles.
 */
function settle(projects: ProjectNode[], systems: SystemNode[]): void {
  projects.sort((left, right) => right.systems.length - left.systems.length || left.name.localeCompare(right.name));
  systems.sort((left, right) => right.projects.length - left.projects.length || left.label.localeCompare(right.label));
  const arrange = <T extends { name: string }>(items: T[], position: (item: T) => number) => {
    const ranked = new Map(items.map((item) => [item, position(item)]));
    items.sort((left, right) => (ranked.get(left)! - ranked.get(right)!) || left.name.localeCompare(right.name));
  };
  for (let round = 0; round < 8; round += 1) {
    const systemIndex = new Map(systems.map((item, index) => [item.id, index / Math.max(1, systems.length - 1)]));
    arrange(projects, (item) => item.systems.length ? mean(item.systems.map((id) => systemIndex.get(id)!)) : 2);
    const projectIndex = new Map(projects.map((item, index) => [item.slug, index / Math.max(1, projects.length - 1)]));
    const named = systems.map((item) => ({ name: item.label, item }));
    arrange(named, ({ item }) => item.projects.length ? mean(item.projects.map((slug) => projectIndex.get(slug)!)) : 2);
    systems.splice(0, systems.length, ...named.map(({ item }) => item));
  }
}

export function buildEcosystem(snapshot: DashboardSnapshot, signals: SystemSignals): Ecosystem {
  const typeCount = new Map<string, number>();
  for (const route of signals.routes) if (route.type) typeCount.set(route.type, (typeCount.get(route.type) ?? 0) + 1);
  const systems: SystemNode[] = signals.routes.map((route) => ({
    id: route.id,
    // Two connectors of one type need their own names to be told apart.
    label: route.type && typeCount.get(route.type) === 1 ? systemLabel(route.type, route.name) : route.name,
    route,
    projects: [],
  }));
  const severity: Record<Health, number> = { unavailable: 0, degraded: 1, unknown: 2, healthy: 3 };
  const bySlug = new Map<string, ProjectNode>();
  for (const item of snapshot.projects) {
    const node = bySlug.get(item.slug);
    if (!node) { bySlug.set(item.slug, { slug: item.slug, name: item.name, environments: [item.environment], health: item.health, detail: item.detail, systems: [] }); continue; }
    node.environments.push(item.environment);
    if (severity[item.health] < severity[node.health]) { node.health = item.health; node.detail = item.detail; }
  }
  const systemById = new Map(systems.map((item) => [item.id, item]));
  const links = (snapshot.bindings ?? []).filter((link) => bySlug.has(link.project) && systemById.has(link.connector));
  for (const link of links) {
    bySlug.get(link.project)!.systems.push(link.connector);
    systemById.get(link.connector)!.projects.push(link.project);
  }
  const projects = [...bySlug.values()];
  settle(projects, systems);
  return { known: snapshot.bindings !== undefined, projects, systems, links };
}

/** What stops working when a system stops: every user, and those left with nothing else. */
export function impactOf(ecosystem: Ecosystem, systemId: string): { affected: ProjectNode[]; stranded: ProjectNode[] } {
  const affected = ecosystem.projects.filter((item) => item.systems.includes(systemId));
  return { affected, stranded: affected.filter((item) => item.systems.length === 1) };
}

export function listNames(names: string[], limit = 3): string {
  if (names.length <= 1) return names[0] ?? "";
  if (names.length > limit) return `${names.slice(0, limit).join(", ")} and ${names.length - limit} more`;
  return `${names.slice(0, -1).join(", ")} and ${names[names.length - 1]}`;
}

/** One record with everything it is linked to: the same map, zoomed in. */
export function neighbourhood(ecosystem: Ecosystem, node: { kind: "project" | "system"; id: string }): Ecosystem {
  const links = ecosystem.links.filter((link) => (node.kind === "project" ? link.project : link.connector) === node.id);
  const slugs = new Set(node.kind === "project" ? [node.id] : links.map((link) => link.project));
  const ids = new Set(node.kind === "system" ? [node.id] : links.map((link) => link.connector));
  return { known: ecosystem.known, links, projects: ecosystem.projects.filter((item) => slugs.has(item.slug)), systems: ecosystem.systems.filter((item) => ids.has(item.id)) };
}
