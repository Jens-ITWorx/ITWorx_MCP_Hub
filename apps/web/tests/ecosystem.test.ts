import { describe, expect, it } from "vitest";
import type { ConnectorStatus, DashboardSnapshot } from "../src/contracts";
import { buildEcosystem, impactOf, listNames, systemLabel } from "../src/ecosystem";
import { deriveSignals } from "../src/signals";

const connector = (id: string, type = id): ConnectorStatus => ({
  id, name: `${id} record`, project: "registered", state: "healthy", detail: "", connectorType: type,
  registrationState: "registered", readiness: { state: "healthy", detail: "", observedAt: null, source: "probed" },
});
const project = (slug: string, environment = "prod", health: DashboardSnapshot["projects"][number]["health"] = "healthy") => ({ slug, name: slug.toUpperCase(), environment, health, detail: `${environment} detail` });
const link = (from: string, to: string) => ({ project: from, connector: to, environments: ["prod"], verification: "verified" });
const snapshot = (overrides: Partial<DashboardSnapshot> = {}): DashboardSnapshot => ({
  generatedAt: "2026-12-01T10:00:00Z", staleAfterSeconds: 60,
  health: { hub: "healthy", gateway: "healthy", detail: "" },
  projects: [project("a"), project("b"), project("b", "dev", "unavailable"), project("c")],
  connectors: [connector("unused"), connector("gitea"), connector("knowledge")],
  bindings: [link("a", "gitea"), link("b", "gitea"), link("b", "knowledge"), link("ghost", "gitea"), link("a", "ghost")],
  denials: { count: 0, window: "" }, drift: { count: 0, projects: [], known: true, detail: "" }, activeClients: 0,
  backup: { state: "healthy", lastSuccessfulAt: null, detail: "" }, version: { application: "1", schema: "1" },
  ...overrides,
});
const build = (value: DashboardSnapshot) => buildEcosystem(value, deriveSignals(value, false));

describe("ecosystem", () => {
  it("links both sides and drops links to records that do not exist", () => {
    const web = build(snapshot());
    expect(web.links).toHaveLength(3);
    expect(web.systems.find((item) => item.id === "gitea")?.projects.sort()).toEqual(["a", "b"]);
    expect(web.projects.find((item) => item.slug === "b")?.systems.sort()).toEqual(["gitea", "knowledge"]);
  });

  it("merges a project's environments and keeps its worst state", () => {
    const merged = build(snapshot()).projects.find((item) => item.slug === "b");
    expect(merged).toMatchObject({ environments: ["prod", "dev"], health: "unavailable", detail: "dev detail" });
  });

  it("puts unlinked records last and keeps one order for the same data", () => {
    const web = build(snapshot());
    expect(web.systems.at(-1)?.id).toBe("unused");
    expect(web.projects.at(-1)?.slug).toBe("c");
    const shuffled = snapshot();
    shuffled.connectors.reverse(); shuffled.projects.reverse(); shuffled.bindings!.reverse();
    expect(build(shuffled).systems.map((item) => item.id)).toEqual(web.systems.map((item) => item.id));
    expect(build(shuffled).projects.map((item) => item.slug)).toEqual(web.projects.map((item) => item.slug));
  });

  it("tells who is hit by an outage and who has nothing else", () => {
    const { affected, stranded } = impactOf(build(snapshot()), "gitea");
    expect(affected.map((item) => item.slug).sort()).toEqual(["a", "b"]);
    expect(stranded.map((item) => item.slug)).toEqual(["a"]);
  });

  it("does not turn an unreported web into an empty one", () => {
    expect(build(snapshot({ bindings: undefined })).known).toBe(false);
    expect(build(snapshot({ bindings: [] })).known).toBe(true);
  });

  it("keeps record names when two connectors share a type", () => {
    const web = build(snapshot({ connectors: [connector("one", "gitea"), connector("two", "gitea")], bindings: [] }));
    expect(web.systems.map((item) => item.label)).toEqual(["one record", "two record"]);
    expect(systemLabel("brand-new", "Brand new")).toBe("Brand new");
    expect(listNames(["A", "B", "C", "D", "E"])).toBe("A, B, C and 2 more");
    expect(listNames(["A", "B"])).toBe("A and B");
  });
});
