import { useCallback, useEffect, useMemo, useRef, useState, type CSSProperties, type MouseEvent } from "react";
import type { DashboardSnapshot, Health, ManagementApiClient } from "../contracts";
import { isSnapshotStale } from "../contracts";
import { formatBrusselsTime } from "../format";
import { Icon } from "../components/Icon";
import { useInspector } from "../components/Inspector";
import { EcosystemMap, type MapNode } from "../components/EcosystemMap";
import { ProjectsOf, SystemsOf } from "../components/Relations";
import { SystemMark } from "../components/SystemMark";
import { MetricCard } from "../components/MetricCard";
import { StatusPill } from "../components/StatusPill";
import { useCan } from "../rbac-context";
import { actionInbox } from "../operator-data";
import { refreshLabel, useStatusRefresh } from "../status-refresh";
import { useSignals } from "../signal-store";
import { deriveSignals, lensCount, lenses, type Lens, type RouteSignal } from "../signals";
import { buildEcosystem, type ProjectNode, type SystemNode } from "../ecosystem";

const healthRank: Record<Health, number> = { unavailable: 0, degraded: 1, unknown: 2, healthy: 3 };
/** Problems first, so slicing the list for the overview never hides them; stable otherwise. */
function problemsFirst<T>(items: T[], health: (item: T) => Health): T[] {
  return items.map((item, index) => ({ item, index })).sort((left, right) => healthRank[health(left.item)] - healthRank[health(right.item)] || left.index - right.index).map(({ item }) => item);
}
const INBOX_LIMIT = 4;

function plural(count: number, one: string, many = `${one}s`): string { return `${count} ${count === 1 ? one : many}`; }

function observationText(route: RouteSignal, stale: boolean): string {
  if (stale) return "Unknown while the snapshot is out of date";
  if (route.source === "live-check") return "Live check by an operator";
  return route.observed ? "Background readiness probe" : "Not observed yet";
}

type Navigate = (next: string, options?: { replace?: boolean }) => void;

/** Read and write the overview's view state (lens, selected node) in the URL. */
function useOverviewParams(path: string, navigate: Navigate) {
  const query = (path.split("#")[0] ?? "").split("?")[1] ?? "";
  const params = useMemo(() => new URLSearchParams(query), [query]);
  const requested = params.get("lens");
  const lens: Lens = lenses.some((item) => item.id === requested) ? requested as Lens : "all";
  const route = params.get("route");
  const project = params.get("project");
  const selected = useMemo<MapNode | null>(() => route ? { kind: "system", id: route } : project ? { kind: "project", id: project } : null, [route, project]);
  const update = useCallback((changes: Record<string, string | null>) => {
    const next = new URLSearchParams(query);
    for (const [key, value] of Object.entries(changes)) {
      if (value === null || (key === "lens" && value === "all")) next.delete(key); else next.set(key, value);
    }
    const value = next.toString();
    navigate(value ? `/?${value}` : "/", { replace: true });
  }, [query, navigate]);
  return { lens, selected, update };
}

export function Dashboard({ snapshot: initialSnapshot, api, navigate, path = "/" }: { snapshot: DashboardSnapshot; api: ManagementApiClient; reload?: () => void; navigate: Navigate; path?: string }) {
  const read = useCallback(() => api.dashboard(), [api]);
  const { snapshot: shared, publishSnapshot, check, change, expectFeedback } = useSignals();
  const { value, status, error, refresh } = useStatusRefresh(shared ?? initialSnapshot, read, isSnapshotStale);
  const inspector = useInspector();
  const canReadAudit = useCan("audit.read");
  const canCheck = useCan("operations.check");
  const snapshot = shared ?? initialSnapshot;
  useEffect(() => { if (value) publishSnapshot(value); }, [value, publishSnapshot]);
  const stale = isSnapshotStale(snapshot);
  const signals = useMemo(() => deriveSignals(snapshot, stale, check), [snapshot, stale, check]);
  const ecosystem = useMemo(() => buildEcosystem(snapshot, signals), [snapshot, signals]);
  const { lens, selected, update } = useOverviewParams(path, navigate);
  const setLens = useCallback((next: Lens) => update({ lens: next }), [update]);

  // The inbox reads the same effective route states as the matrix above it.
  const effective = useMemo<DashboardSnapshot>(() => {
    if (stale) return snapshot;
    const byId = new Map(signals.routes.map((route) => [route.id, route]));
    return { ...snapshot, connectors: snapshot.connectors.map((connector) => { const route = byId.get(connector.id); return route ? { ...connector, state: route.state, detail: route.detail } : connector; }) };
  }, [snapshot, signals, stale]);
  const exceptions = problemsFirst(actionInbox(effective, stale, canReadAudit), (signal) => signal.status);
  const [showAllSignals, setShowAllSignals] = useState(false);
  const visibleSignals = showAllSignals ? exceptions : exceptions.slice(0, INBOX_LIMIT);
  const firstSignal = exceptions[0];
  const headline = stale ? "Snapshot out of date" : error ? "Refresh unavailable" : firstSignal
    ? `${exceptions.length} signal${exceptions.length === 1 ? " needs" : "s need"} review`
    : "No active exceptions";
  const currentHealth = (state: Health): Health => stale ? "unknown" : state;
  const go = (event: MouseEvent<HTMLAnchorElement>, href: string) => {
    if (event.button !== 0 || event.metaKey || event.ctrlKey || event.shiftKey || event.altKey) return;
    event.preventDefault();
    if (href.startsWith("/?")) {
      // A grouped signal opens its lens on this page: bring the path into view.
      navigate(href, { replace: true });
      document.getElementById("request-path")?.scrollIntoView({ behavior: document.documentElement.dataset.motion === "on" ? "smooth" : "auto", block: "start" });
      return;
    }
    navigate(href);
  };

  const systemBody = useCallback((system: SystemNode) => {
    const { route } = system;
    return <>
      <div className="inspector-relation"><h3>{system.projects.length ? `Used by ${plural(system.projects.length, "project")}` : "Used by"}</h3><ProjectsOf system={system} ecosystem={ecosystem} navigate={navigate} limit={12} /></div>
      <dl className="inspector-facts">
        <dt>State</dt><dd><StatusPill value={route.state} /></dd>
        <dt>Observation</dt><dd>{observationText(route, stale)}{route.observedAt && !stale ? <small>{formatBrusselsTime(route.observedAt)}</small> : null}</dd>
        <dt>Detail</dt><dd>{route.detail || "No detail reported."}</dd>
        <dt>Tools</dt><dd>{route.tools ? <>{plural(route.tools.total, "tool")}<small>{route.tools.writing} can write, {route.tools.highRisk} highest risk</small></> : "Not reported by this control API"}</dd>
        <dt>Record</dt><dd>{route.name}<small>{route.registered ? "Valid catalog entry" : "Invalid catalog entry"}</small></dd>
      </dl>
      <div className="inspector-actions">
        <a className="button button-small" href={`/connectors/${encodeURIComponent(route.id)}`} onClick={(event) => go(event, `/connectors/${encodeURIComponent(route.id)}`)}>Open connector</a>
        {route.type && route.tools?.total ? <a className="button button-small button-secondary" href={`/tools?system=${encodeURIComponent(route.type)}`} onClick={(event) => go(event, `/tools?system=${encodeURIComponent(route.type ?? "")}`)}>Show its tools</a> : null}
        {canCheck ? <a className="button button-small button-secondary" href="/operations?section=checks" onClick={(event) => go(event, "/operations?section=checks")}>Run live checks</a> : null}
      </div>
      <p className="inspector-note">{route.source === "live-check" ? "This state comes from the most recent live check, which is newer than the snapshot’s own observation." : "Automatic refresh never probes connectors. A live check on Operations records a new observation."}</p>
    </>;
  }, [stale, canCheck, ecosystem, navigate]);

  // The spine's three stages, explained from the same snapshot.
  const inspectStage = (stage: "client" | "policy" | "gateway") => {
    if (selected) update({ route: null, project: null });
    const state = stage === "policy" ? signals.hub : stage === "gateway" ? signals.gateway : null;
    const title = stage === "client" ? "Client" : stage === "policy" ? "Policy gate" : "Gateway";
    const role = stage === "client" ? "An MCP client (Codex or another agent) authenticates with a scoped machine identity and calls tools."
      : stage === "policy" ? "The hub checks identity, project scope and the tool's risk class before any call is forwarded."
        : "ContextForge receives allowed calls and forwards them to the connector route that owns the tool.";
    inspector.open({ key: `stage:${stage}`, eyebrow: "Request path", title, body: <>
      <dl className="inspector-facts">
        {state ? <><dt>State</dt><dd><StatusPill value={state} /></dd></> : null}
        <dt>Role</dt><dd>{role}</dd>
        {state ? <><dt>Detail</dt><dd>{(stage === "policy" ? snapshot.health.hubDetail : undefined) || snapshot.health.detail || "No detail reported."}</dd></> : null}
        {stage === "gateway" ? <><dt>Routes</dt><dd>{plural(signals.tally.total, "route")}<small>{signals.tally.healthy} healthy, {signals.tally.attention + signals.tally.down} need attention, {signals.tally.unobserved} not observed</small></dd></> : null}
      </dl>
      <div className="inspector-actions">
        {stage === "client" ? <a className="button button-small" href="/clients" onClick={(event) => go(event, "/clients")}>Open clients <Icon name="arrow" size={14} /></a> : null}
        {stage === "policy" ? <a className="button button-small" href="/policies" onClick={(event) => go(event, "/policies")}>Open policies <Icon name="arrow" size={14} /></a> : null}
        {stage === "gateway" ? <a className="button button-small" href="/servers" onClick={(event) => go(event, "/servers")}>Open MCP servers <Icon name="arrow" size={14} /></a> : null}
      </div>
    </> });
  };

  // Lens keys 1–6 on the overview (never while typing or over a dialog).
  useEffect(() => {
    const onKeyDown = (event: KeyboardEvent) => {
      if (event.ctrlKey || event.metaKey || event.altKey || event.defaultPrevented) return;
      const target = event.target as HTMLElement | null;
      if (target && (target.isContentEditable || ["INPUT", "TEXTAREA", "SELECT"].includes(target.tagName))) return;
      if (document.querySelector('[role="dialog"][aria-modal="true"]')) return;
      const item = lenses.find((candidate) => candidate.key === event.key);
      if (!item) return;
      if (lensCount(signals.routes, item.id) === 0 && item.id !== "all") return;
      event.preventDefault();
      setLens(item.id);
    };
    document.addEventListener("keydown", onKeyDown);
    return () => document.removeEventListener("keydown", onKeyDown);
  }, [signals.routes, setLens]);

  const projectBody = useCallback((project: ProjectNode) => {
    const environments = snapshot.projects.filter((item) => item.slug === project.slug);
    const links = ecosystem.links.filter((link) => link.project === project.slug);
    return <>
      <div className="inspector-relation"><h3>{project.systems.length ? `Uses ${plural(project.systems.length, "system")}` : "Uses"}</h3><SystemsOf project={project} ecosystem={ecosystem} navigate={navigate} /></div>
      <dl className="inspector-facts">
        <dt>Catalog</dt><dd>{project.detail}<small>{project.slug}</small></dd>
        {links.some((link) => link.verification !== "verified") ? <><dt>Unverified</dt><dd>{links.filter((link) => link.verification !== "verified").map((link) => ecosystem.systems.find((item) => item.id === link.connector)?.label ?? link.connector).join(", ")}<small>These bindings still need verification</small></dd></> : null}
      </dl>
      <h3 className="inspector-subhead">{environments.length === 1 ? "Environment" : "Environments"}</h3>
      <ul className="inspector-list">{environments.map((item) => <li key={item.environment}><span>{item.environment}</span><StatusPill kind="registration" value={item.health} /></li>)}</ul>
      <div className="inspector-actions">
        <a className="button button-small" href={`/projects/${encodeURIComponent(project.slug)}`} onClick={(event) => go(event, `/projects/${encodeURIComponent(project.slug)}`)}>Open project</a>
        <a className="button button-small button-secondary" href={`/tools?project=${encodeURIComponent(project.slug)}`} onClick={(event) => go(event, `/tools?project=${encodeURIComponent(project.slug)}`)}>Show its tools</a>
      </div>
    </>;
  }, [snapshot, ecosystem, navigate]);

  const entryFor = useCallback((node: MapNode) => {
    if (node.kind === "system") {
      const system = ecosystem.systems.find((item) => item.id === node.id);
      return system ? { key: `route:${system.id}`, eyebrow: "System", title: system.label, mark: <SystemMark type={system.route.type} size={22} />, body: systemBody(system) } : null;
    }
    const project = ecosystem.projects.find((item) => item.slug === node.id);
    return project ? { key: `project:${project.slug}`, eyebrow: "Project", title: project.name, body: projectBody(project) } : null;
  }, [ecosystem, systemBody, projectBody]);
  const inspect = (node: MapNode) => {
    const entry = entryFor(node);
    if (!entry) return;
    if (inspector.entry?.key === entry.key) { inspector.close(); return; }
    update(node.kind === "system" ? { route: node.id, project: null } : { project: node.id, route: null });
    inspector.open(entry);
  };
  // The URL owns the selection: open it on arrival, keep it live on refresh,
  // and drop it from the URL when the inspector is closed.
  const openKey = inspector.entry?.key ?? null;
  const previousKey = useRef<string | null>(null);
  useEffect(() => {
    const was = previousKey.current;
    previousKey.current = openKey;
    if (!openKey && (was?.startsWith("route:") || was?.startsWith("project:"))) { if (selected) update({ route: null, project: null }); return; }
    if (!selected) return;
    const entry = entryFor(selected);
    if (!entry) { inspector.close(); update({ route: null, project: null }); return; }
    if (openKey && openKey !== entry.key) return;
    inspector.open(entry);
    // `inspector.open` is stable; re-run only when the data or selection changes.
  }, [openKey, selected, entryFor, update]);

  return <div className="dashboard">
    <section className="overview-path" id="request-path" aria-label="Operational overview">
      <header className="path-header">
        <div className="path-title">
          <h2>{headline}</h2>
          <p className="path-sub">{stale || error ? "The last available snapshot is shown below." : firstSignal ? firstSignal.title : "No issues were reported in the latest snapshot."}</p>
        </div>
        <div className="path-actions">
          {firstSignal || error
            ? <a className="button" href="#attention-heading">Review action inbox</a>
            : <a className="button" href="/operations" onClick={(event) => go(event, "/operations")}>Review operations</a>}
          <p className="path-freshness" title={`Snapshot ${formatBrusselsTime(snapshot.generatedAt)}`}><span className={`freshness freshness-${status}`} role="status">{refreshLabel[status]}</span></p>
        </div>
      </header>
      <div className="lens-bar" role="group" aria-label="Focus lens">
        {lenses.map((item) => {
          const count = lensCount(signals.routes, item.id);
          const mark = item.id === "healthy" ? "healthy" : item.id === "attention" ? (signals.tally.down > 0 ? "unavailable" : "degraded") : item.id === "unobserved" ? "unknown" : null;
          return <button key={item.id} type="button" className={`lens lens-${item.id}${lens === item.id ? " lens-active" : ""}`} aria-pressed={lens === item.id} disabled={count === 0 && lens !== item.id} title={`${item.hint} · key ${item.key}`} aria-keyshortcuts={item.key} onClick={() => setLens(item.id)}>{mark ? <i className={`lens-mark lens-mark-${mark}`} aria-hidden="true" /> : null}{item.label}<span key={count} className="lens-count">{count}</span></button>;
        })}
      </div>
      <EcosystemMap ecosystem={ecosystem} hub={signals.hub} gateway={signals.gateway} clients={snapshot.activeClients} lens={lens} selected={selected} onSelectProject={(project) => inspect({ kind: "project", id: project.slug })} onSelectSystem={(system) => inspect({ kind: "system", id: system.id })} onSelectStage={inspectStage} changedIds={change?.routes ?? []} catalog={snapshot.catalog} />
    </section>

    <div className="overview-grid">
      <section className="panel exception-panel" aria-labelledby="attention-heading">
        <div className="panel-heading">
          <div><h3 id="attention-heading" tabIndex={-1}>{exceptions.length ? `${exceptions.length} actionable signal${exceptions.length === 1 ? "" : "s"}` : "No active exceptions"}</h3></div>
          <button className="button button-small button-secondary refresh-button" onClick={() => { expectFeedback(); void refresh(); }} disabled={status === "refreshing"}><Icon name="refresh" size={14} />Refresh</button>
        </div>
        {error ? <div className="notice notice-danger" role="alert">{error} The last snapshot is retained; retry with Refresh.</div> : null}
        {exceptions.length === 0
          ? <div className="empty-line empty-success"><span aria-hidden="true">✓</span><span><strong>Nothing needs review</strong><small>Snapshot {formatBrusselsTime(snapshot.generatedAt)}</small></span></div>
          : <div className="exception-list">{visibleSignals.map((exception, index) => <a style={index >= INBOX_LIMIT ? { "--i": index - INBOX_LIMIT } as CSSProperties : undefined} className={`exception-item exception-${exception.status}${index >= INBOX_LIMIT ? " exception-extra" : ""}`} href={exception.href} key={`${exception.title}-${exception.detail}`} onClick={(event) => go(event, exception.href)}>
            <span className="exception-mark" aria-hidden="true" />
            <div><strong>{exception.title}</strong><span className="sr-only"> · {exception.status}</span><span className="exception-more"><small>{exception.project ? `${exception.project} · ` : ""}{exception.detail}</small><small>{exception.impact}</small><span className="signal-next-step">{exception.nextStep}</span><small className="signal-time">Snapshot {formatBrusselsTime(exception.observedAt)}</small></span></div>
            <span className="exception-action"><Icon name="arrow" size={15} /></span>
          </a>)}</div>}
        {signals.tally.unobserved > 0 && !stale ? <p className="inbox-note"><i className="lens-mark lens-mark-unknown" aria-hidden="true" />{signals.tally.unobserved === 1 ? "1 route has" : `${signals.tally.unobserved} routes have`} not been measured yet.{canCheck ? <> <a href="/operations?section=checks" onClick={(event) => go(event, "/operations?section=checks")}>Run live checks</a></> : " An operator can run live checks."}</p> : null}
        {exceptions.length > INBOX_LIMIT && <button className="button button-small button-quiet inbox-expand" aria-expanded={showAllSignals} onClick={() => setShowAllSignals((current) => !current)}>{showAllSignals ? "Show fewer signals" : `Show ${exceptions.length - INBOX_LIMIT} more signals`}</button>}
      </section>

      <section className="panel estate-panel" aria-label="Aggregate health" tabIndex={0} title="Focus or hover to read the details">
        <div className="panel-heading"><div><h3>Platform</h3></div></div>
        <div className="metric-grid primary-metrics">
          <MetricCard quiet label="Project environments" value={`${snapshot.projects.length}`} detail={`${new Set(snapshot.projects.map((project) => project.slug)).size} governed projects`} />
          <MetricCard quiet label="Active clients" value={`${snapshot.activeClients}`} detail="Enabled management and MCP identities" />
          <MetricCard quiet={snapshot.denials.count === 0} label="Recent denials" value={`${snapshot.denials.count}`} detail={`${snapshot.denials.window}${snapshot.denials.latestTool ? ` · latest ${snapshot.denials.latestTool}` : ""}`} />
          <MetricCard label="Reconcile drift" value={snapshot.drift.known ? `${snapshot.drift.count}` : "Unknown"} detail={snapshot.drift.known ? (snapshot.drift.projects.length ? snapshot.drift.projects.join(", ") : "No drift reported") : snapshot.drift.detail} status={currentHealth(!snapshot.drift.known ? "unknown" : snapshot.drift.count ? "degraded" : "healthy")} quiet={!stale && snapshot.drift.known && snapshot.drift.count === 0} />
          <MetricCard label="Backup freshness" value={snapshot.backup.lastSuccessfulAt ? formatBrusselsTime(snapshot.backup.lastSuccessfulAt) : "Not recorded"} detail={snapshot.backup.detail} status={currentHealth(snapshot.backup.state)} />
        </div>
      </section>
    </div>
  </div>;
}
