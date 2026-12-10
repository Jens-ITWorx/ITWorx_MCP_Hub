import { useCallback, useState, type MouseEvent } from "react";
import type { DashboardSnapshot, Health, ManagementApiClient } from "../contracts";
import { isSnapshotStale } from "../contracts";
import { formatBrusselsTime } from "../format";
import { Icon } from "../components/Icon";
import { McpTopology } from "../components/McpTopology";
import { MetricCard } from "../components/MetricCard";
import { StatusPill } from "../components/StatusPill";
import { useCan } from "../rbac-context";
import { actionInbox } from "../operator-data";
import { refreshLabel, useStatusRefresh } from "../status-refresh";
const healthRank: Record<Health, number> = { unavailable: 0, degraded: 1, unknown: 2, healthy: 3 };
/** Problems first, so slicing the list for the overview never hides them; stable otherwise. */
function problemsFirst<T>(items: T[], health: (item: T) => Health): T[] {
  return items.map((item, index) => ({ item, index })).sort((left, right) => healthRank[health(left.item)] - healthRank[health(right.item)] || left.index - right.index).map(({ item }) => item);
}
const PROJECT_LIMIT = 6;
const CONNECTOR_LIMIT = 5;
function healthLabel(value: Health) {
  return ({ healthy: "Healthy", degraded: "Degraded", unavailable: "Unavailable", unknown: "Unknown" } as const)[value];
}
export function Dashboard({ snapshot: initialSnapshot, api, navigate }: { snapshot: DashboardSnapshot; api: ManagementApiClient; reload?: () => void; navigate: (next: string) => void }) {
  const read = useCallback(() => api.dashboard(), [api]);
  const { value, status, error, refresh } = useStatusRefresh(initialSnapshot, read, isSnapshotStale);
  const snapshot = value ?? initialSnapshot;
  const stale = isSnapshotStale(snapshot);
  const currentHealth = (state: Health): Health => stale ? "unknown" : state;
  const exceptions = problemsFirst(actionInbox(snapshot, stale, useCan("audit.read")), (signal) => signal.status);
  const [showAllSignals, setShowAllSignals] = useState(false);
  const visibleSignals = showAllSignals ? exceptions : exceptions.slice(0, 4);
  const connectorHealth: Health = snapshot.connectors.some((connector) => ["degraded", "unavailable"].includes(connector.state)) ? "degraded" : snapshot.connectors.some((connector) => connector.state === "unknown") ? "unknown" : snapshot.connectors.length ? "healthy" : "unknown";
  const healthyConnectors = snapshot.connectors.filter((connector) => connector.state === "healthy").length;
  const firstSignal = exceptions[0];
  const headline = stale ? "Snapshot out of date" : error ? "Refresh unavailable" : firstSignal
    ? `${exceptions.length} signal${exceptions.length === 1 ? " needs" : "s need"} review`
    : "No active exceptions";
  const sortedProjects = problemsFirst(snapshot.projects, (project) => project.health);
  const visibleProjects = sortedProjects.slice(0, PROJECT_LIMIT);
  const hiddenProjects = snapshot.projects.length - visibleProjects.length;
  const visibleConnectors = problemsFirst(snapshot.connectors, (connector) => connector.state).slice(0, CONNECTOR_LIMIT);
  const hiddenConnectors = snapshot.connectors.length - visibleConnectors.length;
  const go = (event: MouseEvent<HTMLAnchorElement>, href: string) => {
    if (event.button !== 0 || event.metaKey || event.ctrlKey || event.shiftKey || event.altKey) return;
    event.preventDefault();
    navigate(href);
  };
  return <div className="dashboard">
    <section className="hero dashboard-hero" aria-label="Operational overview">
      <div className="hero-content">
        <div className="snapshot-heading">
          <span className="snapshot-icon"><Icon name="operations" size={21} /></span>
          <p className="eyebrow">Operational overview</p>
        </div>
        <h2>{headline}</h2>
        <p className="hero-copy">{stale || error ? "The last available snapshot is shown below." : firstSignal ? firstSignal.title : "No issues were reported in the latest snapshot."}</p>
        <div className="hero-actions">
          {firstSignal || error
            ? <a className="button" href="#attention-heading">Review action inbox <Icon name="arrow" size={15} /></a>
            : <a className="button" href="/operations" onClick={(event) => go(event, "/operations")}>Review operations <Icon name="arrow" size={15} /></a>}
          <a className="dashboard-text-link" href="/tools" onClick={(event) => go(event, "/tools")}>Open catalog <Icon name="arrow" size={15} /></a>
        </div>
        <div className="hero-meta"><span className={`freshness freshness-${status}`} role="status">{refreshLabel[status]}</span><span>Last synchronized</span><strong>{formatBrusselsTime(snapshot.generatedAt)}</strong></div>
      </div>
      <McpTopology
        hub={currentHealth(snapshot.health.hub)}
        gateway={currentHealth(snapshot.health.gateway)}
        connectors={snapshot.connectors.map((connector) => ({ name: connector.name, state: currentHealth(connector.state) }))}
      />
    </section>
    <section className="metric-grid primary-metrics" aria-label="Aggregate health">
      <MetricCard label="Hub control plane" value={stale ? "Stale" : healthLabel(snapshot.health.hub)} detail={snapshot.health.detail} status={currentHealth(snapshot.health.hub)} />
      <MetricCard label="Gateway route" value={stale ? "Stale" : healthLabel(snapshot.health.gateway)} detail="Trusted ContextForge route availability" status={currentHealth(snapshot.health.gateway)} />
      <MetricCard label="Project environments" value={`${snapshot.projects.length}`} detail={`${new Set(snapshot.projects.map((project) => project.slug)).size} governed projects`} />
      <MetricCard label="Connector routes" value={`${healthyConnectors} / ${snapshot.connectors.length}`} detail={stale ? "Healthy at last sync" : "Healthy of registered integrations"} status={currentHealth(connectorHealth)} />
    </section>
    <section className="panel exception-panel" aria-labelledby="attention-heading">
      <div className="panel-heading">
        <div><p className="eyebrow">Action Inbox</p><h3 id="attention-heading" tabIndex={-1}>{exceptions.length ? `${exceptions.length} actionable signal${exceptions.length === 1 ? "" : "s"}` : "No active exceptions"}</h3></div>
        <button className="button button-small button-secondary refresh-button" onClick={() => void refresh()} disabled={status === "refreshing"}><Icon name="refresh" size={14} />Refresh</button>
      </div>
      {error ? <div className="notice notice-danger" role="alert">{error} The last snapshot is retained; retry with Refresh.</div> : null}
      {exceptions.length === 0
        ? <div className="empty-line"><span>No actionable signals in this snapshot.</span></div>
        : <div className="exception-list">{visibleSignals.map((exception) => <a className="exception-item" href={exception.href} key={`${exception.title}-${exception.detail}`} onClick={(event) => go(event, exception.href)}><div><strong>{exception.title}</strong><small>{exception.project ? `${exception.project} · ` : ""}{exception.detail}</small><small>{exception.impact}</small><span className="signal-next-step">{exception.nextStep}</span><small className="signal-time">Snapshot {formatBrusselsTime(exception.observedAt)}</small></div><span className="exception-action"><StatusPill value={exception.status} /><Icon name="arrow" size={15} /></span></a>)}</div>}
      {exceptions.length > 4 && <button className="button button-secondary inbox-expand" aria-expanded={showAllSignals} onClick={() => setShowAllSignals((current) => !current)}>{showAllSignals ? "Show fewer signals" : `Show ${exceptions.length - 4} more signals`}</button>}
    </section>
    <section className="dashboard-columns">
      <article className="panel">
        <div className="panel-heading"><div><p className="eyebrow">Projects</p><h3>Project status</h3></div><span className="panel-link-group">{hiddenProjects > 0 ? <small className="more-count">{hiddenProjects} more</small> : null}<a href="/projects" onClick={(event) => go(event, "/projects")}>View all <Icon name="arrow" size={14} /></a></span></div>
        {snapshot.projects.length === 0 ? <div className="empty-line"><span aria-hidden="true">○</span><span>No projects have been registered.</span></div> : <><div className="table-wrap desktop-data-table" role="region" tabIndex={0} aria-label="Project status table"><table><caption className="sr-only">Project status</caption><thead><tr><th>Project</th><th>Environment</th><th>Health</th><th>Detail</th></tr></thead><tbody>{visibleProjects.map((project) => <tr key={`${project.slug}-${project.environment}`}><td><a className="record-link" href={`/projects/${encodeURIComponent(project.slug)}`} onClick={(event) => go(event, `/projects/${encodeURIComponent(project.slug)}`)}><strong>{project.name}</strong><small>{project.slug}</small></a></td><td>{project.environment}</td><td><StatusPill value={currentHealth(project.health)} /></td><td>{project.detail}</td></tr>)}</tbody></table></div><div className="mobile-record-list" aria-label="Project status records">{visibleProjects.map((project) => <article className="mobile-record" key={`${project.slug}-${project.environment}`}><div className="mobile-record-heading"><a className="record-link" href={`/projects/${encodeURIComponent(project.slug)}`} onClick={(event) => go(event, `/projects/${encodeURIComponent(project.slug)}`)}><strong>{project.name}</strong><small>{project.slug}</small></a><StatusPill value={currentHealth(project.health)} /></div><dl><dt>Environment</dt><dd>{project.environment}</dd><dt>Detail</dt><dd>{project.detail}</dd></dl></article>)}</div></>}
      </article>
      <article className="panel connector-panel">
        <div className="panel-heading"><div><p className="eyebrow">Connectors</p><h3>Integration signal</h3></div><span className="panel-link-group">{hiddenConnectors > 0 ? <small className="more-count">{hiddenConnectors} more</small> : null}<a href="/connectors" onClick={(event) => go(event, "/connectors")}>View all <Icon name="arrow" size={14} /></a></span></div>
        <div className="connector-score"><strong>{healthyConnectors}</strong><span>{stale ? "healthy at last sync" : "reported healthy"}<small>of {snapshot.connectors.length} registered routes</small></span></div>
        <div className="stack-list">{snapshot.connectors.length === 0 ? <div className="empty-line"><span aria-hidden="true">○</span><span>No connectors registered.</span></div> : visibleConnectors.map((connector) => <div className="stack-item" key={`${connector.project}-${connector.name}`}><div><strong>{connector.name}</strong><small>{connector.project} · {connector.detail}</small></div><StatusPill value={currentHealth(connector.state)} /></div>)}</div>
      </article>
    </section>
    <section className="metric-grid secondary-grid">
      <MetricCard label="Active clients" value={`${snapshot.activeClients}`} detail="Enabled management and MCP identities" />
      <MetricCard label="Recent denials" value={`${snapshot.denials.count}`} detail={`${snapshot.denials.window}${snapshot.denials.latestTool ? ` · latest ${snapshot.denials.latestTool}` : ""}`} />
      <MetricCard label="Reconcile drift" value={snapshot.drift.known ? `${snapshot.drift.count}` : "Unknown"} detail={snapshot.drift.known ? (snapshot.drift.projects.length ? snapshot.drift.projects.join(", ") : "No drift reported") : snapshot.drift.detail} status={currentHealth(!snapshot.drift.known ? "unknown" : snapshot.drift.count ? "degraded" : "healthy")} />
      <MetricCard label="Backup freshness" value={snapshot.backup.lastSuccessfulAt ? formatBrusselsTime(snapshot.backup.lastSuccessfulAt) : "Not recorded"} detail={snapshot.backup.detail} status={currentHealth(snapshot.backup.state)} />
      <MetricCard label="Release" value={snapshot.version.application} detail={`Schema ${snapshot.version.schema}`} />
    </section>
  </div>;
}
