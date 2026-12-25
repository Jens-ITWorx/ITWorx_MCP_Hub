import { useCallback, useEffect, useState, type CSSProperties } from "react";
import { safeApiMessage } from "../api";
import type { DashboardSnapshot, ManagementApiClient, OperationsSummary } from "../contracts";
import { isSnapshotStale } from "../contracts";
import { formatBrusselsTime } from "../format";
import { SectionLinks } from "../components/SectionLinks";
import { Icon } from "../components/Icon";
import { MetricCard } from "../components/MetricCard";
import { StatusPill } from "../components/StatusPill";
import { useCan } from "../rbac-context";
import { aggregateTrend, alertDestination, type TrendBucket } from "../operator-data";
import { refreshLabel, useStatusRefresh } from "../status-refresh";
import { PlatformReadinessPanel } from "../components/PlatformReadinessPanel";
import { ReleaseProgressPanel } from "../components/ReleaseProgressPanel";
import { ApplicationOnboardingPanel } from "../components/ApplicationOnboardingPanel";
import type { PlatformReadinessSnapshot, ReleaseProgressSnapshot } from "../platform-operations";
import { useSignals } from "../signal-store";

function SummaryLoading() {
  return <div className="inline-loading" role="status"><span className="spinner spinner-small" aria-hidden="true" /><span>Loading operational summary…</span></div>;
}
function hourLabel(hour: string): string {
  return new Intl.DateTimeFormat("en-GB", { timeZone: "Europe/Brussels", hour: "2-digit", minute: "2-digit" }).format(new Date(hour));
}
function Trend({ points, label }: { points: TrendBucket[]; label: string }) {
  const [pinned, setPinned] = useState<TrendBucket | null>(null);
  const [hovered, setHovered] = useState<TrendBucket | null>(null);
  const selected = hovered ?? pinned;
  const setSelected = setPinned;
  const maximum = Math.max(1, ...points.map((item) => item.success + item.denied + item.error + item.rate_limited));
  const description = (point: TrendBucket) => `${formatBrusselsTime(point.hour)}${point.hour !== point.endHour ? ` to ${hourLabel(point.endHour)}` : ""}: ${point.success} success, ${point.denied} denied, ${point.error} errors, ${point.rate_limited} rate limited`;
  return <div className={label === "Four-hour call buckets" ? "mobile-trend" : "desktop-trend"}>
    <div className="trend-chart" role="group" aria-label={label} onMouseLeave={() => setHovered(null)}>{points.map((point) => {
      const total = point.success + point.denied + point.error + point.rate_limited;
      return <button type="button" className="trend-column" key={point.hour} aria-label={description(point)} aria-pressed={pinned?.hour === point.hour} onMouseEnter={() => setHovered(point)} onFocus={() => setSelected(point)} onClick={() => setSelected(point)}>
        <span className="trend-total">{total || ""}</span><span className="trend-stack" style={{ height: `${Math.max(4, (total / maximum) * 100)}%` }}>{total ? <><i className="trend-success" style={{ flexGrow: point.success }} /><i className="trend-denied" style={{ flexGrow: point.denied }} /><i className="trend-error" style={{ flexGrow: point.error }} /><i className="trend-limited" style={{ flexGrow: point.rate_limited }} /></> : <i className="trend-empty" />}</span><small>{hourLabel(point.hour)}</small>
      </button>;
    })}</div><p className="trend-detail" role="status">{selected ? description(selected) : "Hover or select a time bucket for its outcomes. Times shown in Brussels."}</p>
  </div>;
}

type OperationalRead = { snapshot: DashboardSnapshot; summary: OperationsSummary };
const sentence = (value: string) => value.charAt(0).toUpperCase() + value.slice(1).toLowerCase();

export function Operations({ path, navigate, snapshot: initialSnapshot, api }: { path: string; navigate: (next: string) => void; snapshot: DashboardSnapshot | null; api: ManagementApiClient }) {
  const canCheck = useCan("operations.check");
  const canInvoke = useCan("tool.invoke");
  const canReadAudit = useCan("audit.read");
  const [platform, setPlatform] = useState<PlatformReadinessSnapshot | null>(null);
  const [platformBusy, setPlatformBusy] = useState(false);
  const [platformError, setPlatformError] = useState<string | null>(null);
  const [release, setRelease] = useState<ReleaseProgressSnapshot | null>(null);
  const [releaseBusy, setReleaseBusy] = useState(false);
  const [releaseError, setReleaseError] = useState<string | null>(null);
  const refreshPlatform = async () => {
    if (platformBusy || !canCheck || !api.platformReadiness) return;
    setPlatformBusy(true); setPlatformError(null);
    try { setPlatform(await api.platformReadiness()); }
    catch (caught) { setPlatformError(safeApiMessage(caught)); }
    finally { setPlatformBusy(false); }
  };
  const refreshRelease = useCallback(async () => {
    if (!api.releaseProgress) return;
    setReleaseBusy(true); setReleaseError(null);
    try { setRelease(await api.releaseProgress()); }
    catch (caught) { setReleaseError(safeApiMessage(caught)); }
    finally { setReleaseBusy(false); }
  }, [api]);
  useEffect(() => { void refreshRelease(); }, [refreshRelease]);
  const read = useCallback(async () => { const [snapshot, summary] = await Promise.all([api.dashboard(), api.operationsSummary()]); return { snapshot, summary }; }, [api]);
  const stale = useCallback((value: OperationalRead) => isSnapshotStale(value.snapshot) || Date.now() - Date.parse(value.summary.generatedAt) > 60_000, []);
  const { value, status, error: refreshError, refresh } = useStatusRefresh<OperationalRead>(null, read, stale);
  const { snapshot: shared, check, history, publishSnapshot, publishCheck, expectFeedback } = useSignals();
  useEffect(() => { if (value) publishSnapshot(value.snapshot); }, [value, publishSnapshot]);
  const snapshot = shared ?? value?.snapshot ?? initialSnapshot;
  const summary = value?.summary ?? null;
  const summaryLoading = !summary && status === "refreshing";
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const section = new URLSearchParams(path.split("?")[1] ?? "").get("section");
  useEffect(() => { if (section && ["alerts", "checks", "recovery"].includes(section)) document.getElementById(`operations-${section}`)?.scrollIntoView({ block: "start" }); }, [section, summary]);
  const runCheck = async () => {
    if (busy) return;
    setBusy(true); setError("");
    try { const result = await api.runOperationsCheck(); publishCheck(result); await refresh(); }
    catch (caught) { setError(safeApiMessage(caught)); }
    finally { setBusy(false); }
  };
  if (!snapshot) return <section className="panel">{refreshError ? <div className="notice notice-danger" role="alert">{refreshError}<button type="button" onClick={() => void refresh()}>Retry</button></div> : <SummaryLoading />}</section>;
  const audit = summary?.audit24h;
  const totalCalls = audit ? audit.success + audit.denied + audit.error + audit.rate_limited : null;
  const snapshotStale = isSnapshotStale(snapshot);
  return <div className="resource-stack operations-page">
    <section tabIndex={-1} className="panel resource-page operations-overview" id="operations-checks">
      <div className="panel-heading"><div><h2>Operations</h2><p className="resource-description">Inspect connector checks, catalog parity, governed calls and recovery evidence.</p><span className={`freshness freshness-${status}`} role="status">{refreshLabel[status]}</span><SectionLinks sections={[["operations-checks", "Health"], ["operations-alerts", "Notifications"], ["operations-changes", "Recent changes"], ["operations-recovery", "Recovery"]]} /></div><div className="operations-actions"><button type="button" className="button button-small button-secondary" onClick={() => { expectFeedback(); void refresh(); }} disabled={status === "refreshing"}><Icon name="refresh" size={14} />Refresh status</button>{canCheck ? <button className="button button-small" onClick={() => void runCheck()} disabled={busy}>{busy ? "Checking live routes…" : "Run live checks"}</button> : null}</div></div>
      <div className="detail-grid"><MetricCard label="Reconcile drift" value={snapshot.drift.known ? `${snapshot.drift.count}` : "Unknown"} detail={snapshot.drift.known ? (snapshot.drift.projects.length ? snapshot.drift.projects.join(", ") : "No drift reported") : snapshot.drift.detail} status={snapshotStale ? "degraded" : !snapshot.drift.known ? "unknown" : snapshot.drift.count ? "degraded" : "healthy"} /><MetricCard label="Backup freshness" value={snapshot.backup.lastSuccessfulAt ? formatBrusselsTime(snapshot.backup.lastSuccessfulAt) : "Not recorded"} detail={snapshot.backup.detail} status={snapshotStale ? "degraded" : snapshot.backup.state} /><MetricCard label="Governed calls · 24h" value={totalCalls === null ? "Unknown" : `${totalCalls}`} detail={audit ? `${audit.success} success · ${audit.denied} denied · ${audit.error} errors · ${audit.rate_limited} limited` : summaryLoading ? "Loading call totals…" : "Summary unavailable; retry refresh"} /></div>
      {error || refreshError ? <div className="notice notice-danger" role="alert">{error || refreshError} Any retained observations keep their original timestamp.</div> : null}<p className="generated-time">Health snapshot {formatBrusselsTime(snapshot.generatedAt)}{snapshotStale ? " · stale" : ""}</p>
      {busy ? <div className="live-check-scan" role="status"><i aria-hidden="true" /><span>Checking live routes… each route answers in turn.</span></div> : null}
      {check && !busy ? <div className={check.healthy ? "live-check-summary live-check-healthy" : "live-check-summary live-check-attention"}><div><StatusPill value={check.healthy ? "healthy" : "degraded"} /><strong>{check.healthy ? "All checked connector paths responded" : "One or more connector paths need attention"}</strong><small>Checked {formatBrusselsTime(check.generatedAt)}</small></div><div className="connector-checks" role="status">{Object.entries(check.connectors).map(([name, item], index) => <div key={`${check.generatedAt}:${name}`} style={{ "--i": index } as CSSProperties}><StatusPill value={item.reachable ? "healthy" : "unavailable"} /><strong>{name}</strong>{item.connectorRefs?.map((connector) => <a key={connector.id} href={`/connectors/${encodeURIComponent(connector.id)}`} onClick={(event) => { event.preventDefault(); navigate(`/connectors/${encodeURIComponent(connector.id)}`); }}>{connector.name}</a>)}{item.connectorRefsTruncated && <small>First 100 registrations shown</small>}<span>{item.status} · {item.detail}</span></div>)}</div><p className="muted">This is an explicit point-in-time probe; automatic refresh does not run checks.</p></div> : <div className="notice notice-info">{canCheck ? "Run live checks to record a point-in-time connector observation." : "Live connector probes require the operator role."}</div>}
    </section>
    <section className="operations-grid">
      <article tabIndex={-1} className="panel attention-panel" id="operations-alerts"><div className="panel-heading"><div><h3>Current attention queue</h3></div>{summary ? <span className="tag">{summary.alerts.length} reported</span> : null}</div>
        {summaryLoading ? <SummaryLoading /> : !summary ? <div className="notice notice-warning">Alerts are unknown while the summary is unavailable.</div> : summary.alerts.length ? <div className="alert-list">{summary.alerts.map((alert) => { const href = alertDestination(alert.code, canReadAudit); return <div className={`notice ${alert.severity === "warning" ? "notice-warning" : "notice-info"}`} key={alert.code}><strong>{sentence(alert.code.replaceAll("_", " "))}<small>{sentence(alert.severity)}</small></strong><span>{alert.message}</span><a className="signal-next-step" href={href} onClick={(event) => { event.preventDefault(); navigate(href); }}>Inspect context <Icon name="arrow" size={14} /></a></div>; })}</div> : <div className="empty-line empty-success"><span aria-hidden="true">✓</span><span><strong>No alerts in the latest summary</strong><small>Generated {formatBrusselsTime(summary.generatedAt)}</small></span></div>}
      </article>
      <article className="panel trend-panel"><div className="panel-heading"><div><h3>Governed-call trend</h3></div>{summary ? <small className="generated-time">Updated {formatBrusselsTime(summary.generatedAt)}</small> : null}</div>
        <div className="chart-legend" aria-label="Chart legend"><span><i className="legend-success" />Success</span><span><i className="legend-denied" />Denied</span><span><i className="legend-error" />Error</span><span><i className="legend-limited" />Rate limited</span></div>
        {summaryLoading ? <SummaryLoading /> : summary?.trend.length ? <><Trend points={aggregateTrend(summary.trend, 1)} label="Hourly governed calls" /><Trend points={aggregateTrend(summary.trend, 4)} label="Four-hour call buckets" /></> : <div className="empty-line"><span aria-hidden="true">○</span><span>{summary ? "No call observations in this window" : "Call trend unavailable; refresh to retry"}</span></div>}
      </article>
    </section>
    <section className="panel changes-panel" tabIndex={-1} id="operations-changes">
      <div className="panel-heading"><h3>Recent changes</h3><span className="tag">This session</span></div>
      {history.length ? <ol>{history.map(entry => <li key={entry.id}>
        <time dateTime={entry.observedAt} title={entry.observedAt}>{formatBrusselsTime(entry.observedAt)}</time>
        <span>{entry.details.join(" · ")}</span>
      </li>)}</ol> : <p className="muted">Changes appear here when a refresh or live check detects a different status.</p>}
    </section>
    <section tabIndex={-1} className="panel recovery-panel" id="operations-recovery"><div className="panel-heading"><div><h3>Backup and restore</h3></div><StatusPill value={snapshotStale ? "degraded" : snapshot.backup.state} /></div><dl className="recovery-record"><dt>Last successful backup</dt><dd>{formatBrusselsTime(snapshot.backup.lastSuccessfulAt)}</dd><dt>Restore verification</dt><dd>{snapshot.backup.restoreVerified === true ? "Recorded as verified" : "Not verified in the current snapshot"}</dd><dt>Recorded artifacts</dt><dd>{snapshot.backup.artifactCount ?? "Unknown"}</dd><dt>Observation</dt><dd>{snapshot.backup.detail}</dd></dl><p className="muted">Recovery is an operator-run process. This browser displays evidence; it does not restore or change production state.</p></section>
    {canCheck && api.platformReadiness ? <PlatformReadinessPanel snapshot={platform} loading={platformBusy} error={platformError} onRefresh={() => void refreshPlatform()} /> : null}
    {api.releaseProgress ? <ReleaseProgressPanel snapshot={release} loading={releaseBusy} error={releaseError} onRefresh={() => void refreshRelease()} /> : null}
    <ApplicationOnboardingPanel api={api} canInvoke={canInvoke} />
  </div>;
}
