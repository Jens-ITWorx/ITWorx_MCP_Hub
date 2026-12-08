import { useId } from "react";
import { formatBrusselsTime } from "../format";
import { evidenceIsStale, evidenceMessage, layerEvidenceStatus, platformLayerLabels, readinessEvidenceStatus, safeRevision, safeToolNames, type EvidencePanelProps, type PlatformReadinessSnapshot } from "../platform-operations";
import { StatusPill } from "./StatusPill";
import "../styles/platform-operations.css";

export function PlatformReadinessPanel({ snapshot, loading, error, onRefresh }: EvidencePanelProps<PlatformReadinessSnapshot>) {
  const headingId = useId();
  return <section className="panel platform-evidence-panel" aria-labelledby={headingId} aria-busy={loading}>
    <div className="panel-heading"><div><p className="eyebrow">Connector capabilities</p><h3 id={headingId}>AppOps tool availability</h3><p className="resource-description">Compare the tools allowed for this scope across the delivery path.</p></div><button type="button" className="button button-small button-secondary" aria-disabled={loading} onClick={() => { if (!loading) onRefresh(); }}>{loading ? "Refreshing tool evidence…" : "Refresh tool evidence"}</button></div>
    <div className="platform-evidence-summary" role="status"><StatusPill value={readinessEvidenceStatus(snapshot, Boolean(error))} />{snapshot ? <span>Project <strong>{snapshot.project}</strong> · Environment <strong>{snapshot.environment}</strong></span> : <span>{loading ? "Loading capability observations…" : "Capability observations are not available."}</span>}</div>
    {error ? <p className="notice notice-danger" role="alert">Tool evidence could not be refreshed. Retained observations keep their original timestamps. Refresh to retry.</p> : null}
    {snapshot ? <>
      <p className="generated-time">Snapshot {formatBrusselsTime(snapshot.generatedAt)}{evidenceIsStale(snapshot.generatedAt) ? " · stale or unverified time" : ""}</p>
      <ol className="platform-evidence-list">{snapshot.layers.map((layer) => {
        const missing = safeToolNames(layer.missingTools);
        const unexpected = safeToolNames(layer.unexpectedTools);
        return <li key={layer.id} className="platform-evidence-card">
          <div className="platform-evidence-heading"><h4>{platformLayerLabels[layer.id]}</h4><StatusPill value={layerEvidenceStatus(layer)} /></div>
          <dl className="platform-evidence-record"><dt>Allowed tools expected</dt><dd>{layer.expectedCount}</dd><dt>Tools observed</dt><dd>{layer.observedCount ?? "Unknown"}</dd><dt>Observed</dt><dd>{formatBrusselsTime(layer.observedAt)}{evidenceIsStale(layer.observedAt) ? " · stale or unverified" : ""}</dd><dt>Source revision</dt><dd><code>{safeRevision(layer.sourceRevision) ?? "Not recorded"}</code></dd></dl>
          <p>{evidenceMessage(layer.detail)}</p>
          {missing.length ? <div><strong>Missing allowed tools</strong><ul className="platform-tool-list">{missing.map((name) => <li key={name}><code>{name}</code></li>)}</ul></div> : null}
          {unexpected.length ? <div><strong>Unexpected tools</strong><ul className="platform-tool-list">{unexpected.map((name) => <li key={name}><code>{name}</code></li>)}</ul></div> : null}
          <p className="platform-next-action"><strong>Next step:</strong> {evidenceMessage(layer.nextAction)}</p>
        </li>;
      })}</ol>
      <p className="muted">Observations describe their recorded scope and time. Missing client evidence requires verification in the connected client.</p>
    </> : null}
  </section>;
}
