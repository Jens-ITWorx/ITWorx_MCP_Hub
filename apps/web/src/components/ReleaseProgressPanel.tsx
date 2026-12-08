import { useId } from "react";
import { formatBrusselsTime } from "../format";
import { evidenceIsStale, evidenceMessage, evidenceOwner, phaseEvidenceState, releaseEvidenceStatus, safeJobReference, safeRevision, type EvidencePanelProps, type ReleaseProgressSnapshot } from "../platform-operations";
import { StatusPill } from "./StatusPill";
import "../styles/platform-operations.css";

const phaseLabels = { pending: "Pending", running: "Running", passed: "Passed", failed: "Failed", unknown: "Unknown" };
export function ReleaseProgressPanel({ snapshot, loading, error, onRefresh }: EvidencePanelProps<ReleaseProgressSnapshot>) {
  const headingId = useId();
  return <section className="panel platform-evidence-panel" aria-labelledby={headingId} aria-busy={loading}>
    <div className="panel-heading"><div><p className="eyebrow">Release and recovery</p><h3 id={headingId}>Release progress</h3><p className="resource-description">Follow recorded checks and the revision verified in production.</p></div><button type="button" className="button button-small button-secondary" aria-disabled={loading} onClick={() => { if (!loading) onRefresh(); }}>{loading ? "Refreshing release evidence…" : "Refresh release evidence"}</button></div>
    <div className="platform-evidence-summary" role="status"><StatusPill value={releaseEvidenceStatus(snapshot, Boolean(error))} /><span>{snapshot ? "Recorded delivery evidence" : loading ? "Loading release observations…" : "Release observations are not available."}</span></div>
    {error ? <p className="notice notice-danger" role="alert">Release evidence could not be refreshed. Retained observations keep their original timestamps. Refresh to retry.</p> : null}
    {snapshot ? <>
      <p className="generated-time">Snapshot {formatBrusselsTime(snapshot.generatedAt)}{evidenceIsStale(snapshot.generatedAt) ? " · stale or unverified time" : ""}</p>
      <dl className="platform-evidence-record platform-release-revisions"><dt>Source revision</dt><dd><code>{safeRevision(snapshot.sourceRevision) ?? "Not recorded"}</code></dd><dt>Deployed revision</dt><dd><code>{safeRevision(snapshot.deployedRevision) ?? "Not verified"}</code></dd></dl>
      <ol className="platform-evidence-list platform-release-phases">{snapshot.phases.map((phase) => <li key={phase.id} className="platform-evidence-card">
        <div className="platform-evidence-heading"><h4>{phase.label}</h4><span className={`platform-phase-state platform-phase-${phaseEvidenceState(phase)}`}>{phaseLabels[phaseEvidenceState(phase)]}</span></div>
        <p>{evidenceMessage(phase.detail)}</p><dl className="platform-evidence-record"><dt>Observed</dt><dd>{formatBrusselsTime(phase.observedAt)}</dd><dt>Owner</dt><dd>{evidenceOwner(phase.owner)}</dd><dt>Blocker</dt><dd>{evidenceMessage(phase.blocker)}</dd><dt>Job reference</dt><dd><code>{safeJobReference(phase.jobId) ?? "Not recorded"}</code></dd></dl>
      </li>)}</ol>
      <p className="platform-next-action"><strong>Next step:</strong> {evidenceMessage(snapshot.nextAction)}</p>
      <p className="muted">Refresh reads existing evidence. Deployment and recovery continue through their controlled workflows.</p>
    </> : null}
  </section>;
}
