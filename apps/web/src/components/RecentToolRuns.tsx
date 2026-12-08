import { useEffect, useState } from "react";
import type { ManagementApiClient } from "../contracts";
import { formatBrusselsTime } from "../format";
import { readToolHistory, TOOL_HISTORY_EVENT, type ToolRunMetadata } from "../tool-history";

function reopenUrl(run: ToolRunMetadata): string {
  const params = new URLSearchParams({ reopen: run.tool, project: run.project, environment: run.environment });
  return `/tools?${params.toString()}`;
}

export function RecentToolRuns({ navigate }: {
  /** Accepted so callers can mount this beside API-backed tool content; recent
   * runs deliberately read only the bounded browser metadata store. */
  api?: ManagementApiClient;
  navigate: (next: string) => void;
}) {
  const [runs, setRuns] = useState<ToolRunMetadata[]>(() => readToolHistory());

  useEffect(() => {
    const reload = () => setRuns(readToolHistory());
    window.addEventListener(TOOL_HISTORY_EVENT, reload);
    window.addEventListener("storage", reload);
    window.addEventListener("focus", reload);
    return () => {
      window.removeEventListener(TOOL_HISTORY_EVENT, reload);
      window.removeEventListener("storage", reload);
      window.removeEventListener("focus", reload);
    };
  }, []);

  return <section className="panel recent-tool-runs" aria-labelledby="recent-tool-runs-title">
    <div className="panel-heading"><div><p className="eyebrow">Operator history</p><h3 id="recent-tool-runs-title">Recent Tool Runs</h3></div><span className="tag">Session metadata only</span></div>
    <p className="muted">Recent success and controlled-error records include scope and trace only. Arguments, results, errors and credentials are never retained here.</p>
    {runs.length === 0 ? <div className="empty-line"><span aria-hidden="true">○</span><span><strong>No recent tool runs</strong><small>Completed invocations in this browser session will appear here.</small></span></div> : <ol className="recent-run-list">
      {runs.map((run) => <li className="recent-run" key={`${run.traceId}:${run.at}`}>
        <div className="recent-run-main">
          <div className="recent-run-heading"><strong className="recent-run-tool">{run.tool}</strong><span className={run.ok ? "recent-run-outcome recent-run-success" : "recent-run-outcome recent-run-error"}>{run.ok ? "Success" : "Controlled error"}</span></div>
          <dl><div><dt>Project</dt><dd>{run.project}</dd></div><div><dt>Environment</dt><dd>{run.environment}</dd></div><div><dt>Time</dt><dd>{formatBrusselsTime(run.at)}</dd></div><div><dt>Trace</dt><dd><code>{run.traceId}</code></dd></div></dl>
        </div>
        <button className="button button-small button-secondary recent-run-open" onClick={() => navigate(reopenUrl(run))}>Open tool context</button>
      </li>)}
    </ol>}
  </section>;
}
