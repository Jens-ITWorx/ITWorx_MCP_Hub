import { Fragment, useEffect, useState, type ReactNode } from "react";
import type { Health, ResourceKind, ResourcePage, ResourceRecord } from "../contracts";
import { BRUSSELS_TIME_ZONE, formatBrusselsTime } from "../format";
import { systemLabel } from "../ecosystem";
import { useEcosystem } from "../use-ecosystem";
import { Modal } from "./Modal";
import { projectHref, ProjectsOf, RecordLink, systemHref, SystemsOf } from "./Relations";
import { ThreadStrip } from "./ThreadStrip";
import { StatusPill } from "./StatusPill";
import { SystemMark } from "./SystemMark";

export type Density = "comfortable" | "compact";
export type ColumnKey = "name" | "status" | "project" | "summary" | "actions" | "links" | "environments" | "tools" | "system" | "risk" | "seen" | "time" | "call" | "outcome" | "decision";

/** Each kind is laid out around its own question, not around one shared table. */
const ALL_COLUMNS: Record<ResourceKind, ColumnKey[]> = {
  projects: ["name", "links", "environments", "status"],
  servers: ["name", "project", "environments", "status"],
  tools: ["name", "system", "project", "risk", "status", "actions"],
  connectors: ["name", "links", "tools", "status"],
  clients: ["name", "status", "seen", "actions"],
  policies: ["name", "summary", "status"],
  audit: ["time", "call", "project", "outcome", "decision"],
};

export function columnsFor(kind: ResourceKind): ColumnKey[] { return ALL_COLUMNS[kind]; }

const OUTCOME_TONE: Record<string, Health> = { success: "healthy", allowed: "healthy", denied: "degraded", rate_limited: "degraded", error: "unavailable", failed: "unavailable" };
/** The raw audit outcome as its own pill (tone mapped, label verbatim), not the generic row status. */
export function OutcomePill({ outcome }: { outcome: string }) {
  const tone = OUTCOME_TONE[outcome.toLowerCase()] ?? "unknown";
  const label = outcome.replaceAll("_", " ");
  return <span className={`status status-${tone}`} aria-label={`Outcome: ${label}`}><span aria-hidden="true" />{label}</span>;
}
/** Catalog kinds report registration validity, not a live measurement. */
const REGISTRATION_KINDS: ResourceKind[] = ["projects", "servers", "tools", "policies"];
function outcomeCell(row: ResourceRecord) { return row.outcome ? <OutcomePill outcome={row.outcome} /> : <StatusPill value={row.status} />; }
function CopyIdentifier({ value }: { value: string }) {
  const [status, setStatus] = useState<"idle" | "copied" | "failed">("idle");
  useEffect(() => {
    if (status === "idle") return;
    const timer = window.setTimeout(() => setStatus("idle"), 2200);
    return () => window.clearTimeout(timer);
  }, [status]);
  const copy = async () => {
    try { await navigator.clipboard.writeText(value); setStatus("copied"); }
    catch { setStatus("failed"); }
  };
  return <small><button type="button" className="copy-identifier" aria-label={`Copy identifier ${value}`}
    data-copied={status === "copied" || undefined} onClick={() => void copy()}>
    {value}
    <svg aria-hidden="true" width="13" height="13" viewBox="0 0 16 16" stroke="currentColor" fill="none" strokeWidth="1.5">
      {status === "copied" ? <path d="m2 8 4 4 8-8" /> : <path d="M5 5h9v9H5z M2 11V2h9" />}
    </svg>
  </button><span role="status">{status === "failed" ? "Copy failed. Select the text to copy it." : status === "copied" ? "Copied" : ""}</span></small>;
}
function headerFor(column: ColumnKey, kind: ResourceKind): string {
  switch (column) {
    case "name": return kind === "policies" ? "Policy" : kind === "servers" ? "Endpoint" : { projects: "Project", tools: "Tool", connectors: "Connector", clients: "Client", audit: "Event" }[kind];
    case "status": return REGISTRATION_KINDS.includes(kind) ? "Catalog" : kind === "clients" ? "Access" : "Status";
    case "links": return kind === "projects" ? "Uses" : "Used by";
    case "decision": return "Decision and trace";
    case "environments": return kind === "projects" ? "Environments" : "Environment";
    case "seen": return "Last seen";
    case "call": return "Call";
    default: return column.charAt(0).toUpperCase() + column.slice(1);
  }
}

const dayFormat = new Intl.DateTimeFormat("en-GB", { timeZone: BRUSSELS_TIME_ZONE, weekday: "long", day: "numeric", month: "long", year: "numeric" });
const clockFormat = new Intl.DateTimeFormat("en-GB", { timeZone: BRUSSELS_TIME_ZONE, hour: "2-digit", minute: "2-digit", second: "2-digit", hourCycle: "h23" });
function validDate(value: string | null | undefined): Date | null {
  const date = value ? new Date(value) : null;
  return date && !Number.isNaN(date.getTime()) ? date : null;
}

type RowGroup = { key: string; project?: string; title?: string; rows: ResourceRecord[] };
/** Clients belong to a project, audit events to a day; other lists are flat. */
function groupRows(kind: ResourceKind, rows: ResourceRecord[]): RowGroup[] {
  if (kind !== "clients" && kind !== "audit") return [{ key: "all", rows }];
  const groups = new Map<string, RowGroup>();
  for (const row of rows) {
    const date = validDate(row.occurredAt);
    const title = kind === "audit" ? date ? dayFormat.format(date) : "Time not recorded" : row.project ?? "No project";
    const group = groups.get(title) ?? { key: title, title, project: kind === "clients" ? row.project : undefined, rows: [] };
    group.rows.push(row);
    groups.set(title, group);
  }
  return [...groups.values()];
}

const ACCESS: Record<Health, string> = { healthy: "Enabled", degraded: "Not active", unavailable: "Revoked", unknown: "Unknown" };

export function DataTable({
  data, kind, density, visibleColumns, onClientAction, onConfig, onTest, navigate, busyClientId,
}: {
  data: ResourcePage;
  kind: ResourceKind;
  density: Density;
  visibleColumns: ColumnKey[];
  onClientAction: (id: string, action: "disable" | "revoke") => void;
  onConfig: (id: string) => void;
  onTest: (row: ResourceRecord) => void;
  navigate?: (next: string) => void;
  busyClientId?: string | null;
}) {
  const ecosystem = useEcosystem();
  // A column that is empty on every row says nothing; leave it out.
  const columns = visibleColumns.filter((column) => !(column === "project" && data.rows.every((row) => !row.project)) && !((column === "links" || column === "tools") && !ecosystem));
  // "Registered" on every row says nothing; only a row that differs earns the column.
  const allRegistered = REGISTRATION_KINDS.includes(kind) && data.rows.every((row) => row.status === "healthy");
  if (allRegistered) columns.splice(columns.indexOf("status"), columns.includes("status") ? 1 : 0);
  const projectName = (slug: string) => ecosystem?.projects.find((item) => item.slug === slug)?.name ?? slug;
  const [confirmingAction, setConfirmingAction] = useState<{ id: string; action: "disable" | "revoke"; name: string } | null>(null);
  const actions = (row: ResourceRecord) => {
    if (kind === "clients") {
      const disabled = !!busyClientId;
      const resume = `/clients?onboard=${encodeURIComponent(row.id)}`;
      const secondary = <><button type="button" className="button button-small button-secondary" onClick={() => setConfirmingAction({ id: row.id, action: "disable", name: row.name })} disabled={disabled || row.status !== "healthy"}>Disable</button><button type="button" className="button button-small button-danger" onClick={() => setConfirmingAction({ id: row.id, action: "revoke", name: row.name })} disabled={disabled || row.status === "unavailable"}>Revoke</button>{row.onboardingStage ? <a className="button button-small button-secondary" href={resume} onClick={navigate ? (event) => { event.preventDefault(); navigate(resume); } : undefined}>Onboarding</a> : null}</>;
      return <div className="inline-actions client-actions"><button type="button" className="button button-small button-secondary" disabled={disabled} onClick={() => onConfig(row.id)}>{busyClientId === row.id ? "Working…" : "Config"}</button><div className="desktop-client-actions">{secondary}</div><details className="mobile-client-actions"><summary>More actions</summary><div>{secondary}</div></details></div>;
    }
    if (kind === "tools") return <div className="inline-actions"><button className="button button-small button-secondary" onClick={() => onTest(row)}>Readiness</button></div>;
    return null;
  };
  const name = (row: ResourceRecord) => {
    const href = kind === "projects" ? `/projects/${encodeURIComponent(row.id)}` : kind === "connectors" ? `/connectors/${encodeURIComponent(row.id)}` : kind === "clients" ? row.onboardingStage ? `/clients?onboard=${encodeURIComponent(row.id)}` : `/clients?q=${encodeURIComponent(row.id)}` : null;
    return href ? <a className="record-link" href={href} onClick={navigate ? (event) => { event.preventDefault(); navigate(href); } : undefined}><strong className="long-name">{row.name}</strong></a> : <strong className="long-name">{row.name}</strong>;
  };
  const system = (row: ResourceRecord) => ecosystem?.systems.find((item) => item.id === row.id);
  const cell = (column: ColumnKey, row: ResourceRecord): ReactNode => {
    switch (column) {
      case "name": return <div className="record-name">
        {kind === "connectors" || kind === "tools" ? <span className="record-mark"><SystemMark type={row.connectorType} size={kind === "connectors" ? 22 : 18} /></span> : null}
        <div>{name(row)}<CopyIdentifier value={row.id} />{["projects", "tools"].includes(kind) && row.summary ? <span className="record-summary" title={row.summary}>{row.summary}</span> : null}</div>
      </div>;
      case "status": return kind === "clients"
        ? <span className={`status status-${row.status}`} aria-label={`Status: ${ACCESS[row.status]}`}><span aria-hidden="true" />{ACCESS[row.status]}</span>
        // The map, the list and the detail page must report the same route state.
        : <StatusPill value={kind === "connectors" ? system(row)?.route.state ?? "unknown" : row.status} kind={REGISTRATION_KINDS.includes(kind) ? "registration" : "health"} />;
      case "links": return kind === "projects"
        ? <><ThreadStrip ecosystem={ecosystem} project={row.id} /><SystemsOf project={ecosystem?.projects.find((item) => item.slug === row.id)} ecosystem={ecosystem} navigate={navigate} /></>
        : <><ThreadStrip ecosystem={ecosystem} system={row.id} /><ProjectsOf system={system(row)} ecosystem={ecosystem} navigate={navigate} /></>;
      case "environments": return kind === "projects" ? ecosystem?.projects.find((item) => item.slug === row.id)?.environments.join(", ") ?? "—" : row.environment ?? "—";
      case "tools": { const tools = system(row)?.route.tools; return tools ? tools.total ? <RecordLink className="tool-count" href={`/tools?system=${encodeURIComponent(row.connectorType ?? "")}`} navigate={navigate}><strong>{tools.total}</strong><small>{tools.writing ? `${tools.writing} can write` : "read only"}</small></RecordLink> : <span className="relation-none">No tools</span> : "—"; }
      case "system": { const found = ecosystem?.systems.find((item) => item.route.type === row.connectorType); return found ? <RecordLink className="project-link" href={systemHref(found.id)} navigate={navigate}>{found.label}</RecordLink> : systemLabel(row.connectorType); }
      case "project": return row.project ? <><RecordLink className="project-link" href={projectHref(row.project)} navigate={navigate}>{projectName(row.project)}</RecordLink>{row.environment && kind !== "servers" ? <small>{row.environment}</small> : null}</> : "—";
      case "summary": return row.summary;
      case "seen": { const date = validDate(row.lastSeenAt); return <>{row.clientKind ? date ? <time dateTime={row.lastSeenAt ?? undefined}>{formatBrusselsTime(row.lastSeenAt ?? null)}</time> : "Never" : <span>{row.summary}</span>}{row.clientKind ? <small>{row.clientKind}</small> : null}{row.onboardingStage ? <small>{row.onboardingStage}</small> : null}</>; }
      case "risk": return <span className={`risk-label risk-${(row.risk ?? "R0").toLowerCase()}`} title="Risk classification">{row.risk ?? "R0"}</span>;
      case "time": { const date = validDate(row.occurredAt); return date ? <time dateTime={row.occurredAt} title={formatBrusselsTime(row.occurredAt ?? null)}>{clockFormat.format(date)}</time> : "—"; }
      case "call": return <div className="audit-call"><span className="record-mark"><SystemMark type={row.connectorType} size={18} /></span><div><strong>{row.tool ?? row.name}</strong><small>{row.client ? `by ${row.client}` : "client not recorded"}{row.tool ? <span>{row.name}</span> : null}</small></div></div>;
      case "outcome": return outcomeCell(row);
      case "decision": return <>{row.decision ?? "unknown"}{row.traceId ? <CopyIdentifier value={row.traceId} /> : null}</>;
      case "actions": return actions(row);
    }
  };
  const groups = groupRows(kind, data.rows);
  const rowKey = (row: ResourceRecord) => JSON.stringify([row.id, row.project, row.environment]);
  const groupTitle = (group: RowGroup) => <span className="record-group">
    {group.project ? <RecordLink className="project-link" href={projectHref(group.project)} navigate={navigate}>{projectName(group.project)}</RecordLink> : <strong>{group.title}</strong>}
    {group.project && ecosystem?.known ? <SystemsOf project={ecosystem.projects.find((item) => item.slug === group.project)} ecosystem={ecosystem} navigate={navigate} /> : null}
  </span>;
  const mobileColumns = columns.filter((column) => !["name", "call", "time", "status", "outcome", "actions"].includes(column));
  return (
    <Fragment>
      <div className={`table-wrap desktop-data-table table-kind-${kind} density-${density}`} role="region" tabIndex={0} aria-label={`${kind} records table`}>
        <table>
          <caption className="sr-only">{kind} records</caption>
          <thead><tr>{columns.map((column) => <th key={column} className={`col-${column}`}>{headerFor(column, kind)}</th>)}</tr></thead>
          {groups.map((group) => <tbody key={group.key}>
            {group.title ? <tr className="group-row"><th colSpan={columns.length} scope="rowgroup">{groupTitle(group)}</th></tr> : null}
            {group.rows.map((row) => <tr key={rowKey(row)}>{columns.map((column) => <td key={column} className={`col-${column}`}>{cell(column, row)}</td>)}</tr>)}
          </tbody>)}
        </table>
      </div>
      <div className="mobile-record-list" aria-label={`${kind} records`}>
        {groups.map((group) => <Fragment key={group.key}>
          {group.title ? <div className="mobile-group">{groupTitle(group)}</div> : null}
          {group.rows.map((row) => <article className="mobile-record" key={rowKey(row)}>
            <div className="mobile-record-heading"><div>{cell(kind === "audit" ? "call" : "name", row)}{kind === "audit" ? <small>{cell("time", row)}</small> : null}</div>{allRegistered ? null : cell(kind === "audit" ? "outcome" : "status", row)}</div>
            {mobileColumns.length ? <dl>{mobileColumns.map((column) => <Fragment key={column}><dt>{headerFor(column, kind)}</dt><dd>{cell(column, row)}</dd></Fragment>)}</dl> : null}
            {columns.includes("actions") ? actions(row) : null}
          </article>)}
        </Fragment>)}
      </div>
      <Modal
        open={confirmingAction !== null}
        title={`${confirmingAction?.action === "disable" ? "Disable" : "Revoke"} ${confirmingAction?.name}?`}
        onClose={() => setConfirmingAction(null)}
      >
        <p>This action is logged and takes effect immediately.</p>
        <div className="state-actions">
          <button
            className="button"
            data-testid="confirm-action"
            onClick={() => {
              if (!confirmingAction) return;
              onClientAction(confirmingAction.id, confirmingAction.action);
              setConfirmingAction(null);
            }}
          >
            Confirm
          </button>
          <button className="button button-secondary" onClick={() => setConfirmingAction(null)}>Cancel</button>
        </div>
      </Modal>
    </Fragment>
  );
}
