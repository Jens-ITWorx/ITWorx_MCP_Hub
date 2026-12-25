import { useCallback, useEffect, useRef, useState } from "react";
import type { ManagementApiClient, ProjectDetailInfo, ResourceKind, ResourceRecord } from "../contracts";
import { ApiError, safeApiMessage } from "../api";
import { ErrorPanel } from "../components/ErrorPanel";
import { LoadingPanel } from "../components/LoadingPanel";
import { MetricCard } from "../components/MetricCard";
import { RecordWeave } from "../components/RecordWeave";
import { basePath } from "../routing";
import { useCan } from "../rbac-context";
import "../styles/details.css";

const projectTabs = ["Summary", "Environments", "MCP Servers", "Capabilities", "Connectors", "Knowledge Sources", "Clients", "Audit"] as const;
type ProjectTab = typeof projectTabs[number];

export interface DetailCardItem {
  id: string;
  title: string;
  summary?: string;
  status?: string;
  fields: Array<{ label: string; value: string }>;
  action?: { label: string; onSelect: () => void };
}

/** The word carries the state; the tone only supports it. */
function statusTone(status: string): "good" | "warn" | "bad" | undefined {
  if (/^(healthy|verified|production)$/i.test(status)) return "good";
  if (/^(degraded|unverified|pending|R2)$/i.test(status)) return "warn";
  if (/^(unavailable|invalid|revoked|R3)$/i.test(status)) return "bad";
  return undefined;
}

export function DetailCards({ label, cards }: { label: string; cards: DetailCardItem[] }) {
  return <div className="detail-card-grid" aria-label={label}>
    {cards.map((card) => <article className="detail-card" key={card.id}>
      <div className="detail-card-heading">
        <h3>{card.title}</h3>
        {card.status && <span className="detail-card-status" data-tone={statusTone(card.status)}>{card.status}</span>}
      </div>
      {card.summary && <p className="detail-card-summary">{card.summary}</p>}
      <dl className="detail-card-fields">{card.fields.map((field) => <div className="detail-card-field" key={`${card.id}-${field.label}`}>
        <dt>{field.label}</dt><dd>{field.value}</dd>
      </div>)}</dl>
      {card.action && <button className="button button-quiet detail-card-action" type="button" onClick={card.action.onSelect}>{card.action.label}</button>}
    </article>)}
  </div>;
}

function DetailTable({ label, headers, rows }: { label: string; headers: string[]; rows: { key: string; values: string[] }[] }) {
  return <>
    <div className="table-wrap desktop-data-table" role="region" tabIndex={0} aria-label={`${label} table`}>
      <table><caption className="sr-only">{label}</caption><thead><tr>{headers.map((header) => <th key={header}>{header}</th>)}</tr></thead>
        <tbody>{rows.map((row) => <tr key={row.key}>{row.values.map((value, index) => <td key={`${row.key}-${headers[index]}`}>{value}</td>)}</tr>)}</tbody>
      </table>
    </div>
    <div className="mobile-record-list" aria-label={label}>{rows.map((row) => <article className="mobile-record" key={row.key}>
      <dl>{row.values.map((value, index) => <div className="mobile-record-field" key={`${row.key}-${headers[index]}`}><dt>{headers[index]}</dt><dd>{value}</dd></div>)}</dl>
    </article>)}</div>
  </>;
}

async function loadScopedRows(api: ManagementApiClient, kind: ResourceKind, project: string): Promise<{ rows: ResourceRecord[]; total: number; truncated: boolean }> {
  const rows: ResourceRecord[] = [];
  let cursor: string | undefined;
  let total = 0;
  let pages = 0;
  do {
    const page = await api.resource(kind, { filter: "", limit: 100, cursor, project });
    rows.push(...page.rows);
    total = page.page.total;
    cursor = page.page.nextCursor;
    pages += 1;
  } while (cursor && pages < 10);
  return { rows, total, truncated: Boolean(cursor) };
}

export function ProjectDetail({ path, navigate, api }: { path: string; navigate: (next: string) => void; api: ManagementApiClient }) {
  const slug = basePath(path).split("/").pop() ?? "project";
  const requestedTab = new URLSearchParams(path.split("?")[1] ?? "").get("tab") ?? "Summary";
  const canReadAudit = useCan("audit.read");
  const tabs = projectTabs.filter((item) => item !== "Audit" || canReadAudit);
  const tab = tabs.includes(requestedTab as ProjectTab) ? requestedTab as ProjectTab : "Summary";
  const [detail, setDetail] = useState<ProjectDetailInfo | null>(null);
  const [state, setState] = useState<"loading" | "ready" | "error" | "notFound">("loading");
  const [error, setError] = useState("");
  const loadGeneration = useRef(0);
  const [scopedRows, setScopedRows] = useState<ResourceRecord[]>([]);
  const [scopedState, setScopedState] = useState<"idle" | "loading" | "ready" | "error">("idle");
  const [scopedError, setScopedError] = useState("");
  const [scopedTruncated, setScopedTruncated] = useState(false);
  const [scopedTotal, setScopedTotal] = useState(0);
  const [scopedRevision, setScopedRevision] = useState(0);

  const load = useCallback(async () => {
    const generation = ++loadGeneration.current;
    setState("loading");
    setDetail(null);
    setError("");
    try {
      const next = await api.projectDetail(slug);
      if (generation !== loadGeneration.current) return;
      setDetail(next);
      setState("ready");
    } catch (caught) {
      if (generation !== loadGeneration.current) return;
      if (caught instanceof ApiError && caught.status === 404) setState("notFound");
      else { setError(safeApiMessage(caught)); setState("error"); }
    }
  }, [api, slug]);

  useEffect(() => { void load(); return () => { loadGeneration.current += 1; }; }, [load]);
  useEffect(() => {
    if (tab !== "Clients" && tab !== "Audit") { setScopedState("idle"); return; }
    const kind: ResourceKind = tab === "Clients" ? "clients" : "audit";
    let active = true;
    setScopedState("loading");
    setScopedError("");
    setScopedTruncated(false);
    void loadScopedRows(api, kind, slug).then((result) => {
      if (!active) return;
      setScopedRows(result.rows);
      setScopedTotal(result.total);
      setScopedTruncated(result.truncated);
      setScopedState("ready");
    }).catch((caught: unknown) => {
      if (!active) return;
      setScopedError(safeApiMessage(caught));
      setScopedState("error");
    });
    return () => { active = false; };
  }, [api, tab, slug, scopedRevision]);

  if (state === "notFound") return <div className="resource-stack"><section className="panel resource-page"><div className="notice notice-danger" role="alert">Project <strong>{slug}</strong> is not registered.</div><p className="state-next"><a href="/projects" onClick={(event) => { event.preventDefault(); navigate("/projects"); }}>Browse registered projects</a></p></section></div>;
  if (state === "error") return <ErrorPanel message={error} retry={() => void load()}/>;
  if (!detail) return <LoadingPanel />;

  const scopedRowsContent = scopedState === "loading" ? <LoadingPanel />
    : scopedState === "error" ? <div className="notice notice-danger" role="alert"><p>{scopedError}</p><button className="button button-quiet" type="button" onClick={() => setScopedRevision((value) => value + 1)}>Retry</button></div>
      : scopedRows.length === 0 ? <div className="empty-line"><span aria-hidden="true">○</span><span>No {tab.toLowerCase()} records for this project.</span></div>
        : tab === "Clients" ? <DetailCards label="Project clients" cards={scopedRows.map((row) => ({
          id: row.id, title: row.name, status: row.status, summary: row.summary,
          fields: [
            { label: "Environment", value: row.environment ?? "Unknown" },
            { label: "Onboarding", value: row.onboardingStage ?? "Not managed by onboarding" },
          ],
          action: row.onboardingStage ? { label: "Resume onboarding", onSelect: () => navigate(`/clients?onboard=${encodeURIComponent(row.id)}`) } : undefined,
        }))} />
          : <DetailTable label={tab} headers={["Name", "Status", "Summary"]} rows={scopedRows.map((row) => ({ key: row.id, values: [row.name, row.status, row.summary] }))} />;

  const connectorCards: DetailCardItem[] = detail.connectorBindings.map((item) => ({
    id: item.ref,
    title: item.connectorType ?? item.ref,
    summary: `Catalog connector binding: ${item.ref}`,
    status: item.verification ?? "unverified",
    fields: [{ label: "Environments", value: item.environments.join(", ") || "None" }],
    action: { label: "Open connector detail", onSelect: () => navigate(`/connectors/${encodeURIComponent(item.ref)}`) },
  }));
  const serverCards: DetailCardItem[] = detail.mcpServers.map((server) => ({
    id: server.slug,
    title: server.slug,
    summary: server.stateDetail,
    status: server.runtimeState,
    fields: [
      { label: "Environment", value: server.environment },
      { label: "Endpoint alias", value: server.endpointAlias },
      { label: "Enabled", value: server.enabled === null ? "No persisted state" : server.enabled ? "Yes" : "No" },
      { label: "Default decision", value: server.defaultDecision },
      { label: "Protocol revisions", value: server.protocolRevisions.join(", ") || "None registered" },
    ],
  }));
  const knowledgeCards: DetailCardItem[] = detail.knowledgeSources.map((source) => ({
    id: source.id,
    title: source.uri,
    summary: source.accessBoundary,
    status: source.verification,
    fields: [
      { label: "Included paths", value: source.include.join(", ") || "No path filters registered" },
      { label: "Maximum document size", value: source.maxDocumentBytes === null ? "Unspecified" : `${source.maxDocumentBytes.toLocaleString()} bytes` },
      { label: "Indexes secrets", value: source.indexesSecrets ? "Catalog marks this source as indexing secrets" : "No" },
    ],
  }));

  return <div className="resource-stack">
    <section className="panel resource-page">
      <h2>{detail.name}</h2>
      <p className="muted">{detail.description || "Scoped inspection for this project. Reads are bounded by project and environment context."}</p>
      <label className="detail-mobile-section"><span>Project section</span>
        <select value={tab} onChange={(event) => navigate(`/projects/${encodeURIComponent(slug)}?tab=${encodeURIComponent(event.target.value)}`)}>
          {tabs.map((item) => <option key={item} value={item}>{item}</option>)}
        </select>
      </label>
      <nav className="tabs detail-desktop-tabs" aria-label="Project detail sections">
        {tabs.map((item) => <a key={item} aria-current={tab === item ? "page" : undefined} className={tab === item ? "tab active" : "tab"}
          href={`/projects/${encodeURIComponent(slug)}?tab=${encodeURIComponent(item)}`}
          onClick={(event) => { event.preventDefault(); navigate(`/projects/${encodeURIComponent(slug)}?tab=${encodeURIComponent(item)}`); }}>{item}</a>)}
      </nav>
      {tab === "Summary" && <><RecordWeave node={{ kind: "project", id: slug }} navigate={navigate} /><div className="detail-grid">
        <MetricCard label="Environments" value={`${detail.environments.length}`} detail={detail.environments.map((item) => item.name).join(", ") || "None registered"} status={detail.environments.length ? "healthy" : "unknown"}/>
        <MetricCard label="Clients" value={`${detail.activeClientCount} / ${detail.clientCount}`} detail="Active of total registered clients"/>
        <MetricCard label="MCP servers" value={`${detail.virtualServerCount}`} detail="Cataloged project server routes"/>
      </div></>}
      {tab === "Environments" && (detail.environments.length === 0
        ? <div className="empty-line"><span aria-hidden="true">○</span><span>No environments registered for this project.</span></div>
        : <DetailCards label="Project environments" cards={detail.environments.map((item) => ({ id: item.name, title: item.name, status: item.classification ?? "unclassified", fields: [{ label: "Classification", value: item.classification ?? "Unclassified" }] }))} />)}
      {tab === "Capabilities" && (detail.capabilityPacks.length === 0
        ? <div className="empty-line"><span aria-hidden="true">○</span><span>No capability packs registered.</span></div>
        : <DetailCards label="Capability packs" cards={detail.capabilityPacks.map((pack) => ({ id: pack, title: pack, fields: [] }))} />)}
      {tab === "Connectors" && (connectorCards.length === 0
        ? <div className="empty-line"><span aria-hidden="true">○</span><span>No connector bindings registered.</span></div>
        : <DetailCards label="Connector bindings" cards={connectorCards} />)}
      {tab === "MCP Servers" && (serverCards.length === 0
        ? <div className="empty-line"><span aria-hidden="true">○</span><span>No MCP servers are registered for this project.</span></div>
        : <DetailCards label="MCP servers" cards={serverCards} />)}
      {tab === "Knowledge Sources" && <>
        <p className="detail-boundary-note">This view shows cataloged source registrations and verification metadata. Original document contents remain behind the scoped Knowledge connector and project policy.</p>
        {knowledgeCards.length === 0
          ? <div className="empty-line"><span aria-hidden="true">○</span><span>No knowledge sources are registered for this project.</span></div>
          : <DetailCards label="Knowledge sources" cards={knowledgeCards} />}
      </>}
      {(tab === "Clients" || tab === "Audit") && <>
        {scopedTruncated && <p className="notice notice-info">Showing the first {scopedRows.length} of at least {scopedTotal} records. Narrow the resource view to inspect more.</p>}
        {scopedRowsContent}
      </>}
    </section>
  </div>;
}
