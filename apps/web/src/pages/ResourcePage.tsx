import { useCallback, useEffect, useMemo, useState } from "react";
import type { ClientOnboardingResult, GeneratedClientConfig, ManagementApiClient, PageQuery, ResourceKind, ResourcePage as ResourcePageRecord, ResourceRecord } from "../contracts";
import { routeTitle } from "../contracts";
import { safeApiMessage } from "../api";
import { SectionLinks, BackToList } from "../components/SectionLinks";
import { SystemFacet } from "../components/SystemFacet";
import type { Density } from "../components/DataTable";
import { columnsFor, DataTable } from "../components/DataTable";
import { ErrorPanel } from "../components/ErrorPanel";
import { Icon } from "../components/Icon";
import { LoadingPanel } from "../components/LoadingPanel";
import { basePath } from "../routing";
import { useCan } from "../rbac-context";
import { CatalogWorkflow } from "./CatalogWorkflow";
import { ClientOnboarding } from "./ClientOnboarding";
import { PolicySimulator } from "./PolicySimulator";
import { readPreference, writePreference } from "../preferences";
import { RecentToolRuns } from "../components/RecentToolRuns";
import { ToolReadinessModal } from "./ToolReadinessModal";
import { useProjectEnvironments, useProjectOptions } from "../hooks";
import { refreshLabel, useStatusRefresh } from "../status-refresh";

const descriptions: Record<ResourceKind, string> = {
  projects: "Every project and the systems it can reach through the hub.",
  servers: "The MCP endpoints each project publishes through the gateway.",
  tools: "Every tool the hub governs, by the system that answers it. Check a tool’s route before you run it.",
  connectors: "The systems behind the hub, and the projects that rely on them. Credentials are never shown.",
  clients: "The machine identities that call tools, grouped by the project they work for.",
  policies: "The rules that decide whether a call may pass. Use the simulator to explain a decision.",
  audit: "Every governed call, newest first: who called which tool, and what the hub decided.",
};

function DensityIcon({ lines }: { lines: number[] }) {
  return <svg aria-hidden="true" width="16" height="16" viewBox="0 0 16 16" fill="none" stroke="currentColor" strokeWidth="1.5" strokeLinecap="round">{lines.map((y) => <path key={y} d={`M2.5 ${y}h11`} />)}</svg>;
}

type Feedback = { tone: "info" | "danger"; message: string; copyText?: string } | null;

/** Kinds whose list endpoint filters by ?project= / ?environment=. */
const SCOPED_KINDS: ReadonlySet<ResourceKind> = new Set(["servers", "tools", "connectors", "clients", "policies", "audit"]);
const AUDIT_ROW_CAP = 1000;

/** Secret-free client configuration as copyable JSON (no credential reference is ever present). */
function configText(value: GeneratedClientConfig): string {
  return JSON.stringify(value, null, 2);
}

/** Re-reads the current audit page every 30 s (paused while the tab is hidden) via the shared refresh hook. */
function AuditAutoRefresh({ api, query, initial, onUpdate }: { api: ManagementApiClient; query: PageQuery; initial: ResourcePageRecord; onUpdate: (value: ResourcePageRecord) => void }) {
  const read = useCallback(() => api.resource("audit", query), [api, query]);
  const notStale = useCallback(() => false, []);
  const { value, status, error } = useStatusRefresh<ResourcePageRecord>(initial, read, notStale);
  useEffect(() => { if (value && value !== initial) onUpdate(value); }, [value]);
  return <span className={`freshness freshness-${status}`} role="status" title={error || undefined}>{refreshLabel[status]}</span>;
}

function FeedbackNotice({ feedback, onDismiss }: { feedback: NonNullable<Feedback>; onDismiss: () => void }) {
  const [copyState, setCopyState] = useState<"idle" | "copied" | "failed">("idle");
  useEffect(() => { setCopyState("idle"); }, [feedback]);
  const copy = async () => {
    if (!feedback.copyText) return;
    try { await navigator.clipboard.writeText(feedback.copyText); setCopyState("copied"); }
    catch { setCopyState("failed"); }
  };
  return <div className={`notice notice-${feedback.tone} resource-feedback`} role={feedback.tone === "danger" ? "alert" : "status"}>
    <span>{feedback.message}</span>
    {feedback.copyText ? <pre className="config-preview" tabIndex={0} aria-label="Generated client configuration">{feedback.copyText}</pre> : null}
    <span className="resource-feedback-actions">
      {feedback.copyText ? <button type="button" onClick={() => void copy()}>{copyState === "copied" ? "Copied" : "Copy configuration"}</button> : null}
      {copyState === "failed" ? <small>Copy failed; select the text above instead.</small> : null}
      <button type="button" aria-label="Dismiss message" onClick={onDismiss}>Dismiss</button>
    </span>
  </div>;
}

export function ResourcePage({ path, kind, api, navigate, onClientCreated }: { path: string; kind: ResourceKind; api: ManagementApiClient; navigate: (next: string, options?: { replace?: boolean }) => void; onClientCreated?: (client: ClientOnboardingResult["client"]) => void }) {
  const canDisableClients = useCan("client.disable");
  const canTestTools = useCan("tool.test");
  const params = new URLSearchParams(path.split("?")[1] ?? "");
  const urlFilter = params.get("q") ?? "";
  const [filterInput, setFilterInput] = useState(urlFilter);
  const [data, setData] = useState<ResourcePageRecord | null>(null);
  const [state, setState] = useState<"loading" | "ready" | "error">("loading");
  const [error, setError] = useState("");
  const [feedback, setFeedback] = useState<Feedback>(null);
  const [cursorStack, setCursorStack] = useState<(string | undefined)[]>([undefined]);
  const [density, setDensity] = useState<Density>(() => readPreference("hub-density", ["comfortable", "compact"], "comfortable") as Density);
  const [busyClientId, setBusyClientId] = useState<string | null>(null);
  const reopened = params.get("reopen");
  const initialProject = params.get("project") ?? "";
  const initialEnvironment = params.get("environment") ?? "";
  const system = kind === "tools" ? params.get("system") ?? "" : "";
  const [testingTool, setTestingTool] = useState<ResourceRecord | null>(null);
  const [refreshKey, setRefreshKey] = useState(0);
  const scoped = SCOPED_KINDS.has(kind);
  const projects = useProjectOptions(api);
  const environments = useProjectEnvironments(api, initialProject);
  const projectOptions = projects.options;
  const projectEnvironments = environments.options;
  const environmentOptions = initialEnvironment && !projectEnvironments.includes(initialEnvironment) ? [initialEnvironment, ...projectEnvironments] : projectEnvironments;
  const cursor = cursorStack[cursorStack.length - 1];
  const hasCurrentData = data?.kind === kind;
  const [loadedFilter, setLoadedFilter] = useState("");
  const isRefreshing = hasCurrentData && (state === "loading" || filterInput.trim() !== urlFilter || (state === "ready" && loadedFilter !== urlFilter));
  const resultsBlocked = isRefreshing || state === "error";
  const visibleColumns = useMemo(() => {
    const hideActions = (kind === "clients" && !canDisableClients) || (kind === "tools" && !canTestTools);
    return hideActions ? columnsFor(kind).filter((column) => column !== "actions") : columnsFor(kind);
  }, [kind, canDisableClients, canTestTools]);

  useEffect(() => { setFilterInput(urlFilter); }, [urlFilter]);
  useEffect(() => {
    if (kind !== "tools" || !reopened || !canTestTools) return;
    let active = true;
    void api.toolDefinition(reopened).then((definition) => {
      if (active) setTestingTool({ id: definition.canonicalName, canonicalName: definition.canonicalName, name: definition.canonicalName, status: "unknown", summary: definition.description, risk: definition.riskClass, connectorType: definition.connectorType });
    }).catch((caught) => { if (active) setFeedback({ tone: "danger", message: safeApiMessage(caught) }); });
    return () => { active = false; };
  }, [api, canTestTools, kind, reopened]);
  const changeDensity = (next: Density) => { setDensity(next); writePreference("hub-density", next); };

  useEffect(() => {
    const normalizedFilter = filterInput.trim();
    if (normalizedFilter === urlFilter) return;
    const timer = window.setTimeout(() => {
      const next = new URLSearchParams();
      if (initialProject) next.set("project", initialProject);
      if (initialEnvironment) next.set("environment", initialEnvironment);
      if (system) next.set("system", system);
      if (normalizedFilter) next.set("q", normalizedFilter);
      navigate(`/${kind}${next.size ? `?${next.toString()}` : ""}`, { replace: true });
    }, 260);
    return () => window.clearTimeout(timer);
  }, [filterInput, initialEnvironment, initialProject, kind, navigate, system, urlFilter]);
  useEffect(() => { setCursorStack([undefined]); }, [initialEnvironment, initialProject, kind, system, urlFilter]);
  useEffect(() => {
    let active = true;
    const controller = new AbortController();
    setState("loading");
    setError("");
    void api.resource(kind, { filter: urlFilter, cursor, limit: 25, project: initialProject || undefined, environment: initialEnvironment || undefined, system: system || undefined }, controller.signal)
      .then((value) => {
        if (!active) return;
        setLoadedFilter(urlFilter);
        setData(value);
        setState("ready");
      })
      .catch((caught) => {
        if (!active) return;
        setError(safeApiMessage(caught));
        setState("error");
      });
    return () => { active = false; controller.abort(); };
  }, [api, cursor, initialEnvironment, initialProject, kind, refreshKey, system, urlFilter]);

  const query = useMemo<PageQuery>(() => ({ filter: urlFilter, cursor, limit: 25, project: initialProject || undefined, environment: initialEnvironment || undefined }), [cursor, initialEnvironment, initialProject, urlFilter]);
  const changeScope = (project: string, environment: string) => {
    const next = new URLSearchParams();
    if (project) next.set("project", project);
    if (project && environment) next.set("environment", environment);
    if (system && !project) next.set("system", system);
    if (urlFilter) next.set("q", urlFilter);
    navigate(`/${kind}${next.size ? `?${next.toString()}` : ""}`);
  };
  const changeSystem = (next: string) => {
    const query = new URLSearchParams();
    if (initialProject) query.set("project", initialProject);
    if (initialEnvironment) query.set("environment", initialEnvironment);
    if (next) query.set("system", next);
    if (urlFilter) query.set("q", urlFilter);
    navigate(`/${kind}${query.size ? `?${query.toString()}` : ""}`);
  };
  const nextPage = () => {
    if (data?.page.nextCursor) setCursorStack((stack) => [...stack, data.page.nextCursor]);
  };
  const previousPage = () => setCursorStack((stack) => (stack.length > 1 ? stack.slice(0, -1) : stack));
  const retry = () => setRefreshKey((value) => value + 1);
  const action = async (id: string, verb: "disable" | "revoke") => {
    if (busyClientId) return;
    setBusyClientId(id);
    setFeedback({ tone: "info", message: "Submitting server-authorized client action…" });
    try {
      const result = await api.clientAction(id, verb);
      setFeedback({ tone: "info", message: result.message });
      retry();
    } catch (caught) {
      setFeedback({ tone: "danger", message: safeApiMessage(caught) });
    } finally { setBusyClientId(null); }
  };
  const config = async (id: string) => {
    if (busyClientId) return;
    setBusyClientId(id);
    try {
      const value = await api.generatedConfig(id);
      setFeedback({ tone: "info", message: `Generated configuration for ${value.clientId}: ${value.endpoint} · scopes ${value.scopes.join(", ")}. Secret material is write-only and is not displayed.`, copyText: configText(value) });
    } catch (caught) {
      setFeedback({ tone: "danger", message: safeApiMessage(caught) });
    } finally { setBusyClientId(null); }
  };

  if (!hasCurrentData && state === "error") return <ErrorPanel message={error} retry={retry} />;
  if (!hasCurrentData || !data) return <LoadingPanel />;

  const sections = kind === "tools" ? [["recent-runs", "Recent runs"], ["catalog-validation", "Validate catalog"]]
    : kind === "clients" ? [["client-onboarding", "Client onboarding"]]
    : kind === "policies" ? [["policy-simulation", "Policy simulator"]] : [];
  return <div className="resource-stack">
    <section className="panel resource-page" id="records" tabIndex={-1} aria-busy={isRefreshing}>
      <div className="panel-heading resource-heading">
        <div><h2>{routeTitle(basePath(path))}</h2><p className="resource-description">{descriptions[kind]}</p>{kind === "audit" && !resultsBlocked ? <AuditAutoRefresh key={JSON.stringify(query)} api={api} query={query} initial={data} onUpdate={setData} /> : null}<SectionLinks sections={sections} /></div>
        <span className="record-count"><strong>{resultsBlocked ? "—" : data.page.total}</strong><small title="Counted on the server; pages load as you browse">in total</small></span>
      </div>
      <div aria-live="polite" className="resource-feedback-region">{feedback ? <FeedbackNotice feedback={feedback} onDismiss={() => setFeedback(null)} /> : null}</div>
      {initialProject && scoped ? <div className="active-scope">
        <span>Workspace</span><strong>{projectOptions.find(item => item.id === initialProject)?.name ?? initialProject}</strong>
        <span className={/^(prod|production)$/i.test(initialEnvironment) ? "scope-production" : ""}>{initialEnvironment || "All environments"}</span>
        <button type="button" className="button button-small button-quiet" onClick={() => changeScope("", "")}>Clear scope</button>
      </div> : null}
      {scoped && (projects.error || environments.error) ? <div className="notice notice-danger" role="alert">
        {projects.error ? "Could not load projects." : "Could not load environments."} {projects.error || environments.error}
        <button type="button" onClick={projects.error ? projects.retry : environments.retry}>Retry options</button>
      </div> : null}
      <div className="resource-toolbar">
        <label className="filter-field">
          <span>Filter records</span>
          <span className="filter-input-wrap"><Icon name="search" size={16} /><input maxLength={200} value={filterInput} onChange={(event) => setFilterInput(event.target.value)} placeholder={kind === "audit" ? "Project, client, tool or trace" : "Name or description"} />{filterInput ? <button type="button" className="filter-clear" onClick={() => setFilterInput("")} aria-label="Clear filter">×</button> : null}</span>
        </label>
        {scoped ? <div className="scope-filters" role="group" aria-label="Scope">
          <label className="filter-field">
            <span>Project</span>
            <select disabled={projects.loading || !!projects.error} value={initialProject} onChange={(event) => changeScope(event.target.value, "")}>
              <option value="">{projects.loading ? "Loading projects…" : projects.error ? "Projects unavailable" : "All projects"}</option>
              {initialProject && !projectOptions.some((item) => item.id === initialProject) ? <option value={initialProject}>{initialProject}</option> : null}
              {projectOptions.map((item) => <option key={item.id} value={item.id}>{item.name}</option>)}
            </select>
          </label>
          <label className="filter-field">
            <span>Environment</span>
            <select value={initialEnvironment} onChange={(event) => changeScope(initialProject, event.target.value)} disabled={!initialProject || environments.loading || !!environments.error}>
              <option value="">{!initialProject ? "Select a project first" : environments.loading ? "Loading environments…" : environments.error ? "Environments unavailable" : "All environments"}</option>
              {environmentOptions.map((name) => <option key={name} value={name}>{name}</option>)}
            </select>
          </label>
        </div> : null}
        <div className="table-controls" role="group" aria-label="Table density">
          <span>Density</span>
          <button className={density === "comfortable" ? "button button-small active" : "button button-small button-secondary"} aria-pressed={density === "comfortable"} aria-label="Comfortable" title="Comfortable rows" onClick={() => changeDensity("comfortable")}><DensityIcon lines={[5, 11]} /></button>
          <button className={density === "compact" ? "button button-small active" : "button button-small button-secondary"} aria-pressed={density === "compact"} aria-label="Compact" title="Compact rows" onClick={() => changeDensity("compact")}><DensityIcon lines={[3.5, 6.5, 9.5, 12.5]} /></button>
        </div>
      </div>
      <div className={kind === "tools" ? "catalog-layout" : undefined}>
      {kind === "tools" ? <SystemFacet value={system} project={initialProject} onChange={changeSystem} /> : null}
      <div className="catalog-main">
      <div className={isRefreshing ? "resource-results results-refreshing" : "resource-results"}>
        {isRefreshing ? <span className="refresh-indicator" role="status"><span className="spinner spinner-small" aria-hidden="true" />Updating results…</span> : null}
        {state === "error" ? <div className="notice notice-danger" role="alert"><span>{error} Results are unavailable. Retry or change the filter.</span><button type="button" onClick={retry}>Retry</button></div> : null}
        {!resultsBlocked && kind === "audit" && data.page.capped ? <div className="notice notice-info" role="note">Showing the latest {AUDIT_ROW_CAP} matching events. Narrow the search to find older matches.</div> : null}
        {state !== "error" && <div inert={isRefreshing} className="result-content" key={JSON.stringify([loadedFilter, system, cursor])}>
        {data.rows.length === 0
          ? <div className="empty-line"><span aria-hidden="true">○</span><span><strong>{urlFilter || system || initialProject || initialEnvironment ? "No matching records" : kind === "audit" ? "No governed requests yet" : kind === "clients" ? "No clients yet" : "Nothing registered yet"}</strong><small>{urlFilter || system || initialProject || initialEnvironment ? "Clear or broaden the current filter or scope." : kind === "audit" ? "Requests appear here as soon as a client calls a governed tool." : kind === "clients" ? "Create the first client with the onboarding form below." : "Records appear here once the catalog declares them."}</small></span></div>
          : <DataTable data={data} kind={kind} density={density} visibleColumns={visibleColumns} onClientAction={action} onConfig={config} onTest={setTestingTool} navigate={navigate} busyClientId={busyClientId} />}
        </div>}
      </div>
      {resultsBlocked || (data.rows.length === 0 && cursorStack.length <= 1) ? null : <div className="pagination">
        <span>Page {cursorStack.length} · Showing {data.rows.length} of {data.page.total}{["projects", "servers", "tools", "policies"].includes(kind) && data.rows.every((row) => row.status === "healthy") ? ", all registered in the catalog" : ""}</span>
        <div><button className="button button-small button-secondary" aria-label="Previous page" onClick={previousPage} disabled={isRefreshing || cursorStack.length <= 1} title={cursorStack.length <= 1 ? "No previous page" : "Load previous page"}>Previous</button><button className="button button-small button-secondary" aria-label="Next page" onClick={nextPage} disabled={isRefreshing || !data.page.nextCursor} title={!data.page.nextCursor ? "No next page" : "Load next page"}>Next <Icon name="arrow" size={13} /></button></div>
      </div>}
      </div>
      </div>
    </section>
    {kind === "tools" ? <><div className="workspace-section" id="recent-runs" tabIndex={-1}><RecentToolRuns api={api} navigate={navigate} /></div><div className="workspace-section" id="catalog-validation" tabIndex={-1}><CatalogWorkflow api={api} initialProject={initialProject} /></div></> : null}
    {kind === "policies" ? <div className="workspace-section" id="policy-simulation" tabIndex={-1}><PolicySimulator api={api} initialProject={initialProject} initialEnvironment={initialEnvironment} /></div> : null}
    {kind === "clients" ? <><div className="workspace-section" id="client-onboarding" tabIndex={-1}><ClientOnboarding api={api} initialProject={initialProject} initialEnvironment={initialEnvironment} clientId={params.get("onboard") ?? undefined} navigate={navigate} onCreated={(client) => { retry(); onClientCreated?.(client); }} /></div><section className="panel workflow-panel client-safety"><div><h3>Write-only credentials</h3><p className="muted">Generated configuration includes profile, endpoint and scopes. Client secrets are never returned by the API or rendered into the DOM.</p></div><span className="boundary-badge">Secret-free browser surface</span></section></> : null}
    {sections.length > 0 && <BackToList />}
    {testingTool && !resultsBlocked ? <ToolReadinessModal tool={testingTool} api={api} initialProject={initialProject} initialEnvironment={initialEnvironment} onClose={() => { setTestingTool(null); if (reopened) { params.delete("reopen"); navigate(params.size ? "/tools?" + params.toString() : "/tools", { replace: true }); } }} /> : null}
  </div>;
}
