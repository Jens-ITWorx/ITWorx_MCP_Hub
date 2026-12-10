import { useEffect, useId, useMemo, useState, type KeyboardEvent } from "react";
import type { ManagementApiClient, PolicySimulation } from "../contracts";
import { safeApiMessage } from "../api";
import { StatusPill } from "../components/StatusPill";
import { useProjectEnvironments, useProjectOptions } from "../hooks";

type ToolOption = { id: string; name: string };
type SimulationOutcome = { scope: string; result?: PolicySimulation; error?: string };
const TOOL_PAGE_SIZE = 100;
const MAX_TOOL_PAGES = 50;
const MAX_VISIBLE_MATCHES = 50;

/** Every catalog tool for one project, following nextCursor until the server stops paging. */
async function loadProjectTools(api: ManagementApiClient, project: string): Promise<ToolOption[]> {
  const options = new Map<string, ToolOption>();
  let cursor: string | undefined;
  for (let page = 0; page < MAX_TOOL_PAGES; page += 1) {
    const result = await api.resource("tools", { filter: "", limit: TOOL_PAGE_SIZE, cursor, project });
    for (const row of result.rows) {
      const id = row.canonicalName ?? row.id;
      if (!options.has(id)) options.set(id, { id, name: row.name });
    }
    cursor = result.page.nextCursor ?? undefined;
    if (!cursor) break;
  }
  return [...options.values()].sort((left, right) => left.id.localeCompare(right.id));
}

function ToolPicker({ tools, value, onChange, loading }: { tools: ToolOption[]; value: string; onChange: (next: string) => void; loading: boolean }) {
  const listId = useId();
  const inputId = useId();
  const [filter, setFilter] = useState<string | null>(null);
  const query = filter ?? value;
  const [open, setOpen] = useState(false);
  const [active, setActive] = useState(0);
  const matches = useMemo(() => {
    const needle = query.trim().toLowerCase();
    const selected = tools.find((item) => item.id === value);
    // Showing the selected tool's own text should not hide the alternatives.
    if (!needle || (selected && query === selected.id)) return tools;
    return tools.filter((item) => item.id.toLowerCase().includes(needle) || item.name.toLowerCase().includes(needle));
  }, [query, tools, value]);
  const visible = matches.slice(0, MAX_VISIBLE_MATCHES);
  const choose = (item: ToolOption) => { onChange(item.id); setFilter(null); setOpen(false); };
  const onKeyDown = (event: KeyboardEvent<HTMLInputElement>) => {
    if (event.key === "ArrowDown") { event.preventDefault(); setOpen(true); setActive((index) => Math.min(index + 1, visible.length - 1)); }
    else if (event.key === "ArrowUp") { event.preventDefault(); setActive((index) => Math.max(index - 1, 0)); }
    else if (event.key === "Enter" && open && visible[active]) { event.preventDefault(); choose(visible[active]); }
    else if (event.key === "Escape" && open) { event.preventDefault(); setOpen(false); setFilter(null); }
  };
  const disabled = tools.length === 0;
  const expanded = open && !disabled;
  const placeholder = loading ? "Loading project tools…" : disabled ? "No tools registered for this project" : `Type to filter ${tools.length} tools`;
  return <div className="tool-picker">
    <label htmlFor={inputId}>Tool</label>
    <input
      id={inputId}
      type="search"
      role="combobox"
      aria-autocomplete="list"
      aria-expanded={expanded}
      aria-controls={expanded ? listId : undefined}
      aria-activedescendant={open && visible[active] ? `${listId}-${active}` : undefined}
      autoComplete="off"
      spellCheck={false}
      value={query}
      placeholder={placeholder}
      disabled={disabled}
      onChange={(event) => { setFilter(event.target.value); setActive(0); setOpen(true); }}
      onFocus={() => setOpen(true)}
      onBlur={() => { setOpen(false); setFilter(null); }}
      onKeyDown={onKeyDown}
    />
    {expanded ? <ul className="tool-picker-list" id={listId} role="listbox" aria-label="Matching tools">
      {visible.length === 0 ? <li className="tool-picker-empty" role="option" aria-selected={false} aria-disabled="true">No tool matches “{query.trim()}”</li> : visible.map((item, index) => <li
        id={`${listId}-${index}`}
        key={item.id}
        role="option"
        aria-selected={item.id === value}
        className={index === active ? "tool-picker-option tool-picker-option-active" : "tool-picker-option"}
        // mousedown (not click) so the choice lands before the input's blur closes the list.
        onMouseDown={(event) => { event.preventDefault(); choose(item); }}
      ><strong>{item.id}</strong>{item.name !== item.id ? <small>{item.name}</small> : null}</li>)}
      {matches.length > visible.length ? <li className="tool-picker-empty" role="option" aria-selected={false} aria-disabled="true">{matches.length - visible.length} more — keep typing to narrow</li> : null}
    </ul> : null}
  </div>;
}

export function PolicySimulator({ api }: { api: ManagementApiClient }) {
  const projects = useProjectOptions(api);
  const [project, setProject] = useState("");
  const environments = useProjectEnvironments(api, project);
  const [environment, setEnvironment] = useState("");
  const [toolCatalog, setToolCatalog] = useState<{ project: string; options: ToolOption[] } | null>(null);
  const tools = toolCatalog?.project === project ? toolCatalog.options : [];
  const [toolsLoading, setToolsLoading] = useState(false);
  const [toolsError, setToolsError] = useState("");
  const [tool, setTool] = useState("");
  const [outcome, setOutcome] = useState<SimulationOutcome | null>(null);
  const [busy, setBusy] = useState(false);
  useEffect(() => { if (!project && projects[0]) setProject(projects[0].id); }, [projects, project]);
  useEffect(() => { setEnvironment((current) => environments.includes(current) ? current : environments[0] ?? ""); }, [environments]);
  useEffect(() => {
    setToolCatalog(null); setToolsError("");
    if (!project) return;
    let active = true;
    setToolsLoading(true);
    void loadProjectTools(api, project)
      .then((options) => { if (!active) return; setToolCatalog({ project, options }); setTool((current) => options.some((item) => item.id === current) ? current : options[0]?.id ?? ""); })
      .catch((caught) => { if (active) { setToolCatalog(null); setTool(""); setToolsError(safeApiMessage(caught)); } })
      .finally(() => { if (active) setToolsLoading(false); });
    return () => { active = false; };
  }, [api, project]);
  const ready = project !== "" && environments.includes(environment) && tools.some((option) => option.id === tool);
  const scope = JSON.stringify([project, environment, tool]);
  const visibleOutcome = ready && outcome?.scope === scope ? outcome : null;
  const result = visibleOutcome?.result;
  const error = visibleOutcome?.error;

  const run = async () => {
    if (!ready || busy) return;
    setBusy(true);
    setOutcome(null);
    try {
      const result = await api.simulatePolicy({ project, environment, tool });
      setOutcome({ scope, result });
    } catch (caught) {
      setOutcome({ scope, error: safeApiMessage(caught) });
    } finally {
      setBusy(false);
    }
  };
  return <section className="panel workflow-panel"><div className="panel-heading"><div><p className="eyebrow">Decision visibility</p><h3>Policy simulator</h3></div><span className="tag">Known entities only</span></div><div className="form-grid"><label>Project<select value={project} onChange={(event) => setProject(event.target.value)} disabled={projects.length === 0}>{projects.length === 0 ? <option value="">No registered projects</option> : projects.map((item) => <option key={item.id} value={item.id}>{item.name}</option>)}</select></label><label>Environment<select value={environment} onChange={(event) => setEnvironment(event.target.value)} disabled={environments.length === 0}>{environments.length === 0 ? <option value="">No registered environments</option> : environments.map((name) => <option key={name} value={name}>{name}</option>)}</select></label><ToolPicker key={project} tools={tools} value={tools.length ? tool : ""} onChange={setTool} loading={toolsLoading} /></div>{toolsError && <p className="error-text" role="alert">{toolsError}</p>}<button className="button" onClick={() => void run()} disabled={busy || !ready}>{busy ? "Evaluating…" : "Explain decision"}</button>{error && <p className="error-text" role="alert">{error}</p>}{result && <div className="decision-card" role="status"><div><StatusPill value={result.allowed ? "healthy" : "degraded"}/><strong>{result.decision}</strong></div><p>{result.reasons.join(" ")}</p><small>Matched: {result.matchedPolicies.join(", ") || "none"} · Trace {result.traceId}</small></div>}{result && result.steps.length > 0 && <div className="policy-trace"><p className="eyebrow">Decision logic trace</p><ol>{result.steps.map((step, index) => <li key={`${step.phase}-${index}`} className={step.matched ? "trace-step trace-step-matched" : "trace-step trace-step-skipped"}><div className="trace-step-head"><span className="trace-step-icon" aria-hidden="true">{step.matched ? "✓" : "–"}</span><strong>{step.phase}</strong>{step.rule && <span className="tag trace-rule-chip">{step.rule}</span>}</div><p>{step.reason}</p></li>)}</ol></div>}</section>;
}
