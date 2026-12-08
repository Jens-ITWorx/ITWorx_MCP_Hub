import { useEffect, useMemo, useState } from "react";
import { safeApiMessage } from "../api";
import { Modal } from "../components/Modal";
import { SchemaInputFields } from "../components/SchemaInputFields";
import { StatusPill } from "../components/StatusPill";
import type { ManagementApiClient, ResourceRecord, ToolDefinition, ToolInvocationResult, ToolReadinessResult } from "../contracts";
import { useProjectEnvironments, useProjectOptions } from "../hooks";
import { useCan } from "../rbac-context";
import { defaultSchemaInputValues, parseSchemaArguments } from "../schema-input";
import { recordToolRun } from "../tool-history";

function invocationOutput(invocation: ToolInvocationResult): unknown {
  return invocation.structuredContent ?? invocation.content ?? invocation.error ?? null;
}

function renderOutput(invocation: ToolInvocationResult): string {
  try {
    return JSON.stringify(invocationOutput(invocation), null, 2) ?? "No output was returned.";
  } catch {
    return "The result could not be displayed as JSON.";
  }
}

export function ToolReadinessModal({
  tool,
  api,
  onClose,
  initialProject,
  initialEnvironment,
}: {
  tool: ResourceRecord;
  api: ManagementApiClient;
  onClose: () => void;
  initialProject?: string;
  initialEnvironment?: string;
}) {
  const canTest = useCan("tool.test");
  const canInvoke = useCan("tool.invoke");
  const projects = useProjectOptions(api);
  const [project, setProject] = useState(initialProject ?? "");
  const environments = useProjectEnvironments(api, project);
  const [environment, setEnvironment] = useState(initialEnvironment ?? "");
  const [definition, setDefinition] = useState<ToolDefinition | null>(null);
  const [rawArguments, setRawArguments] = useState<Record<string, string>>({});
  const [result, setResult] = useState<ToolReadinessResult | null>(null);
  const [resultContext, setResultContext] = useState<string | null>(null);
  const [invocation, setInvocation] = useState<ToolInvocationResult | null>(null);
  const [invocationContext, setInvocationContext] = useState<string | null>(null);
  const [error, setError] = useState("");
  const [copyStatus, setCopyStatus] = useState("");
  const [busy, setBusy] = useState<"readiness" | "invoke" | "">("");
  const canonicalName = tool.canonicalName;

  useEffect(() => {
    if (!projects.length) return;
    if (initialProject) {
      setProject(projects.some((item) => item.id === initialProject) ? initialProject : "");
      return;
    }
    setProject((current) => projects.some((item) => item.id === current) ? current : projects[0]?.id ?? "");
  }, [initialProject, projects]);

  useEffect(() => {
    if (!project) {
      setEnvironment("");
      return;
    }
    if (initialEnvironment) {
      setEnvironment(environments.includes(initialEnvironment) ? initialEnvironment : "");
      return;
    }
    setEnvironment((current) => environments.includes(current) ? current : environments[0] ?? "");
  }, [environments, initialEnvironment, project]);

  useEffect(() => {
    setDefinition(null);
    setRawArguments({});
    setResult(null);
    setResultContext(null);
    setInvocation(null);
    setInvocationContext(null);
    setError("");
    setCopyStatus("");
    if (!canonicalName) return;
    let active = true;
    void api.toolDefinition(canonicalName).then((value) => {
      if (!active) return;
      setDefinition(value);
      setRawArguments(defaultSchemaInputValues(value.inputSchema));
    }).catch((caught) => {
      if (active) setError(safeApiMessage(caught));
    });
    return () => { active = false; };
  }, [api, canonicalName]);

  const parsedInput = useMemo(() => definition
    ? parseSchemaArguments(rawArguments, definition.inputSchema)
    : { arguments: {}, errors: {}, valid: false }, [definition, rawArguments]);
  const requestContext = JSON.stringify([canonicalName, project, environment, parsedInput.arguments]);
  const currentResult = resultContext === requestContext ? result : null;
  const currentInvocation = invocationContext === requestContext ? invocation : null;
  const selectable = Boolean(canonicalName && project && environment && definition?.readOnly && parsedInput.valid);

  const clearRunState = () => {
    setResult(null);
    setResultContext(null);
    setInvocation(null);
    setInvocationContext(null);
    setCopyStatus("");
  };
  const updateArgument = (name: string, value: string) => {
    setRawArguments((current) => ({ ...current, [name]: value }));
    clearRunState();
    setError("");
  };
  const changeProject = (value: string) => {
    setProject(value);
    setEnvironment("");
    clearRunState();
    setError("");
  };
  const changeEnvironment = (value: string) => {
    setEnvironment(value);
    clearRunState();
    setError("");
  };

  const readiness = async () => {
    if (!selectable || !canTest || !canonicalName) return;
    const context = requestContext;
    const input = parsedInput.arguments;
    setBusy("readiness");
    setError("");
    setCopyStatus("");
    clearRunState();
    try {
      const response = await api.testTool({ project, environment, tool: canonicalName, arguments: input });
      setResult(response);
      setResultContext(context);
    } catch (caught) {
      setError(safeApiMessage(caught));
    } finally {
      setBusy("");
    }
  };

  const invoke = async () => {
    if (!selectable || !canInvoke || !canonicalName || !currentResult?.ready) return;
    const context = requestContext;
    const input = parsedInput.arguments;
    setBusy("invoke");
    setError("");
    setCopyStatus("");
    setInvocation(null);
    setInvocationContext(null);
    try {
      const response = await api.invokeTool({ project, environment, tool: canonicalName, arguments: input });
      setInvocation(response);
      setInvocationContext(context);
      recordToolRun({ tool: canonicalName, project, environment, ok: response.ok, traceId: response.traceId, at: new Date().toISOString() });
    } catch (caught) {
      setError(safeApiMessage(caught));
    } finally {
      setBusy("");
    }
  };

  const copyResult = async () => {
    if (!currentInvocation) return;
    try {
      await navigator.clipboard.writeText(renderOutput(currentInvocation));
      setCopyStatus("Displayed result copied. It is not saved in recent tool history.");
    } catch {
      setCopyStatus("Clipboard access is unavailable. Select the displayed result to copy it.");
    }
  };

  const projectContextMissing = Boolean(initialProject && projects.length > 0 && !projects.some((item) => item.id === initialProject));
  const environmentContextMissing = Boolean(initialEnvironment && project && environments.length > 0 && !environments.includes(initialEnvironment));

  return <Modal open title={`Tool console · ${tool.name}`} onClose={onClose}>
    <div className="tool-console" aria-busy={Boolean(busy)}>
      <p className="muted">Check this cataloged read-only route, then invoke it through the audited operator path. Arguments and output stay in this page and are never saved in recent history.</p>
      <div className="form-grid readiness-form tool-scope-form">
        <label>Project<select aria-label="Project" value={project} onChange={(event) => changeProject(event.target.value)} disabled={projects.length === 0 || Boolean(busy)}><option value="">{projects.length === 0 ? "No registered projects" : "Select a project…"}</option>{projects.map((item) => <option key={item.id} value={item.id}>{item.name}</option>)}</select></label>
        <label>Environment<select aria-label="Environment" value={environment} onChange={(event) => changeEnvironment(event.target.value)} disabled={!project || environments.length === 0 || Boolean(busy)}><option value="">{!project ? "Select a project first" : environments.length === 0 ? "No registered environments" : "Select an environment…"}</option>{environments.map((name) => <option key={name} value={name}>{name}</option>)}</select></label>
      </div>
      {projectContextMissing ? <p className="notice notice-info">The project from this recent run is no longer registered. Choose a current project to continue.</p> : null}
      {environmentContextMissing ? <p className="notice notice-info">The environment from this recent run is not registered for this project. Choose a current environment to continue.</p> : null}
      {definition ? <SchemaInputFields key={canonicalName} schema={definition.inputSchema} rawValues={rawArguments} errors={parsedInput.errors} onChange={updateArgument} disabled={Boolean(busy)} /> : error ? null : <p className="muted" role="status">Loading the registered input schema…</p>}
      {definition && !definition.readOnly ? <p className="notice notice-info">This tool is not registered as read-only, so this console will not invoke it.</p> : null}
      {!canTest ? <p className="notice notice-info">Tool readiness requires the operator or admin role.</p> : null}
      {Object.keys(parsedInput.errors).length > 0 ? <p className="tool-input-summary" role="status">Fix the marked schema inputs before running a readiness check.</p> : null}
      <div className="tool-console-actions">
        <button className="button button-secondary" onClick={() => void readiness()} disabled={Boolean(busy) || !selectable || !canTest} aria-busy={busy === "readiness"}>{busy === "readiness" ? "Checking route…" : "Run readiness check"}</button>
        <button className="button" onClick={() => void invoke()} disabled={Boolean(busy) || !canInvoke || !currentResult?.ready} title={!canInvoke ? "Operator or admin role required" : !currentResult?.ready ? "Run a successful readiness check for the current inputs first" : "Invoke the read-only tool"}>{busy === "invoke" ? "Running tool…" : "Run tool"}</button>
      </div>
      {error ? <p className="error-text" role="alert">{error}</p> : null}
      {currentResult ? <div className="readiness-result" role="status"><div className="readiness-summary"><StatusPill value={currentResult.ready ? "healthy" : "degraded"}/><strong>{currentResult.ready ? "Ready" : "Not ready"}</strong><span>{currentResult.project} / {currentResult.environment}</span></div><dl className="readiness-checks"><div><dt>Input</dt><dd><StatusPill value={currentResult.checks.input.valid ? "healthy" : "degraded"}/>{currentResult.checks.input.valid ? "Schema valid" : currentResult.checks.input.errors.join(" · ")}</dd></div><div><dt>Policy</dt><dd><StatusPill value={currentResult.checks.policy.allowed ? "healthy" : "degraded"}/>{currentResult.checks.policy.decision} · {currentResult.checks.policy.reasonCode}</dd></div><div><dt>Connector</dt><dd><StatusPill value={currentResult.checks.connector.reachable ? "healthy" : "unavailable"}/>{currentResult.checks.connector.status} · {currentResult.checks.connector.detail}</dd></div></dl><p className="muted">{currentResult.note}</p><small>Readiness trace {currentResult.checks.policy.traceId}</small></div> : null}
      {currentInvocation ? <div className="tool-result" role="status"><div className="panel-heading"><div><p className="eyebrow">Invocation result</p><h3>{currentInvocation.ok ? "Completed" : "Controlled error"}</h3></div><button className="button button-small button-secondary" onClick={() => void copyResult()}>Copy displayed result</button></div><pre aria-label="Tool invocation output">{renderOutput(currentInvocation)}</pre><small>Audit trace {currentInvocation.traceId}</small>{copyStatus ? <p className="copy-status" role="status">{copyStatus}</p> : null}</div> : null}
    </div>
  </Modal>;
}
