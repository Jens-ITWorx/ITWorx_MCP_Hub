import { useEffect, useId, useRef, useState } from "react";
import type { ManagementApiClient } from "../contracts";
import { formatBrusselsTime } from "../format";
import { CAPABILITIES_TOOL, ENROLLMENT_SCOPE, MAX_PLAN_CHARACTERS, PREFLIGHT_MAX_AGE_MS, PREFLIGHT_TOOL, enrollmentFieldGuidance, parseEnrollmentPlan, projectEnrollmentCapabilities, projectEnrollmentPreflight, type EnrollmentProjection, type SafeEnrollmentCheck } from "../enrollment-readiness";
import "../styles/platform-operations.css";

const labels = { passed: "Passed", blocked: "Blocked", warning: "Warning", unknown: "Unknown" };
export function ApplicationOnboardingPanel({ api, canInvoke }: { api: Pick<ManagementApiClient, "invokeTool">; canInvoke: boolean }) {
  const inputId = useId();
  const [raw, setRaw] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState(false);
  const [capabilities, setCapabilities] = useState<SafeEnrollmentCheck[]>([]);
  const [result, setResult] = useState<EnrollmentProjection | null>(null);
  const [stale, setStale] = useState(false);
  const [observedAt, setObservedAt] = useState<number | null>(null);
  const generation = useRef(0), pending = useRef(false), mounted = useRef(true);
  useEffect(() => { mounted.current = true; return () => { mounted.current = false; generation.current += 1; }; }, []);
  useEffect(() => { if (!canInvoke) { generation.current += 1; setResult(null); setCapabilities([]); setObservedAt(null); } }, [canInvoke]);
  useEffect(() => { if (observedAt === null) return; const timer = window.setTimeout(() => setStale(true), Math.max(0, observedAt + PREFLIGHT_MAX_AGE_MS - Date.now())); return () => window.clearTimeout(timer); }, [observedAt]);
  const parsed = parseEnrollmentPlan(raw);
  const edit = (value: string) => { generation.current += 1; setRaw(value); setResult(null); setCapabilities([]); setObservedAt(null); setStale(false); setError(false); };
  const check = async () => {
    if (pending.current || !canInvoke || !parsed.plan) return;
    pending.current = true; setBusy(true); setError(false); setResult(null); setCapabilities([]); setObservedAt(null); setStale(false);
    const current = generation.current;
    const plan = parsed.plan;
    try {
      const capabilityResult = await api.invokeTool({ ...ENROLLMENT_SCOPE, tool: CAPABILITIES_TOOL, arguments: {} });
      if (!mounted.current || generation.current !== current) return;
      if (!capabilityResult.ok) throw new Error("Capabilities unavailable");
      setCapabilities(projectEnrollmentCapabilities(capabilityResult));
      const preflight = await api.invokeTool({ ...ENROLLMENT_SCOPE, tool: PREFLIGHT_TOOL, arguments: { plan } });
      if (!mounted.current || generation.current !== current) return;
      if (!preflight.ok) throw new Error("Preflight unavailable");
      setResult(projectEnrollmentPreflight(preflight, plan)); setObservedAt(Date.now());
    } catch { if (mounted.current && generation.current === current) { setError(true); setResult(null); setObservedAt(null); } }
    finally { pending.current = false; if (mounted.current) setBusy(false); }
  };
  const ready = result?.status === "ready" && !stale && !error;
  return <section className="panel platform-evidence-panel" aria-labelledby={`${inputId}-heading`} aria-busy={busy}>
    <div className="panel-heading"><div><p className="eyebrow">Managed application onboarding</p><h3 id={`${inputId}-heading`}>Check an enrollment plan</h3><p className="resource-description">Prepare the required fields and run the official AppOps preflight for one approved plan.</p></div></div>
    <label htmlFor={inputId}><strong>Approved EnrollmentPlanV1 JSON</strong></label>
    <p id={`${inputId}-help`} className="muted">Use secret reference names only. This form keeps the plan in memory until cleared or closed; it sends the plan only when you run preflight. Scope: server-ops / prod.</p>
    <textarea id={inputId} className="platform-enrollment-plan" aria-describedby={`${inputId}-help`} value={raw} onChange={(event) => edit(event.target.value)} rows={8} maxLength={MAX_PLAN_CHARACTERS} autoComplete="off" spellCheck={false} />
    <ul className="platform-evidence-list">{enrollmentFieldGuidance(parsed.plan).map((field) => <li key={field.label} className="platform-evidence-card"><h4>{field.label}</h4><p><strong>{field.present ? "Fields supplied" : "Review required"}</strong></p><p>{field.guidance}</p></li>)}</ul>
    <p className="muted">Field presence is guidance, not approval. The official preflight validates the schema, ownership boundaries and prerequisites.</p>
    {raw && parsed.error ? <p className="notice notice-warning" role="alert">{parsed.error === "secret_values" ? "Remove secret-value fields. Supply approved reference names only." : "Enter a JSON object within the plan size limit. No preflight has run."}</p> : null}
    {!canInvoke ? <p className="notice notice-info">Running preflight requires the operator or administrator role.</p> : null}
    <div className="inline-actions"><button className="button" type="button" aria-disabled={!canInvoke || busy || !parsed.plan} onClick={() => void check()}>{busy ? "Checking prerequisites…" : "Run official preflight"}</button><button className="button button-secondary" type="button" onClick={() => edit("")}>Clear plan and results</button></div>
    {error ? <p className="notice notice-danger" role="alert">The official check could not be completed. No readiness is confirmed. Retry through the existing authenticated route.</p> : null}
    {capabilities.length ? <div><h4>Platform capabilities</h4><ul>{capabilities.map((item) => <li key={item.label}>{item.label}: {labels[item.state]}</li>)}</ul></div> : null}
    {result ? <div><p role="status"><strong>{stale ? "Preflight expired — run it again." : ready ? "Official preflight ready" : result.status === "blocked" ? "Official preflight blocked" : "Preflight evidence incomplete"}</strong></p><p className="generated-time">Response received {formatBrusselsTime(observedAt === null ? null : new Date(observedAt).toISOString())}. Recheck after one minute or any plan change.</p><ul>{result.checks.map((item, index) => <li key={index}>{item.label}: {labels[item.state]}</li>)}</ul><p className="platform-next-action">{ready ? "Next step: use the official target.enroll procedure with this exact approved plan through the controlled MCP route. Enrollment creates the exact target policy after its own checks. Deployment and runtime verification remain separate steps." : "Resolve the reported prerequisites through their controlled workflows, then run preflight again. No enrollment or deployment has been performed here."}</p></div> : null}
  </section>;
}
