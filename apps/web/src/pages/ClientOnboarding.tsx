import { useEffect, useLayoutEffect, useRef, useState } from "react";
import type { ClientOnboardingResult, ClientOnboardingStatus, GeneratedClientConfig, ManagementApiClient, OnboardingClientKind, OnboardingCheckState } from "../contracts";
import { safeApiMessage } from "../api";
import { Icon } from "../components/Icon";
import { StatusPill } from "../components/StatusPill";
import { useProjectEnvironments, useProjectOptions } from "../hooks";
import { useCan } from "../rbac-context";
import { formatBrusselsTime, healthLabel } from "../format";

type SafeGeneratedConfig = GeneratedClientConfig;
type WorkflowStage = "define" | "provision" | "verify";

function healthForCheck(state: OnboardingCheckState): "healthy" | "degraded" | "unavailable" | "unknown" {
  if (state === "ready" || state === "healthy") return "healthy";
  if (state === "pending" || state === "degraded") return "degraded";
  if (state === "blocked" || state === "unavailable") return "unavailable";
  return "unknown";
}

function currentStage(status: ClientOnboardingStatus | null, clientId: string | null, loading: boolean): WorkflowStage {
  if (!clientId) return "define";
  if (loading || !status) return "provision";
  const externalReady = status.checks.externalSubject.state === "ready" && status.checks.hubBinding.state === "ready";
  return externalReady ? "verify" : "provision";
}

function CheckRow({ label, state, detail, observedAt }: { label: string; state: OnboardingCheckState; detail: string; observedAt?: string | null }) {
  return <div className="onboarding-check">
    <dt>{label}</dt>
    <dd>
      <StatusPill value={healthForCheck(state)} />
      <span className="onboarding-check-detail">{detail}</span>
      {observedAt ? <small>Observed {formatBrusselsTime(observedAt)}</small> : null}
    </dd>
  </div>;
}

export function ClientOnboarding({
  api,
  clientId,
  navigate,
  onCreated,
}: {
  api: ManagementApiClient;
  clientId?: string;
  navigate?: (next: string) => void;
  onCreated?: (client: ClientOnboardingResult["client"]) => void;
}) {
  const canCreate = useCan("client.create");
  const canVerify = useCan("client.verify");
  const projects = useProjectOptions(api);
  const [project, setProject] = useState("");
  const environments = useProjectEnvironments(api, project);
  const [environment, setEnvironment] = useState("");
  const [name, setName] = useState("");
  const [kind, setKind] = useState<OnboardingClientKind>("stdio-bridge");
  const activeClientId = clientId ?? null;
  const workflowContext = useRef({ clientId: activeClientId, generation: 0 });
  useLayoutEffect(() => {
    if (workflowContext.current.clientId !== activeClientId) {
      workflowContext.current = { clientId: activeClientId, generation: workflowContext.current.generation + 1 };
    }
  }, [activeClientId]);
  const mounted = useRef(true);
  const [createResult, setCreateResult] = useState<ClientOnboardingResult | null>(null);
  const [status, setStatus] = useState<ClientOnboardingStatus | null>(null);
  const [generatedConfig, setGeneratedConfig] = useState<SafeGeneratedConfig | null>(null);
  const [statusState, setStatusState] = useState<"idle" | "loading" | "ready" | "error">("idle");
  const [configState, setConfigState] = useState<"idle" | "loading" | "ready" | "error">("idle");
  const [statusError, setStatusError] = useState("");
  const [actionError, setActionError] = useState("");
  const [actionMessage, setActionMessage] = useState("");
  const [actionTone, setActionTone] = useState<"success" | "info">("info");
  const [copyStatus, setCopyStatus] = useState("");
  const [busy, setBusy] = useState<"create" | "verify" | "">("");
  const [refreshKey, setRefreshKey] = useState(0);

  useLayoutEffect(() => {
    mounted.current = true;
    return () => { mounted.current = false; };
  }, []);

  useEffect(() => { if (!project && projects[0]) setProject(projects[0].id); }, [projects, project]);
  useEffect(() => { setEnvironment((current) => environments.includes(current) ? current : environments[0] ?? ""); }, [environments]);
  useEffect(() => {
    if (!activeClientId) {
      setStatus(null);
      setGeneratedConfig(null);
      setStatusState("idle");
      setConfigState("idle");
      setStatusError("");
      setBusy("");
      setActionError("");
      setActionMessage("");
      return;
    }
    let active = true;
    const generation = workflowContext.current.generation;
    setStatus(null);
    setGeneratedConfig(null);
    setStatusState("loading");
    setConfigState("loading");
    setStatusError("");
    setBusy("");
    setActionError("");
    setActionMessage("");
    void api.clientOnboardingStatus(activeClientId).then((value) => {
      if (!active || !mounted.current || workflowContext.current.clientId !== activeClientId || workflowContext.current.generation !== generation) return;
      if (value.clientId !== activeClientId) {
        setStatusError("The Hub returned status for a different client identity.");
        setStatusState("error");
        return;
      }
      setStatus(value);
      setStatusState("ready");
    }).catch((caught) => {
      if (!active || !mounted.current || workflowContext.current.clientId !== activeClientId || workflowContext.current.generation !== generation) return;
      setStatusError(safeApiMessage(caught));
      setStatusState("error");
    });
    void api.generatedConfig(activeClientId).then((value) => {
      if (!active || !mounted.current || workflowContext.current.clientId !== activeClientId || workflowContext.current.generation !== generation) return;
      if (value.clientId !== activeClientId) {
        setConfigState("error");
        return;
      }
      setGeneratedConfig(value);
      setConfigState("ready");
    }).catch(() => {
      if (active && mounted.current && workflowContext.current.clientId === activeClientId && workflowContext.current.generation === generation) setConfigState("error");
    });
    return () => { active = false; };
  }, [activeClientId, api, refreshKey]);

  const normalizedName = name.trim();
  const readyToCreate = normalizedName.length >= 1 && project !== "" && environment !== "";
  const visibleStatus = status?.clientId === activeClientId ? status : null;
  const stage = currentStage(visibleStatus, activeClientId, statusState === "loading");
  const visibleConfig = createResult?.client.id === activeClientId
    ? createResult.config
    : generatedConfig?.clientId === activeClientId ? generatedConfig : null;
  const visibleProvisioning = createResult?.client.id === activeClientId
    ? createResult.provisioning
    : visibleStatus?.provisioning ?? null;

  const openClient = (id: string) => {
    const next = `/clients?onboard=${encodeURIComponent(id)}`;
    if (navigate) navigate(next);
    else window.location.assign(next);
  };

  const create = async () => {
    if (!readyToCreate || !canCreate) return;
    const requestClientId = activeClientId;
    const requestGeneration = workflowContext.current.generation;
    const requestIsCurrent = () => mounted.current && workflowContext.current.clientId === requestClientId && workflowContext.current.generation === requestGeneration;
    setBusy("create");
    setActionError("");
    setActionMessage("");
    setCopyStatus("");
    setCreateResult(null);
    try {
      const result = await api.createClient({ name: normalizedName, project, environment, kind });
      onCreated?.(result.client);
      if (!requestIsCurrent()) return;
      setCreateResult(result);
      setName("");
      openClient(result.client.id);
      setActionTone("info");
      setActionMessage("Pending Hub client created. External identity provisioning remains a separate administrator task.");
    } catch (caught) {
      if (requestIsCurrent()) setActionError(safeApiMessage(caught));
    } finally {
      if (requestIsCurrent()) setBusy("");
    }
  };

  const verify = async () => {
    if (!activeClientId || !canVerify || statusState !== "ready" || status?.clientId !== activeClientId) return;
    const requestClientId = activeClientId;
    const requestGeneration = workflowContext.current.generation;
    const requestIsCurrent = () => mounted.current && workflowContext.current.clientId === requestClientId && workflowContext.current.generation === requestGeneration;
    setBusy("verify");
    setActionError("");
    setActionMessage("");
    try {
      const result = await api.verifyClientOnboarding(requestClientId);
      if (!requestIsCurrent()) return;
      if (result.clientId !== requestClientId) throw new Error("mismatched client status");
      setStatus(result);
      setStatusState("ready");
      setActionTone(result.verification.verifiedByManagement ? "success" : "info");
      setActionMessage(result.verification.verifiedByManagement
        ? "Hub checks passed. External OAuth scopes and MCP discovery proof still require operator verification."
        : "Hub checks were recorded, but one or more Hub prerequisites are still pending. External OAuth scopes and MCP discovery proof remain unverified.");
    } catch (caught) {
      if (requestIsCurrent()) setActionError(safeApiMessage(caught));
    } finally {
      if (requestIsCurrent()) setBusy("");
    }
  };

  const copyConfig = async () => {
    if (!activeClientId || !visibleConfig) return;
    const safeConfig = {
      hubClientId: activeClientId,
      endpoint: visibleConfig.endpoint,
      scopes: visibleConfig.scopes,
      profile: visibleConfig.kind,
      protocolVersion: visibleConfig.protocolVersion,
      transport: visibleConfig.transport,
      ...(visibleConfig.environmentVariable ? { environmentVariable: visibleConfig.environmentVariable } : {}),
      ...(visibleConfig.bridgeCommand ? { bridgeCommand: visibleConfig.bridgeCommand } : {}),
      ...(visibleProvisioning ? {
        authentik: {
          issuer: visibleProvisioning.issuer,
          tokenEndpoint: visibleProvisioning.tokenEndpoint,
          oauthClientId: visibleProvisioning.oauthClientId,
          username: visibleProvisioning.oauthUsername,
        },
      } : {}),
      credential: "Set this up through the external administrator and store it in a user-only secret file.",
    };
    try {
      await navigator.clipboard.writeText(JSON.stringify(safeConfig, null, 2));
      setCopyStatus("Secret-free configuration copied.");
    } catch {
      setCopyStatus("Clipboard access is unavailable. Copy the non-secret fields manually.");
    }
  };

  const reset = () => {
    setCreateResult(null);
    setActionError("");
    setActionMessage("");
    const next = "/clients";
    if (navigate) navigate(next);
    else window.location.assign(next);
  };

  return <section className="panel workflow-panel onboarding-panel" aria-busy={busy !== "" || statusState === "loading"}>
    <div className="panel-heading">
      <div><p className="eyebrow">Machine access</p><h3>Onboard a project client</h3></div>
      <span className="tag">Independent binding</span>
    </div>
    <p className="muted">Define a disabled Hub identity, complete its external identity hand-off, then verify the real project binding and connector. Credentials and external MCP proof stay outside this browser.</p>

    <ol className="onboarding-steps" aria-label="Client onboarding stages">
      {(["define", "provision", "verify"] as WorkflowStage[]).map((step, index) => <li className={stage === step ? "active" : visibleStatus && index < (["define", "provision", "verify"].indexOf(stage)) ? "complete" : ""} aria-current={stage === step ? "step" : undefined} key={step}>
        <span>{index + 1}</span><div><strong>{healthLabel(step)}</strong><small>{step === "define" ? "Hub identity" : step === "provision" ? "External account" : "Scope and proof"}</small></div>
      </li>)}
    </ol>

    {!activeClientId ? <>
      {canCreate ? <>
        <div className="form-grid onboarding-form">
          <label>Name<input aria-label="Name" value={name} onChange={(event) => setName(event.target.value)} placeholder="Codex workstation" minLength={1} maxLength={128} required aria-describedby="client-name-help" /><small id="client-name-help">A recognizable operator-owned device or workflow name.</small></label>
          <label>Client profile<select value={kind} onChange={(event) => setKind(event.target.value as OnboardingClientKind)}><option value="stdio-bridge">Codex · automatic token refresh</option><option value="native-2026">Native MCP 2026 · bearer token</option><option value="compatibility-2025">Compatibility 2025</option><option value="inspector">LAN Inspector</option></select></label>
          <label>Project<select aria-label="Project" value={project} onChange={(event) => setProject(event.target.value)} disabled={projects.length === 0}>{projects.length === 0 ? <option value="">No registered projects</option> : projects.map((item) => <option key={item.id} value={item.id}>{item.name}</option>)}</select></label>
          <label>Environment<select aria-label="Environment" value={environment} onChange={(event) => setEnvironment(event.target.value)} disabled={environments.length === 0}>{environments.length === 0 ? <option value="">No registered environments</option> : environments.map((item) => <option key={item} value={item}>{item}</option>)}</select></label>
        </div>
        {!normalizedName ? <p className="form-hint">Enter a client name to continue.</p> : null}
        {projects.length === 0 ? <p className="notice notice-info">No registered projects are available for this identity.</p> : null}
        <button className="button" onClick={() => void create()} disabled={busy !== "" || !readyToCreate}>{busy === "create" ? "Creating pending client…" : <>Create pending client <Icon name="arrow" size={15} /></>}</button>
      </> : <div className="notice notice-info">Client creation requires the admin role. An operator can resume an existing onboarding link when one is provided.</div>}
      <p className="external-provisioning-note"><span aria-hidden="true">i</span><span><strong>External identity provisioning is a separate administrator task.</strong> The Hub creates a pending identity and shows secret-free setup details; it does not create an Authentik account or credential.</span></p>
    </> : <>
      <div className="onboarding-identity-bar">
        <div><span className="eyebrow">Resumable Hub identity</span><strong>{activeClientId}</strong><small>{visibleStatus?.project ?? (createResult?.client.id === activeClientId ? createResult.client.project : "Project loading")} / {visibleStatus?.environment ?? (createResult?.client.id === activeClientId ? createResult.client.environment : "Environment loading")} · {visibleStatus?.clientStatus ?? "Status loading"}</small></div>
        <div className="onboarding-identity-actions">
          {statusState === "error" ? <button className="button button-small button-secondary" onClick={() => setRefreshKey((value) => value + 1)}>Retry status</button> : null}
          <button className="button button-small button-secondary" onClick={reset}>Start another client</button>
        </div>
      </div>

      {statusState === "loading" ? <p className="onboarding-loading" role="status">Loading saved onboarding state…</p> : null}
      {statusError ? <p className="error-text" role="alert">{statusError}</p> : null}

      {visibleConfig ? <div className="onboarding-config">
        <div className="panel-heading"><div><p className="eyebrow">Secret-free client configuration</p><h4>External hand-off details</h4>{createResult?.client.id === activeClientId ? <p className="onboarding-created-title">Client created: {createResult.client.name}</p> : null}</div><button className="button button-small button-secondary" onClick={() => void copyConfig()} disabled={!visibleProvisioning}>Copy safe config</button></div>
        <dl>
          <div><dt>Client profile</dt><dd>{visibleConfig.kind}</dd></div>
          <div><dt>Protocol version</dt><dd>{visibleConfig.protocolVersion}</dd></div>
          <div><dt>Transport</dt><dd>{visibleConfig.transport}</dd></div>
          <div><dt>Hub endpoint</dt><dd>{visibleConfig.endpoint}</dd></div>
          <div><dt>Client reference</dt><dd>{visibleConfig.clientId}</dd></div>
          <div><dt>Scopes</dt><dd>{visibleConfig.scopes.join(", ") || "None listed"}</dd></div>
          {visibleConfig.environmentVariable ? <div><dt>Credential environment variable</dt><dd>{visibleConfig.environmentVariable}</dd></div> : null}
          {visibleConfig.bridgeCommand ? <div><dt>Bridge command</dt><dd>{visibleConfig.bridgeCommand}</dd></div> : null}
        </dl>
        {visibleProvisioning ? <>
          <div className="onboarding-config-auth"><p><strong>External account:</strong> {visibleProvisioning.oauthUsername}</p><p><strong>Issuer:</strong> {visibleProvisioning.issuer}</p><p><strong>Token endpoint:</strong> {visibleProvisioning.tokenEndpoint}</p><p><strong>OAuth client ID:</strong> {visibleProvisioning.oauthClientId}</p></div>
          <ol className="onboarding-handoff-steps">{visibleProvisioning.steps.map((step) => <li key={step}>{step}</li>)}</ol>
        </> : <p className="muted">Loading saved external identity hand-off details…</p>}
        {configState === "loading" ? <p className="muted" role="status">Loading saved endpoint configuration…</p> : null}
        {configState === "error" ? <p className="muted">Saved endpoint configuration could not be loaded. Retry the onboarding status to refresh it.</p> : null}
        {copyStatus ? <p className="copy-status" role="status">{copyStatus}</p> : null}
      </div> : null}

      {visibleStatus ? <div className="onboarding-stage-grid">
        <section className="onboarding-stage-card" aria-labelledby="onboarding-provision-title">
          <div className="onboarding-stage-heading"><span className="stage-number">2</span><div><p className="eyebrow">Provision</p><h4 id="onboarding-provision-title">External identity hand-off</h4></div></div>
          <p className="muted">Complete these steps with the identity administrator. The Hub never provisions the external account, grants OAuth scopes or handles its credential.</p>
          <dl className="onboarding-checks">
            <CheckRow label="External subject" state={visibleStatus.checks.externalSubject.state} detail={visibleStatus.checks.externalSubject.detail} />
            <CheckRow label="Hub binding" state={visibleStatus.checks.hubBinding.state} detail={visibleStatus.checks.hubBinding.detail} />
            <CheckRow label="OAuth scopes" state={visibleStatus.checks.externalScope.state} detail={visibleStatus.checks.externalScope.detail} />
          </dl>
          <div className="external-boundary-note"><strong>Manual prerequisite</strong><span>Provision the external identity, grant only the expected scopes, and store its credential in a user-only secret file. The Hub will not enable this pending client automatically.</span></div>
        </section>

        <section className="onboarding-stage-card" aria-labelledby="onboarding-verify-title">
          <div className="onboarding-stage-heading"><span className="stage-number">3</span><div><p className="eyebrow">Verify</p><h4 id="onboarding-verify-title">Hub checks and MCP proof</h4></div></div>
          <dl className="onboarding-checks">
            <CheckRow label="Catalog binding" state={visibleStatus.checks.catalog.state} detail={visibleStatus.checks.catalog.detail} />
            <CheckRow label="Connector" state={visibleStatus.checks.connector.state} detail={visibleStatus.checks.connector.detail} observedAt={visibleStatus.checks.connector.observedAt} />
            <CheckRow label="MCP client proof" state={visibleStatus.checks.mcpProof.state} detail={visibleStatus.checks.mcpProof.detail} />
          </dl>
          <div className="manual-proof-note"><strong>External verification still required</strong><span>Use an MCP Inspector or the configured client to discover tools, run one approved read-only invocation, then confirm that a cross-project request is denied. The Hub cannot assert those client-side checks from this management session.</span></div>
          {visibleStatus.verification.verifiedByManagement ? <p className="onboarding-verified" role="status">Hub checks passed {formatBrusselsTime(visibleStatus.verification.checkedAt)}. External OAuth grants and MCP discovery proof remain separate prerequisites.</p> : visibleStatus.verification.checkedByManagement ? <p className="onboarding-check-recorded" role="status">Hub checks were recorded {formatBrusselsTime(visibleStatus.verification.checkedAt)}, but one or more Hub prerequisites are still pending. This record does not mark external OAuth grants or MCP discovery as complete.</p> : <p className="muted">No Hub check record yet. Recording checks saves only the server-observed safe status and time.</p>}
          {canVerify ? <button className="button" onClick={() => void verify()} disabled={busy !== "" || statusState !== "ready" || !visibleStatus} aria-busy={busy === "verify"}>{busy === "verify" ? "Recording Hub checks…" : "Record Hub checks"}</button> : <p className="notice notice-info">Recording Hub checks requires the operator or admin role.</p>}
          {visibleStatus.verification.detail ? <p className="muted onboarding-verification-detail">{visibleStatus.verification.detail}</p> : null}
        </section>
      </div> : null}
    </>}

    {actionError ? <p className="error-text" role="alert">{actionError}</p> : null}
    {actionMessage ? <p className={`onboarding-action-message onboarding-action-${actionTone}`} role="status">{actionMessage}</p> : null}
  </section>;
}
