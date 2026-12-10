import { useEffect, useRef, useState } from "react";
import type { CatalogPreview, ManagementApiClient } from "../contracts";
import { safeApiMessage } from "../api";
import { useProjectOptions } from "../hooks";
import { useCan } from "../rbac-context";
import { Modal } from "../components/Modal";
import "../styles/platform-operations.css";

const previewErrors: Record<string, string> = {
  invalid_scope: "Select a valid registered project.", unknown_project: "This project is not active in the runtime.",
  disabled_project: "This project or one of its routes is disabled.", disabled_connector: "A required connector is not enabled in this runtime.",
  catalog_invalid: "The catalog did not pass validation.", invalid_connector_binding: "A required connector binding is incomplete.",
  unregistered_route: "A project route has not been registered by the normal bootstrap.", route_identity_conflict: "A registered route identity no longer matches.",
  inventory_unavailable: "Connector inventory could not be verified.", inventory_invalid: "Connector inventory is incomplete or invalid.",
  inventory_parity_failed: "The connector tools do not match the catalog.", schema_parity_failed: "The connector schemas do not match the catalog.",
  gateway_contract_drift: "The registered connector configuration differs from its contract.", prompt_parity_failed: "The connector prompts do not match the catalog.",
  reconciliation_busy: "Another catalog operation is active. Preview again when it finishes.",
};

export function CatalogWorkflow({ api, initialProject = "" }: { api: ManagementApiClient; initialProject?: string }) {
  const canApply = useCan("catalog.apply");
  const projects = useProjectOptions(api);
  const [project, setProject] = useState(initialProject);
  const [preview, setPreview] = useState<CatalogPreview | null>(null);
  const [feedback, setFeedback] = useState<{ tone: "error" | "info"; message: string } | null>(null);
  const [busy, setBusy] = useState(false);
  const [confirming, setConfirming] = useState(false);
  const [applying, setApplying] = useState(false);
  const [previewProject, setPreviewProject] = useState("");
  const currentProject = useRef(project);
  currentProject.current = project;
  const active = useRef(true);
  useEffect(() => { active.current = true; return () => { active.current = false; }; }, []);
  useEffect(() => { setConfirming(false); }, [project]);
  useEffect(() => { if (projects.length && !projects.some((item) => item.id === project)) setProject(projects[0]?.id ?? ""); }, [projects, project]);
  useEffect(() => { if (initialProject) { setProject(initialProject); setPreview(null); setFeedback(null); } }, [initialProject]);
  const scopedPreview = preview?.scope === "project" && previewProject === project ? preview : null;
  const isCurrentProject = () => active.current && currentProject.current === project;

  const run = async () => {
    if (busy || !project) return;
    setBusy(true);
    setPreview(null);
    setFeedback(null);
    try {
      const next = await api.previewCatalog({ project });
      if (isCurrentProject()) {
        setPreview(next);
        setPreviewProject(project);
      }
    } catch (caught) {
      if (isCurrentProject()) setFeedback({ tone: "error", message: safeApiMessage(caught) });
    } finally {
      if (active.current) setBusy(false);
    }
  };

  const apply = async () => {
    if (busy || !canApply || !scopedPreview?.valid || !scopedPreview.planHash) return;
    setApplying(true);
    setBusy(true);
    setFeedback(null);
    try {
      const result = await api.applyCatalog({ project, planHash: scopedPreview.planHash });
      if (isCurrentProject()) setFeedback({ tone: result.accepted ? "info" : "error", message: result.message });
    } catch (caught) {
      if (isCurrentProject()) setFeedback({ tone: "error", message: safeApiMessage(caught) });
    } finally {
      if (active.current) {
        setPreview(null);
        setBusy(false);
        setApplying(false);
      }
    }
  };
  const planDetails = scopedPreview && (
    <dl className="platform-evidence-record" aria-label="Catalog plan">
      <dt>Project scope</dt>
      <dd><code>{previewProject}</code></dd>
      <dt>Plan hash</dt>
      <dd>{scopedPreview.planHash ? <code>{scopedPreview.planHash}</code> : "Unavailable"}</dd>
    </dl>
  );
  return (
    <section className="panel workflow-panel">
      <div className="panel-heading">
        <div>
          <p className="eyebrow">Safe configuration</p>
          <h3>Catalog validation and preview</h3>
        </div>
      </div>
      <p className="muted">Preview validates the catalog and shows changes for the selected project. Apply rechecks that exact preview and updates only its registered routes. Shared connectors and other projects retain their configuration.</p>
      <div className="form-grid">
        <label>Project
          <select
            value={project}
            onChange={(event) => { setProject(event.target.value); setPreview(null); setFeedback(null); }}
            disabled={projects.length === 0 || confirming || applying}
          >
            {projects.length === 0
              ? <option value="">No registered projects</option>
              : projects.map((item) => <option key={item.id} value={item.id}>{item.name}</option>)}
          </select>
        </label>
      </div>
      <button className="button button-secondary" onClick={() => void run()} disabled={busy || !project}>
        {applying ? "Applying…" : busy ? "Validating…" : "Validate and preview"}
      </button>
      {preview && (
        <div className="diff-box">
          <strong>{preview.valid ? "Valid preview" : "Validation blocked"}</strong>
          {planDetails}
          {preview.changes.map((change) => <div key={change} className="diff-add">+ {change}</div>)}
          {preview.errors.map((error) => <div key={error} className="diff-error">! {previewErrors[error] ?? "The project preview could not be verified. Check its registered prerequisites."}</div>)}
          {canApply ? (
            <button
              className="button button-small"
              onClick={() => setConfirming(true)}
              disabled={!preview.valid || !scopedPreview?.planHash || busy}
              title={!preview.valid ? "Resolve validation errors before applying" : "Server authorization is still required"}
            >
              Apply approved catalog
            </button>
          ) : <p className="muted">Applying requires the admin role.</p>}
        </div>
      )}
      {feedback && <p className={feedback.tone === "error" ? "error-text" : undefined} role={feedback.tone === "error" ? "alert" : "status"}>{feedback.message}</p>}
      <Modal open={confirming} title="Apply catalog changes?" onClose={() => setConfirming(false)}>
        <p>This reconciles only the registered routes for the project below. If the catalog or observed routes changed after preview, the server rejects this request and requires a new preview.</p>
        {planDetails}
        <div className="state-actions">
          <button className="button" onClick={() => { setConfirming(false); void apply(); }}>Confirm apply</button>
          <button className="button button-secondary" onClick={() => setConfirming(false)}>Cancel</button>
        </div>
      </Modal>
    </section>
  );
}
