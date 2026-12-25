import type { useProjectChoice, useWorkflowScope } from "../hooks";

type Selection = ReturnType<typeof useProjectChoice>;
type Scope = ReturnType<typeof useWorkflowScope>;

function LookupError({ label, retry, error }: { label: string; error: string; retry: () => void }) {
  return <span className="error-text" role="alert">
    Could not load {label}. {error}{" "}
    <button type="button" className="button button-small button-secondary" onClick={retry}>Retry {label}</button>
  </span>;
}

export function ProjectField({ selection, disabled, onChange }: {
  selection: Selection;
  disabled?: boolean;
  onChange?: () => void;
}) {
  const { project, projects, projectMissing, setProject } = selection;
  const prompt = projects.loading ? "Loading projects…" : projects.error ? "Projects unavailable"
    : projects.options.length ? "Select a project…" : "No registered projects";
  return <div>
    <label>Project
      <select aria-label="Project" value={project} disabled={disabled || !projects.options.length}
        onChange={(event) => { setProject(event.target.value); onChange?.(); }}>
        {!project && <option value="" disabled>{prompt}</option>}
        {projects.options.map(({ id, name }) => <option key={id} value={id}>{name}</option>)}
      </select>
    </label>
    {projects.error && <LookupError label="projects" error={projects.error} retry={projects.retry} />}
    {projectMissing && <small role="alert">This project is no longer registered. Choose a current project to continue.</small>}
  </div>;
}

export function WorkflowScope({ scope, disabled, onChange }: {
  scope: Scope;
  disabled?: boolean;
  onChange?: () => void;
}) {
  const { project, environments, environment, environmentMissing, setEnvironment } = scope;
  const prompt = !project ? "Select a project first" : environments.loading ? "Loading environments…"
    : environments.error ? "Environments unavailable" : environments.options.length ? "Select an environment…" : "No registered environments";
  return <>
    <ProjectField selection={scope} disabled={disabled} onChange={onChange} />
    <div>
      <label>Environment
        <select aria-label="Environment" value={environment} disabled={disabled || !environments.options.length}
          onChange={(event) => { setEnvironment(event.target.value); onChange?.(); }}>
          {!environment && <option value="" disabled>{prompt}</option>}
          {environments.options.map((name) => <option key={name} value={name}>{name}</option>)}
        </select>
      </label>
      {environments.error && <LookupError label="environments" error={environments.error} retry={environments.retry} />}
      {environmentMissing && <small role="alert">This environment is not registered for this project. Choose a current environment to continue.</small>}
    </div>
  </>;
}
