import { useState, useSyncExternalStore } from "react";
import type { ManagementApiClient } from "./contracts";
import { safeApiMessage } from "./api";

type Project = { id: string; name: string };
type Options<T> = { options: T[]; loading: boolean; error: string };

// Share one request, including its retry and failure state, across a page's filters and forms.
function optionSource<T>(read: (() => Promise<T[]>) | null) {
  const listeners = new Set<() => void>();
  let state: Options<T> = { options: [], loading: !!read, error: "" };
  let expires = 0;
  const publish = (next: Options<T>) => {
    state = next;
    listeners.forEach((notify) => notify());
  };
  const retry = () => {
    if (!read || (state.loading && expires)) return;
    expires = Infinity;
    publish({ options: [], loading: true, error: "" });
    void read().then(
      (options) => {
        expires = Date.now() + 30_000;
        publish({ options, loading: false, error: "" });
      },
      (error) => {
        expires = 0;
        publish({ options: [], loading: false, error: safeApiMessage(error) });
      },
    );
  };
  const subscribe = (notify: () => void) => {
    if (!listeners.size && expires <= Date.now()) retry();
    listeners.add(notify);
    return () => { listeners.delete(notify); };
  };
  return { subscribe, snapshot: () => state, retry };
}

async function loadProjects(api: ManagementApiClient): Promise<Project[]> {
  const projects = new Map<string, Project>();
  const seen = new Set<string>();
  let cursor: string | undefined;
  do {
    const result = await api.resource("projects", { filter: "", limit: 100, cursor });
    for (const { id, name } of result.rows) projects.set(id, { id, name });
    cursor = result.page.nextCursor;
    if (cursor && seen.has(cursor)) throw new Error("Repeated project cursor");
    if (cursor) seen.add(cursor);
  } while (cursor);
  return [...projects.values()];
}

function projectCache(api: ManagementApiClient) {
  const projects = optionSource(() => loadProjects(api));
  const environments = new Map<string, ReturnType<typeof optionSource<string>>>();
  return {
    projects,
    environments(project: string) {
      let source = environments.get(project);
      if (!source) {
        source = optionSource(project ? async () => (await api.projectDetail(project)).environments.map((item) => item.name) : null);
        environments.set(project, source);
      }
      return source;
    },
  };
}

const caches = new WeakMap<ManagementApiClient, ReturnType<typeof projectCache>>();
export function clearProjectCache(api: ManagementApiClient) { caches.delete(api); }
export function getProjectCache(api: ManagementApiClient) {
  let cache = caches.get(api);
  if (!cache) { cache = projectCache(api); caches.set(api, cache); }
  return cache;
}

function useOptions<T>(source: ReturnType<typeof optionSource<T>>) {
  const data = useSyncExternalStore(source.subscribe, source.snapshot, source.snapshot);
  return { ...data, retry: source.retry };
}
export function useProjectOptions(api: ManagementApiClient) {
  return useOptions(getProjectCache(api).projects);
}
export function useProjectEnvironments(api: ManagementApiClient, project: string) {
  return useOptions(getProjectCache(api).environments(project));
}

// A URL selection must be validated against its own list, never substituted with another target.
export function useProjectChoice(api: ManagementApiClient, initialProject = "") {
  const projects = useProjectOptions(api);
  const [choice, setProject] = useState(initialProject);
  const project = choice ? projects.options.find((item) => item.id === choice)?.id ?? "" : projects.options[0]?.id ?? "";
  const projectMissing = !!choice && !project && !projects.loading && !projects.error;
  return { projects, project, projectMissing, setProject: (next: string) => setProject(next) };
}

export function useWorkflowScope(api: ManagementApiClient, initialProject = "", initialEnvironment = "") {
  const selection = useProjectChoice(api, initialProject);
  const { project } = selection;
  const environments = useProjectEnvironments(api, project);
  const [choice, setEnvironment] = useState(initialEnvironment);
  const environment = choice ? environments.options.includes(choice) ? choice : "" : environments.options[0] ?? "";
  const environmentMissing = !!project && !!choice && !environment && !environments.loading && !environments.error;
  const setProject = (next: string) => {
    if (next === project) return;
    selection.setProject(next);
    setEnvironment(next === initialProject ? initialEnvironment : "");
  };
  return { ...selection, setProject, environments, environment, environmentMissing, setEnvironment };
}
