import { useEffect, useState } from "react";
import type { ManagementApiClient } from "./contracts";

/** Real registered projects, fetched once per mount -- replaces every
 * hardcoded "ludarium"/"prod" default that used to appear regardless of
 * what was actually registered in the catalog. */
export function useProjectOptions(api: ManagementApiClient) {
  const [projects, setProjects] = useState<{ id: string; name: string }[]>([]);
  useEffect(() => { let active = true; void api.resource("projects", { filter: "", limit: 100 }).then((page) => { if (active) setProjects(page.rows.map((row) => ({ id: row.id, name: row.name }))); }).catch(() => { if (active) setProjects([]); }); return () => { active = false; }; }, [api]);
  return projects;
}
/** The registered environments for whichever project is currently selected
 * -- re-fetched every time `project` changes, empty while nothing is
 * selected or the lookup is in flight. */
export function useProjectEnvironments(api: ManagementApiClient, project: string) {
  const [environments, setEnvironments] = useState<string[]>([]);
  useEffect(() => { setEnvironments([]); if (!project) return; let active = true; void api.projectDetail(project).then((detail) => { if (active) setEnvironments(detail.environments.map((item) => item.name)); }).catch(() => { if (active) setEnvironments([]); }); return () => { active = false; }; }, [api, project]);
  return environments;
}
