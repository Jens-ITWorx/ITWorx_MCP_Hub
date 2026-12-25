import type { MouseEvent, ReactNode } from "react";
import type { Health } from "../contracts";
import type { Ecosystem, ProjectNode, SystemNode } from "../ecosystem";
import { healthLabel } from "../format";
import { SystemMark } from "./SystemMark";

type Navigate = (next: string) => void;

/** The state shape alone; the word travels along for screen readers. */
export function StateDot({ value }: { value: Health }) {
  return <span className={`state-dot state-dot-${value}`}><span className="sr-only">{healthLabel(value)}</span></span>;
}

export function RecordLink({ href, navigate, className, title, children }: { href: string; navigate?: Navigate; className?: string; title?: string; children: ReactNode }) {
  const go = (event: MouseEvent<HTMLAnchorElement>) => {
    if (!navigate || event.button !== 0 || event.metaKey || event.ctrlKey || event.shiftKey || event.altKey) return;
    event.preventDefault();
    navigate(href);
  };
  return <a className={className} href={href} title={title} onClick={go}>{children}</a>;
}

export const systemHref = (id: string) => `/connectors/${encodeURIComponent(id)}`;
export const projectHref = (slug: string) => `/projects/${encodeURIComponent(slug)}`;

export function SystemLink({ system, navigate }: { system: SystemNode; navigate?: Navigate }) {
  return <RecordLink className="system-link" href={systemHref(system.id)} navigate={navigate} title={`${system.label}: ${healthLabel(system.route.state)}`}>
    <SystemMark type={system.route.type} size={17} /><span>{system.label}</span><StateDot value={system.route.state} />
  </RecordLink>;
}

/** The systems a project uses, in the same order as on the map. */
export function SystemsOf({ project, ecosystem, navigate }: { project: ProjectNode | undefined; ecosystem: Ecosystem | null; navigate?: Navigate }) {
  if (!ecosystem?.known) return <span className="relation-none">Links not reported</span>;
  const systems = ecosystem.systems.filter((item) => project?.systems.includes(item.id));
  if (!systems.length) return <span className="relation-none">No system connected</span>;
  return <span className="relation-set">{systems.map((item) => <SystemLink key={item.id} system={item} navigate={navigate} />)}</span>;
}

/** The projects that use a system. */
export function ProjectsOf({ system, ecosystem, navigate, limit = 4 }: { system: SystemNode | undefined; ecosystem: Ecosystem | null; navigate?: Navigate; limit?: number }) {
  if (!ecosystem?.known) return <span className="relation-none">Links not reported</span>;
  const projects = ecosystem.projects.filter((item) => system?.projects.includes(item.slug));
  if (!projects.length) return <span className="relation-none">No project uses it yet</span>;
  const rest = projects.slice(limit);
  return <span className="relation-set relation-projects">
    {projects.slice(0, limit).map((item) => <RecordLink key={item.slug} className="project-link" href={projectHref(item.slug)} navigate={navigate}>{item.name}</RecordLink>)}
    {rest.length ? <span className="relation-more" title={rest.map((item) => item.name).join(", ")}>and {rest.length} more<span className="sr-only">: {rest.map((item) => item.name).join(", ")}</span></span> : null}
  </span>;
}
