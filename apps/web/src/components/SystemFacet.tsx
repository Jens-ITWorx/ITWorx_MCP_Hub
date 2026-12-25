import { useEcosystem } from "../use-ecosystem";
import { SystemMark } from "./SystemMark";

/** Browse the catalog by the system that answers. Inside a project only its own systems are listed. */
export function SystemFacet({ value, project, onChange }: { value: string; project: string; onChange: (next: string) => void }) {
  const ecosystem = useEcosystem();
  if (!ecosystem) return null;
  const used = project && ecosystem.known ? ecosystem.projects.find((item) => item.slug === project)?.systems : undefined;
  const systems = ecosystem.systems
    .filter((item) => item.route.type && (item.route.tools?.total ?? 0) > 0 && (!used || used.includes(item.id)))
    .filter((item, index, all) => all.findIndex((other) => other.route.type === item.route.type) === index)
    .sort((left, right) => (right.route.tools?.total ?? 0) - (left.route.tools?.total ?? 0) || left.label.localeCompare(right.label));
  if (!systems.length) return null;
  return <div className="system-facet" role="group" aria-label="System">
    <button type="button" aria-pressed={!value} onClick={() => onChange("")}><span className="system-facet-all" aria-hidden="true" /><span>All systems</span></button>
    {systems.map((item) => <button key={item.id} type="button" aria-pressed={value === item.route.type} onClick={() => onChange(value === item.route.type ? "" : item.route.type ?? "")}>
      <SystemMark type={item.route.type} size={17} /><span>{item.label}</span>
      {/* Catalog-wide counts would be wrong inside a project, which sees only allowed tools. */}
      {project ? null : <small>{item.route.tools?.total}</small>}
    </button>)}
  </div>;
}
