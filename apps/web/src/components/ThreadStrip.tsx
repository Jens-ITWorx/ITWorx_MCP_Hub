import type { Ecosystem } from "../ecosystem";

const STEP = 17;

/**
 * One thread of the loom, lifted out for a list row. Every row keeps the same
 * places in the same order as the map, so rows can be compared at a glance.
 * The names beside it carry the meaning; this is the shape of it.
 */
export function ThreadStrip({ ecosystem, project, system }: { ecosystem: Ecosystem | null; project?: string; system?: string }) {
  if (!ecosystem?.known) return null;
  const places = project
    ? ecosystem.systems.filter((item) => item.projects.length).map((item) => ({ id: item.id, tied: item.projects.includes(project), state: item.route.state }))
    : ecosystem.projects.map((item) => ({ id: item.slug, tied: !!system && item.systems.includes(system), state: ecosystem.systems.find((other) => other.id === system)?.route.state ?? "unknown" }));
  const last = places.reduce((found, item, index) => item.tied ? index : found, -1);
  if (last < 0) return null;
  const x = (index: number) => 8 + index * STEP;
  return <svg className={`thread-strip ${project ? "thread-strip-project" : "thread-strip-system"}`} aria-hidden="true" width={x(places.length - 1) + 8} height={16} viewBox={`0 0 ${x(places.length - 1) + 8} 16`}>
    <path className="strip-loose" d={`M${x(last)} 8H${x(places.length - 1) + 6}`} />
    <path className={`strip-thread is-${places[last]!.state}`} d={`M1 8H${x(last)}`} />
    <path className="strip-end" d="M1 2V14" />
    {places.map((item, index) => item.tied
      ? <g key={item.id} className={`knot is-${item.state}${item.state === "unavailable" ? " is-cut" : ""}`}>{item.state === "unavailable"
        ? <rect x={x(index) - 4} y={4} width={8} height={8} transform={`rotate(45 ${x(index)} 8)`} />
        : <circle cx={x(index)} cy={8} r={5} />}</g>
      : <circle key={item.id} className="strip-place" cx={x(index)} cy={8} r={1.5} />)}
  </svg>;
}
