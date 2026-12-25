import { useLayoutEffect, useMemo, useRef, useState, type CSSProperties, type KeyboardEvent } from "react";
import type { Health } from "../contracts";
import { impactOf, listNames, type Ecosystem, type ProjectNode, type SystemNode } from "../ecosystem";
import { healthLabel } from "../format";
import { matchesLens, type Lens } from "../signals";
import { StateDot } from "./Relations";
import { SystemMark } from "./SystemMark";

export type MapNode = { kind: "project" | "system"; id: string };
type Stage = "client" | "policy" | "gateway";
type MapProps = {
  ecosystem: Ecosystem;
  hub: Health;
  gateway: Health;
  clients: number;
  lens: Lens;
  selected: MapNode | null;
  onSelectProject: (project: ProjectNode) => void;
  onSelectSystem: (system: SystemNode) => void;
  /** Without it the stages are plain labels. */
  onSelectStage?: (stage: Stage) => void;
  /** A record's own neighbourhood: no readout, no list switch. */
  compact?: boolean;
  /** Systems whose state just changed: they pulse once. */
  changedIds: string[];
  catalog?: { tools: number; readOnly: number; byRisk: Record<string, number> };
};

/** Rows tighten on a short screen, so the whole map stays in view. */
const rowHeight = () => window.innerHeight <= 800 ? 25 : 30;
/** Below this width the threads have no room to be read: the map becomes a list. */
const MAP_MIN_WIDTH = 660;
const clamp = (value: number, low: number, high: number) => Math.min(high, Math.max(low, value));
const plural = (count: number, one: string, many = `${one}s`) => `${count} ${count === 1 ? one : many}`;

function useWidth() {
  const ref = useRef<HTMLDivElement>(null);
  const [width, setWidth] = useState(0);
  const [row, setRow] = useState(rowHeight);
  useLayoutEffect(() => {
    const element = ref.current;
    if (!element) return;
    const measure = () => { setWidth(Math.round(element.getBoundingClientRect().width)); setRow(rowHeight()); };
    measure();
    const observer = new ResizeObserver(measure);
    observer.observe(element);
    window.addEventListener("resize", measure);
    return () => { observer.disconnect(); window.removeEventListener("resize", measure); };
  }, []);
  return [ref, width, row] as const;
}

interface Thread { key: string; project: string; system: string; state: Health; x: number; y: number }

/**
 * A loom: every project is a thread running right from the policy gate, every
 * system a thread coming down from the gateway, and a knot ties them where the
 * catalog links the two. Real pixels, so knots and gaps keep their shape.
 */
function weave(projects: ProjectNode[], columns: SystemNode[], links: Ecosystem["links"], width: number, row: number) {
  const gate = clamp(width * .22, 190, 264);
  const column = clamp((width - gate - 14) / Math.max(1, columns.length), 30, 104);
  // Names stand upright once a column is too narrow to hold them.
  const upright = column < 62;
  const gateway = upright ? 158 : 104;
  const x = new Map(columns.map((item, index) => [item.id, Math.round(gate + 14 + (index + .5) * column)]));
  const y = new Map(projects.map((item, index) => [item.slug, Math.round(gateway + 10 + (index + .5) * row)]));
  const right = Math.round(gate + 14 + column * columns.length);
  const bottom = Math.round(gateway + 10 + row * projects.length);
  const state = new Map(columns.map((item) => [item.id, item.route.state]));
  const threads: Thread[] = links.filter((link) => x.has(link.connector) && y.has(link.project))
    .map((link) => ({ key: `${link.project}:${link.connector}`, project: link.project, system: link.connector, state: state.get(link.connector) ?? "unknown" as Health, x: x.get(link.connector)!, y: y.get(link.project)! }))
    .sort((left, other) => left.y - other.y || left.x - other.x);
  const reach = new Map<string, number>();
  for (const thread of threads) reach.set(thread.project, Math.max(reach.get(thread.project) ?? 0, thread.x));
  // Over and under: on every other crossing the project thread passes in front.
  let over = "";
  projects.forEach((project, rowIndex) => columns.forEach((system, index) => {
    if ((rowIndex + index) % 2) return;
    const cx = x.get(system.id)!;
    if (cx < (reach.get(project.slug) ?? 0)) over += `M${cx - 5} ${y.get(project.slug)!}h10`;
  }));
  return { gate, gateway, column, upright, right, bottom, x, y, threads, over };
}

function Arrow({ down = false }: { down?: boolean }) {
  return <svg aria-hidden="true" width="12" height="12" viewBox="0 0 12 12" fill="none" stroke="currentColor" strokeWidth="1.4" strokeLinecap="round" strokeLinejoin="round" style={down ? { transform: "rotate(90deg)" } : undefined}><path d="M2 6h8M7 3l3 3-3 3" /></svg>;
}

export function EcosystemMap({ ecosystem, hub, gateway, clients, lens, selected, onSelectProject, onSelectSystem, onSelectStage, changedIds, catalog, compact = false }: MapProps) {
  const [ref, width, row] = useWidth();
  const [pointed, setPointed] = useState<MapNode | null>(null);
  const [rehearsed, setRehearsed] = useState<string | null>(null);
  const [listSide, setListSide] = useState<MapNode["kind"]>("system");
  const asMap = width >= MAP_MIN_WIDTH;
  const { projects, systems, links, known } = ecosystem;
  // A system nobody uses has no knots: it waits beside the loom, not in it.
  const columns = useMemo(() => known ? systems.filter((item) => item.projects.length) : systems, [known, systems]);
  const idle = useMemo(() => known ? systems.filter((item) => !item.projects.length) : [], [known, systems]);
  const geometry = useMemo(() => weave(projects, columns, links, Math.max(width, MAP_MIN_WIDTH), row), [projects, columns, links, width, row]);
  const projectBySlug = useMemo(() => new Map(projects.map((item) => [item.slug, item])), [projects]);
  const systemById = useMemo(() => new Map(systems.map((item) => [item.id, item])), [systems]);

  const focus = pointed ?? selected;
  // The rehearsal belongs to the selected system: choosing another ends it.
  const outage = rehearsed && selected?.kind === "system" && selected.id === rehearsed ? rehearsed : null;
  const inLens = (item: SystemNode) => matchesLens(item.route, lens);
  const systemLit = (item: SystemNode) => !focus || (focus.kind === "system" ? focus.id === item.id : item.projects.includes(focus.id));
  const projectLit = (item: ProjectNode) => !focus || (focus.kind === "project" ? focus.id === item.slug : item.systems.includes(focus.id));
  const projectInLens = (item: ProjectNode) => lens === "all" || item.systems.some((id) => inLens(systemById.get(id)!));
  const downFor = (item: ProjectNode) => item.systems.filter((id) => id === outage || systemById.get(id)?.route.state === "unavailable");
  const interrupted = systems.filter((item) => item.route.state === "unavailable");

  const summary = (() => {
    if (focus?.kind === "system") {
      const system = systemById.get(focus.id);
      if (!system) return null;
      const { affected, stranded } = impactOf(ecosystem, system.id);
      if (!ecosystem.known) return { title: system.label, detail: "This control API does not report which projects use it." };
      if (!affected.length) return { title: system.label, detail: "Registered, but no project uses it yet." };
      if (outage === system.id || system.route.state === "unavailable") return {
        title: `${system.label} ${outage === system.id ? "down would reach" : "is down and reaches"} ${plural(affected.length, "project")}`,
        detail: stranded.length ? `${listNames(stranded.map((item) => item.name))} ${stranded.length === 1 ? "has" : "have"} no other system.` : "Every one of them keeps at least one other system.",
      };
      return { title: system.label, detail: `${plural(affected.length, "project uses", "projects use")} it: ${listNames(affected.map((item) => item.name), 4)}.` };
    }
    if (focus) {
      const project = projectBySlug.get(focus.id);
      if (!project) return null;
      if (!ecosystem.known) return { title: project.name, detail: "This control API does not report which systems it uses." };
      const names = systems.filter((item) => project.systems.includes(item.id)).map((item) => item.label);
      return { title: project.name, detail: names.length ? `Uses ${listNames(names, 5)}.` : "No system is connected to this project." };
    }
    if (!ecosystem.known) return { title: "Links are not reported", detail: "Update the control API to see which project uses which system." };
    if (interrupted.length) {
      const hit = projects.filter((item) => downFor(item).length);
      return { title: `${listNames(interrupted.map((item) => item.label))} ${interrupted.length === 1 ? "is" : "are"} unavailable`, detail: hit.length ? `This reaches ${listNames(hit.map((item) => item.name), 4)}.` : "No project depends on it." };
    }
    const used = systems.filter((item) => item.projects.length).length;
    return { title: `${plural(projects.length, "project")} use ${used} of ${plural(systems.length, "system")}`, detail: "Select a project or a system to follow its links." };
  })();

  // Only a mouse that actually moves points at something: when the map shifts under a resting
  // cursor (the inspector opening), the selection must stay what is lit.
  const point = (node: MapNode | null) => ({
    onPointerMove: (event: { pointerType: string; movementX: number; movementY: number }) => {
      if (event.pointerType === "mouse" && (event.movementX || event.movementY)) setPointed((current) => current?.kind === node?.kind && current?.id === node?.id ? current : node);
    },
    onPointerLeave: () => setPointed(null),
  });

  /** Projects run down and systems run across; the other two arrows follow a link. */
  const onKeyDown = (event: KeyboardEvent<HTMLElement>) => {
    const button = (event.target as HTMLElement).closest<HTMLButtonElement>("button[data-node]");
    if (!button || !["ArrowUp", "ArrowDown", "ArrowLeft", "ArrowRight"].includes(event.key)) return;
    const kind = button.dataset.kind as MapNode["kind"];
    const all = (side: string) => [...event.currentTarget.querySelectorAll<HTMLButtonElement>(`button[data-kind="${side}"]`)];
    const across = asMap && kind === "system";
    const step = event.key === (across ? "ArrowRight" : "ArrowDown") ? 1 : event.key === (across ? "ArrowLeft" : "ArrowUp") ? -1 : 0;
    let target: HTMLButtonElement | undefined;
    if (step) {
      const line = all(kind);
      target = line[clamp(line.indexOf(button) + step, 0, line.length - 1)];
    } else {
      const id = button.dataset.node ?? "";
      const linked = kind === "project" ? projectBySlug.get(id)?.systems : systemById.get(id)?.projects;
      target = all(kind === "project" ? "system" : "project").find((item) => linked?.includes(item.dataset.node ?? ""));
    }
    if (target) { event.preventDefault(); target.focus(); }
  };

  const systemButton = (item: SystemNode) => {
    const { route } = item;
    const isSelected = selected?.kind === "system" && selected.id === item.id;
    const down = outage === item.id;
    const tools = route.tools ? plural(route.tools.total, "tool") : "tool count not reported";
    const className = ["weave-system", `is-${route.state}`, !inLens(item) && "is-dim", !systemLit(item) && "is-quiet", isSelected && "is-selected", down && "is-cut", !item.projects.length && ecosystem.known && "is-unused", route.source === "live-check" && "is-measured", changedIds.includes(item.id) && "is-changed"].filter(Boolean).join(" ");
    return <button type="button" className={className} data-kind="system" data-node={item.id} aria-pressed={isSelected}
      aria-label={`${item.label}: ${healthLabel(route.state)}${route.source === "live-check" ? ", from live check" : route.observed ? "" : ", not observed"}, ${tools}${ecosystem.known ? `, used by ${plural(item.projects.length, "project")}` : ""}`}
      onClick={() => onSelectSystem(item)} {...point({ kind: "system", id: item.id })}>
      <SystemMark type={route.type} size={asMap ? 20 : 18} />
      <span className="weave-name">{item.label}</span>
      <StateDot value={route.state} />
      <span className="weave-count" aria-hidden="true" title="Tools">{route.tools ? route.tools.total || "none" : ""}</span>
    </button>;
  };
  const projectButton = (item: ProjectNode) => {
    const isSelected = selected?.kind === "project" && selected.id === item.slug;
    const down = downFor(item);
    const stranded = down.length > 0 && down.length === item.systems.length;
    const invalid = item.health !== "healthy";
    const className = ["weave-project", !projectInLens(item) && "is-dim", !projectLit(item) && "is-quiet", isSelected && "is-selected", down.length > 0 && "is-hit", stranded && "is-stranded", invalid && "is-invalid"].filter(Boolean).join(" ");
    return <button type="button" className={className} data-kind="project" data-node={item.slug} aria-pressed={isSelected}
      aria-label={`${item.name}: ${item.environments.join(", ")}${ecosystem.known ? `, uses ${plural(item.systems.length, "system")}` : ""}${invalid ? `, catalog entry ${healthLabel(item.health)}` : ""}${down.length ? `, ${stranded ? "no system left" : `${down.length} of ${item.systems.length} systems down`}` : ""}`}
      onClick={() => onSelectProject(item)} {...point({ kind: "project", id: item.slug })}>
      <span className="weave-name">{item.name}</span>
      <span className="weave-note" aria-hidden="true">{invalid ? "check catalog" : down.length ? stranded ? "cut off" : `${down.length} down` : ""}</span>
    </button>;
  };
  const stageButton = (stage: Stage, title: string, sub: string, state?: Health, style?: CSSProperties) => !onSelectStage ? <span className={`weave-stage weave-stage-${stage}`} style={style}>{state ? <StateDot value={state} /> : null}<span>{title}</span></span> : <button type="button" className={`weave-stage weave-stage-${stage}`} style={style} aria-label={`${title}: ${state ? healthLabel(state) : sub}`} onClick={() => onSelectStage(stage)}>
    {state ? <StateDot value={state} /> : null}<span>{title}</span>{state ? null : <small>{sub}</small>}
  </button>;

  const threadClass = (thread: Thread) => {
    const lit = focus && (focus.kind === "project" ? thread.project : thread.system) === focus.id;
    const dim = !inLens(systemById.get(thread.system)!);
    return ["thread", `is-${thread.state}`, lit && "is-lit", focus && !lit && "is-quiet", dim && "is-dim", (thread.system === outage || thread.state === "unavailable") && "is-cut"].filter(Boolean).join(" ");
  };
  const empty = !systems.length || !projects.length;
  const lit = focus ? geometry.threads.filter((thread) => (focus.kind === "project" ? thread.project : thread.system) === focus.id) : [];

  return <figure className={`weave${asMap ? "" : " weave-as-list"}${compact ? " weave-compact" : ""}${hub === "healthy" && gateway === "healthy" ? " weave-live" : ""}`} aria-label={compact ? "Links of this record" : "Governed MCP request path"}>
    <div ref={ref} className="weave-canvas" onKeyDown={onKeyDown}>
      {asMap ? empty ? <div className="weave-empty">
        <div className="weave-stages">{stageButton("client", "Clients", `${clients} active`)}{stageButton("policy", "Policy gate", "", hub)}{stageButton("gateway", "Gateway", "", gateway)}</div>
        {!projects.length ? <p><strong>No projects have been registered</strong>Projects appear here once the catalog declares them.</p> : null}
        {!systems.length ? <p><strong>No connector routes are registered.</strong>Systems appear here once the catalog declares a connector.</p> : null}
      </div> : <>
        {compact ? null : <p className="weave-key">
          <span>Each row is a project, each column a system with its number of tools. A mark where they cross means the project can use that system through the hub:</span>
          <span className="weave-key-marks"><i className="key-healthy" />reachable<i className="key-unknown" />not checked yet<i className="key-down" />unreachable</span>
        </p>}
        <div className={`weave-field${geometry.upright ? " weave-upright" : ""}${focus ? " has-focus" : ""}`} style={{ height: geometry.bottom + 40, "--row": `${row}px`, "--column": `${geometry.column}px` } as CSSProperties}>
          <svg aria-hidden="true" width={width} height={geometry.bottom + 40}>
            <path className="loom-loose" d={projects.map((item) => `M${geometry.gate} ${geometry.y.get(item.slug)}H${geometry.right}`).join("")} />
            <path className="loom-gap" d={columns.map((item) => `M${geometry.x.get(item.id)} ${geometry.gateway}V${geometry.bottom}`).join("")} />
            <path className="loom-loose" d={columns.map((item) => `M${geometry.x.get(item.id)} ${geometry.gateway}V${geometry.bottom}`).join("")} />
            {geometry.threads.map((thread, index) => <g key={thread.key} className={threadClass(thread)} style={{ "--i": index } as CSSProperties}>
              <path className="thread-in" pathLength={1} d={`M${geometry.gate} ${thread.y}H${thread.x}`} />
            </g>)}
            <path className="loom-gap" d={geometry.threads.map((thread) => `M${thread.x} ${geometry.gateway}V${thread.y}`).join("")} />
            {geometry.threads.map((thread, index) => <g key={thread.key} className={threadClass(thread).replace("thread", "answer")} style={{ "--i": index } as CSSProperties}>
              <path className="thread-out" pathLength={1} d={`M${thread.x} ${thread.y}V${geometry.gateway}`} />
            </g>)}
            <path className="loom-gap loom-gap-over" d={geometry.over} />
            <path className="loom-over" d={geometry.over} />
            {lit.map((thread) => <g key={thread.key} className={`lit is-${thread.state}${thread.state === "unavailable" || thread.system === outage ? " is-cut" : ""}`}>
              <path className="lit-in" d={`M${geometry.gate} ${thread.y}H${thread.x}`} />
              <path className="lit-out" d={`M${thread.x} ${thread.y}V${geometry.gateway}`} />
              {thread.state === "healthy" && thread.system !== outage ? <path className="thread-pulse" pathLength={1} d={`M${geometry.gate} ${thread.y}H${thread.x}V${geometry.gateway}`} /> : null}
            </g>)}
            {geometry.threads.map((thread) => { const size = row < 30 ? 4.5 : 5.5; return <g key={thread.key} className={threadClass(thread).replace("thread", "knot")}>{thread.state === "unavailable" || thread.system === outage
              ? <rect x={thread.x - size} y={thread.y - size} width={size * 2} height={size * 2} transform={`rotate(45 ${thread.x} ${thread.y})`} />
              : <circle cx={thread.x} cy={thread.y} r={size} />}</g>; })}
            {/* Pointing at a mark names both ends of it. */}
            <g className="knot-hits">{geometry.threads.map((thread) => <rect key={thread.key} x={thread.x - 11} y={thread.y - row / 2} width={22} height={row}><title>{`${projectBySlug.get(thread.project)?.name ?? thread.project} can use ${systemById.get(thread.system)?.label ?? thread.system}: ${thread.system === outage ? "unreachable in this rehearsal" : healthLabel(thread.state).toLowerCase()}`}</title></rect>)}</g>
            <path className={`weave-gate is-${hub}`} d={`M${geometry.gate} ${geometry.gateway + 4}V${geometry.bottom + 8}`} />
            <path className={`weave-gateway is-${gateway}`} d={`M${geometry.gate + 10} ${geometry.gateway}H${geometry.right}`} />
          </svg>
          <div className="weave-corner" style={{ width: geometry.gate, height: geometry.gateway }}><span className="weave-axis weave-axis-projects">Projects<Arrow down /></span><span className="weave-axis weave-axis-systems">Systems<Arrow /></span>{stageButton("gateway", "Gateway", "", gateway)}</div>
          <ul className="weave-systems" aria-label="Systems" style={{ height: geometry.gateway - 4 }}>{columns.map((item) => <li key={item.id} style={{ left: geometry.x.get(item.id)! - geometry.column / 2, width: geometry.column }}>{systemButton(item)}</li>)}</ul>
          <ul className="weave-projects" aria-label="Projects" style={{ width: geometry.gate - 6 }}>{projects.map((item) => <li key={item.slug} style={{ top: geometry.y.get(item.slug)! - row / 2 }}>{projectButton(item)}</li>)}</ul>
          <div className="weave-foot" style={{ top: geometry.bottom + 8, width: geometry.gate + 8 }}>{compact ? null : stageButton("client", "Clients", `${clients} active`)}{stageButton("policy", "Policy gate", "", hub)}</div>
        </div>
        {idle.length ? <div className="weave-idle"><p>No project uses {idle.length === 1 ? "this system" : "these systems"} yet</p><ul aria-label="Unused systems">{idle.map((item) => <li key={item.id}>{systemButton(item)}</li>)}</ul></div> : null}
      </> : <>
        <div className="weave-stages">{stageButton("client", "Clients", `${clients} active`)}{stageButton("policy", "Policy gate", "", hub)}{stageButton("gateway", "Gateway", "", gateway)}</div>
        {compact ? null : <div className="weave-switch" role="group" aria-label="List by">
          <button type="button" aria-pressed={listSide === "system"} onClick={() => setListSide("system")}>By system</button>
          <button type="button" aria-pressed={listSide === "project"} onClick={() => setListSide("project")}>By project</button>
        </div>}
        {(compact ? (projects.length > 1 ? "project" : "system") : listSide) === "system"
          ? systems.length ? <ul className="weave-list" aria-label="Systems">{systems.map((item) => <li key={item.id}>{systemButton(item)}<p>{!ecosystem.known ? "Links not reported" : item.projects.length ? projects.filter((project) => item.projects.includes(project.slug)).map((project) => project.name).join(", ") : "No project uses it yet"}</p></li>)}</ul> : <p className="weave-empty">No connector routes are registered.</p>
          : projects.length ? <ul className="weave-list" aria-label="Projects">{projects.map((item) => <li key={item.slug}>{projectButton(item)}<p>{!ecosystem.known ? "Links not reported" : item.systems.length ? systems.filter((system) => item.systems.includes(system.id)).map((system) => system.label).join(", ") : "No system connected"}</p></li>)}</ul> : <p className="weave-empty">No projects have been registered</p>}
      </>}
    </div>
    {compact ? null : <figcaption>
      {empty || !summary ? null : <div className="weave-readout" role="status"><strong>{summary.title}</strong><span>{summary.detail}</span></div>}
      {selected?.kind === "system" && ecosystem.known && systemById.get(selected.id)?.projects.length && systemById.get(selected.id)?.route.state !== "unavailable"
        ? <button type="button" className="button button-small button-secondary weave-rehearse" aria-pressed={outage !== null} onClick={() => setRehearsed(outage ? null : selected.id)}>{outage ? "End rehearsal" : "Rehearse an outage"}</button>
        : catalog ? <dl className="weave-catalog"><div><dt>Tools</dt><dd>{catalog.tools}</dd></div><div><dt>Can write</dt><dd>{catalog.tools - catalog.readOnly}</dd></div><div><dt>Highest risk</dt><dd>{catalog.byRisk.R3 ?? 0}</dd></div></dl> : null}
      <span className="sr-only">Policy gate {hub} · Gateway {gateway} · {plural(systems.length, "registered route")}.</span>
    </figcaption>}
  </figure>;
}
