import { Icon } from "./Icon";

const stages = [
  { icon: "clients", title: "Client", sub: "Codex or another agent" },
  { icon: "policies", title: "Policy gate", sub: "Identity, project and risk" },
  { icon: "servers", title: "Gateway", sub: "Allowed calls only" },
  { icon: "connectors", title: "Your system", sub: "The tool that answers" },
] as const;

/** The signed-out illustration of one call's way through the hub. No live data. */
export function McpTopology() {
  return <figure className="path-sketch" aria-label="Governed MCP request path">
    <ol>{stages.map((stage) => <li key={stage.title}>
      <span className="path-sketch-mark"><Icon name={stage.icon} size={17} /></span>
      <span><strong>{stage.title}</strong><small>{stage.sub}</small></span>
    </li>)}</ol>
    <figcaption>Only tools allowed for the caller’s project and environment can receive a request.</figcaption>
  </figure>;
}
