import { useMemo } from "react";
import { neighbourhood } from "../ecosystem";
import { useSignals } from "../signal-store";
import { useEcosystem } from "../use-ecosystem";
import { EcosystemMap, type MapNode } from "./EcosystemMap";
import { projectHref, systemHref } from "./Relations";

const none: string[] = [];

/** A record's place in the hub: its links, each leading to the other record. */
export function RecordWeave({ node, navigate }: { node: MapNode; navigate: (next: string) => void }) {
  const ecosystem = useEcosystem();
  const { signals, snapshot } = useSignals();
  const { kind, id } = node;
  const near = useMemo(() => ecosystem ? neighbourhood(ecosystem, { kind, id }) : null, [ecosystem, kind, id]);
  if (!near || !signals || !snapshot) return <p className="relation-none record-weave-note">Links appear here once the hub status has loaded.</p>;
  if (!near.known) return <p className="relation-none record-weave-note">This control API does not report which project uses which system.</p>;
  if (!near.links.length) return <p className="relation-none record-weave-note">{kind === "project" ? "No system is connected to this project yet." : "No project uses this system yet."}</p>;
  return <EcosystemMap compact ecosystem={near} hub={signals.hub} gateway={signals.gateway} clients={snapshot.activeClients} lens="all" selected={null} changedIds={none}
    onSelectProject={(project) => navigate(projectHref(project.slug))} onSelectSystem={(system) => navigate(systemHref(system.id))} />;
}
