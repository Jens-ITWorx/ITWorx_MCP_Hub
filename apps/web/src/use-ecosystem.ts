import { useMemo } from "react";
import { buildEcosystem, type Ecosystem } from "./ecosystem";
import { useSignals } from "./signal-store";

/** The current web of relations, or null while no snapshot has been read. */
export function useEcosystem(): Ecosystem | null {
  const { snapshot, signals } = useSignals();
  return useMemo(() => snapshot && signals ? buildEcosystem(snapshot, signals) : null, [snapshot, signals]);
}
