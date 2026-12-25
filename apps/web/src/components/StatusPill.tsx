import type { Health } from "../contracts";
import { healthLabel } from "../format";

const registrationLabel: Record<Health, string> = { healthy: "Registered", degraded: "Needs review", unavailable: "Invalid", unknown: "Not registered" };

/**
 * A state shape plus its word. `registration` is for catalog validity, which
 * is not a live measurement, so it never borrows the live "Healthy" signal.
 */
export function StatusPill({ value, kind = "health" }: { value: Health; kind?: "health" | "registration" }) {
  const label = kind === "registration" ? registrationLabel[value] : healthLabel(value);
  const tone = kind === "registration" && value === "healthy" ? "registered" : value;
  return <span className={`status status-${tone}`} aria-label={`Status: ${label}`}><span aria-hidden="true" />{label}</span>;
}
