import type { Health } from "../contracts";
import { StatusPill } from "./StatusPill";

/** A hairline readout. A quiet card keeps its explanation for hover or focus. */
export function MetricCard({ label, value, detail, status, quiet = false }: { label: string; value: string; detail: string; status?: Health; quiet?: boolean }) {
  return <article className={quiet ? "metric-card metric-quiet" : "metric-card"}>
    <div className="metric-heading"><span>{label}</span>{status && <StatusPill value={status} />}</div>
    <strong>{value}</strong>
    <p>{detail}</p>
  </article>;
}
