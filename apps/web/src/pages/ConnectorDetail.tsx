import { useCallback, useEffect, useRef, useState } from "react";
import type { ConnectorDetailInfo, ManagementApiClient } from "../contracts";
import { ApiError, safeApiMessage } from "../api";
import { ErrorPanel } from "../components/ErrorPanel";
import { LoadingPanel } from "../components/LoadingPanel";
import { RecordWeave } from "../components/RecordWeave";
import { SystemMark } from "../components/SystemMark";
import { formatBrusselsTime } from "../format";
import { currentReadiness } from "../operator-data";
import { basePath } from "../routing";
import { useEcosystem } from "../use-ecosystem";
import { DetailCards } from "./ProjectDetail";
import type { DetailCardItem } from "./ProjectDetail";
import "../styles/details.css";

const sections = ["Overview", "Bindings", "Related tools"] as const;
type Section = typeof sections[number];

export function ConnectorDetail({ path, navigate, api }: { path: string; navigate: (next: string) => void; api: ManagementApiClient }) {
  const id = basePath(path).split("/").pop() ?? "connector";
  const search = new URLSearchParams(path.split("?")[1] ?? "");
  const project = search.get("project");
  const environment = search.get("environment");
  const requestedSection = search.get("section") ?? "Overview";
  const section = sections.includes(requestedSection as Section) ? requestedSection as Section : "Overview";
  const route = useEcosystem()?.systems.find((item) => item.id === id)?.route;
  const [detail, setDetail] = useState<ConnectorDetailInfo | null>(null);
  const [state, setState] = useState<"loading" | "ready" | "error" | "notFound">("loading");
  const [error, setError] = useState("");
  const loadGeneration = useRef(0);

  const load = useCallback(async () => {
    const generation = ++loadGeneration.current;
    setState("loading");
    setDetail(null);
    setError("");
    try {
      if (Boolean(project) !== Boolean(environment)) {
        setError("Project and environment filters must be supplied together.");
        setState("error");
        return;
      }
      const scope = project && environment ? { project, environment } : undefined;
      const next = await api.connectorDetail(id, scope);
      if (generation !== loadGeneration.current) return;
      setDetail(next);
      setState("ready");
    } catch (caught) {
      if (generation !== loadGeneration.current) return;
      if (caught instanceof ApiError && caught.status === 404) setState("notFound");
      else { setError(safeApiMessage(caught)); setState("error"); }
    }
  }, [api, environment, id, project]);

  useEffect(() => { void load(); return () => { loadGeneration.current += 1; }; }, [load]);

  if (state === "loading") return <div className="resource-stack"><LoadingPanel /></div>;
  if (state === "error") return <div className="resource-stack"><ErrorPanel message={error} retry={() => void load()}/></div>;
  if (state === "notFound" || !detail) return <div className="resource-stack"><section className="panel resource-page"><div className="notice notice-danger" role="alert">Connector <strong>{id}</strong> is not registered in this scope.</div></section></div>;

  const readiness = currentReadiness(detail.readiness, route);
  const readinessCard: DetailCardItem = {
    id: "readiness",
    title: "Connector readiness",
    summary: readiness.detail,
    status: readiness.status,
    fields: [
      { label: "Reachable", value: readiness.reachable === null ? "Unknown" : readiness.reachable ? "Yes" : "No" },
      { label: "Observation source", value: readiness.source },
      { label: "Observed at", value: readiness.observedAt ? formatBrusselsTime(readiness.observedAt) : "No observation recorded" },
    ],
  };
  const registrationCard: DetailCardItem = {
    id: "registration",
    title: "Catalog registration",
    summary: detail.registration.detail,
    status: detail.registration.state,
    fields: [{ label: "Connector type", value: detail.connectorType }],
  };
  const bindingCards: DetailCardItem[] = detail.bindings.map((binding) => ({
    id: `${binding.project}-${binding.environment}`,
    title: `${binding.project} · ${binding.environment}`,
    status: binding.verification,
    fields: [
      { label: "Project", value: binding.project },
      { label: "Environment", value: binding.environment },
      { label: "Verification", value: binding.verification },
    ],
    action: { label: "Open project", onSelect: () => navigate(`/projects/${encodeURIComponent(binding.project)}`) },
  }));
  const toolCards: DetailCardItem[] = detail.relatedTools.map((tool) => ({
    id: tool.canonicalName,
    title: tool.canonicalName,
    summary: tool.summary,
    status: tool.risk,
    fields: [
      { label: "Read only", value: tool.readOnly ? "Yes" : "No" },
      { label: "Risk class", value: tool.risk },
    ],
    action: { label: "Open tool catalog", onSelect: () => navigate(`/tools?q=${encodeURIComponent(tool.canonicalName)}`) },
  }));
  const currentCards = section === "Overview" ? [readinessCard, registrationCard]
    : section === "Bindings" ? bindingCards
      : toolCards;

  return <div className="resource-stack">
    <section className="panel resource-page">
      <div className="record-title"><span className="record-mark"><SystemMark type={detail.connectorType} size={26} /></span><h2>{detail.name}</h2><a className="button button-secondary record-action" href="/operations?section=checks" onClick={(event) => { event.preventDefault(); navigate("/operations?section=checks"); }}>Inspect operational checks</a></div>
      <p className="muted">{detail.description || "Secret-free connector registration, bindings, and observed readiness."}</p>
      <label className="detail-mobile-section"><span>Connector section</span>
        <select value={section} onChange={(event) => {
          const params = new URLSearchParams();
          if (project && environment) { params.set("project", project); params.set("environment", environment); }
          params.set("section", event.target.value);
          navigate(`/connectors/${encodeURIComponent(id)}?${params.toString()}`);
        }}>{sections.map((item) => <option key={item} value={item}>{item}</option>)}</select>
      </label>
      <nav className="tabs detail-desktop-tabs" aria-label="Connector detail sections">
        {sections.map((item) => {
          const params = new URLSearchParams();
          if (project && environment) { params.set("project", project); params.set("environment", environment); }
          params.set("section", item);
          return <a key={item} aria-current={section === item ? "page" : undefined} className={section === item ? "tab active" : "tab"}
            href={`/connectors/${encodeURIComponent(id)}?${params.toString()}`}
            onClick={(event) => { event.preventDefault(); navigate(`/connectors/${encodeURIComponent(id)}?${params.toString()}`); }}>{item}</a>;
        })}
      </nav>
      {section === "Overview" ? <RecordWeave node={{ kind: "system", id }} navigate={navigate} /> : null}
      {readiness.source === "unavailable" && <p className="detail-boundary-note">The Hub has no live or persisted health observation for this connector, so readiness stays unknown.</p>}
      {section === "Bindings" && bindingCards.length === 0
        ? <div className="empty-line"><span aria-hidden="true">○</span><span>No project environments are bound to this connector.</span></div>
        : section === "Related tools" && toolCards.length === 0
          ? <div className="empty-line"><span aria-hidden="true">○</span><span>No registered tools reference this connector.</span></div>
          : <DetailCards label={section} cards={currentCards} />}
    </section>
  </div>;
}
