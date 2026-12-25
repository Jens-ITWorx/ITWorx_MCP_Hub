import { useEffect, useMemo, useRef, useState, type KeyboardEvent as ReactKeyboardEvent } from "react";
import type { ManagementApiClient, ResourceKind, ResourceRecord } from "../contracts";
import { ApiError, safeApiMessage } from "../api";
import { availableNavigation, navigation, type NavigationItem } from "../navigation";
import { workspaceLink } from "../routing";
import { SystemMark } from "./SystemMark";
import { Icon } from "./Icon";
import { Modal } from "./Modal";

type DestinationOption = {
  id: string;
  href: string;
  label: string;
  description: string;
  icon: NavigationItem["icon"];
  system?: string | null;
  source: "navigation" | "resource";
};
type DestinationGroup = { label: string; items: DestinationOption[] };
type SearchResults = Partial<Record<ResourceKind, ResourceRecord[]>>;
type SearchState = { query: string; status: "idle" | "loading" | "ready"; results: SearchResults; error: string | null };

const ENTITY_LABELS: Record<ResourceKind, string> = {
  projects: "Projects",
  servers: "MCP Servers",
  tools: "Catalog",
  connectors: "Connectors",
  clients: "Clients",
  policies: "Policies",
  audit: "Audit",
};
const SEARCH_KINDS: readonly ResourceKind[] = ["projects", "servers", "tools", "connectors", "clients", "policies", "audit"];
const EMPTY_SEARCH: SearchState = { query: "", status: "idle", results: {}, error: null };

function recordDestination(kind: ResourceKind, record: ResourceRecord): string {
  if (kind === "projects" || kind === "connectors") return `/${kind}/${encodeURIComponent(record.id)}`;
  if (kind === "tools") {
    const params = new URLSearchParams({ reopen: record.canonicalName ?? record.id });
    if (record.project) params.set("project", record.project);
    if (record.environment) params.set("environment", record.environment);
    return `/tools?${params.toString()}`;
  }
  if (kind === "clients") return record.onboardingStage ? `/clients?onboard=${encodeURIComponent(record.id)}` : `/clients?q=${encodeURIComponent(record.id)}`;
  const exactKey = kind === "servers" ? record.id : kind === "audit" ? record.traceId ?? record.name : record.name;
  return `/${kind}?q=${encodeURIComponent(exactKey)}`;
}

function searchFailure(errors: unknown[]): string | null {
  if (!errors.length) return null;
  const unauthorized = errors.find((error) => error instanceof ApiError && error.status === 401);
  if (unauthorized) return safeApiMessage(unauthorized);
  if (errors.some((error) => error instanceof ApiError && error.status === 403)) {
    return "Some results are unavailable to your role, so this search is incomplete.";
  }
  return errors.length === 1
    ? "One resource type could not be searched. Results may be incomplete."
    : "Some resource types could not be searched. Results may be incomplete.";
}

export function CommandMenu({
  open,
  scope = "",
  api,
  canReadAudit,
  navigate,
  onClose,
}: {
  open: boolean;
  scope?: string;
  api: ManagementApiClient;
  canReadAudit: boolean;
  navigate: (next: string) => void;
  onClose: () => void;
}) {
  const [query, setQuery] = useState("");
  const [activeId, setActiveId] = useState<string | null>(null);
  const [recentHrefs, setRecentHrefs] = useState<string[]>([]);
  const [search, setSearch] = useState<SearchState>(EMPTY_SEARCH);
  const inputRef = useRef<HTMLInputElement>(null);
  const normalizedQuery = query.trim().toLowerCase();
  const allowedNavigation = useMemo(() => availableNavigation(canReadAudit), [canReadAudit]);
  const iconForKind = (kind: ResourceKind) => allowedNavigation.find((item) => item.href === `/${kind}`)?.icon ?? "overview";

  useEffect(() => {
    if (!open) return;
    setQuery("");
    setActiveId(null);
    const focusTimer = window.setTimeout(() => inputRef.current?.focus(), 0);
    return () => window.clearTimeout(focusTimer);
  }, [open]);

  useEffect(() => {
    if (!open) return;
    const term = query.trim().toLowerCase();
    if (term.length < 2) {
      setSearch({ query: term, status: "idle", results: {}, error: null });
      return;
    }

    const controller = new AbortController();
    const { signal } = controller;
    setSearch({ query: term, status: "loading", results: {}, error: null });
    const queue = SEARCH_KINDS.filter(kind => kind !== "audit" || canReadAudit);
    const timer = window.setTimeout(() => {
      const errors: unknown[] = [];
      const results: SearchResults = {};
      let remaining = queue.length;
      // Fetch progressively. Group order is fixed and keyboard selection follows the record ID.
      const next = async () => {
        while (!signal.aborted) {
          const kind = queue.shift();
          if (!kind) return;
          try {
            const page = await api.resource(kind, { filter: term, limit: 6 }, signal);
            results[kind] = page.rows.slice(0, 6);
          } catch (error) {
            errors.push(error);
          }
          if (signal.aborted) return;
          remaining--;
          setSearch({ query: term, status: remaining ? "loading" : "ready", results: { ...results }, error: searchFailure(errors) });
        }
      };
      for (let worker = 0; worker < 3; worker++) void next();
    }, 250);

    return () => {
      controller.abort();
      window.clearTimeout(timer);
    };
  }, [api, canReadAudit, open, query]);

  const navigationGroups = useMemo(() => navigation.flatMap((group) => {
    const items = group.items
      .filter((item) => allowedNavigation.some((allowed) => allowed.href === item.href))
      .filter((item) => !normalizedQuery || `${item.label} ${item.description}`.toLowerCase().includes(normalizedQuery))
      .map((item) => ({ id: `nav:${item.href}`, href: item.href, label: item.label, description: item.description, icon: item.icon, source: "navigation" as const }));
    return items.length ? [{ label: group.label, items }] : [];
  }), [allowedNavigation, normalizedQuery]);

  const groups = useMemo<DestinationGroup[]>(() => {
    const result: DestinationGroup[] = [];
    if (!normalizedQuery) {
      const recent = recentHrefs.flatMap((href) => {
        const item = allowedNavigation.find((candidate) => candidate.href === href);
        return item ? [{ id: `recent:${href}`, href, label: item.label, description: item.description, icon: item.icon, source: "navigation" as const }] : [];
      });
      if (recent.length) result.push({ label: "Recent destinations", items: recent });
    }
    result.push(...navigationGroups);

    const hasCurrentSearch = search.query === normalizedQuery;
    if (normalizedQuery.length >= 2 && hasCurrentSearch) {
      for (const kind of SEARCH_KINDS) {
        if (kind === "audit" && !canReadAudit) continue;
        const rows = search.results[kind] ?? [];
        if (!rows.length) continue;
        result.push({
          label: ENTITY_LABELS[kind],
          items: rows.map((record) => ({
            id: `resource:${kind}:${record.id}`,
            href: recordDestination(kind, record),
            label: record.name,
            description: [record.project, record.summary].filter(Boolean).join(", ") || ENTITY_LABELS[kind],
            icon: iconForKind(kind),
            system: kind === "tools" || kind === "connectors" ? record.connectorType : null,
            source: "resource" as const,
          })),
        });
      }
    }
    return result;
  }, [allowedNavigation, canReadAudit, iconForKind, navigationGroups, normalizedQuery, recentHrefs, search]);

  const options = useMemo(() => groups.flatMap((group) => group.items), [groups]);
  const activeIndex = options.findIndex(option => option.id === activeId);
  const activeOptionId = activeIndex >= 0 && activeIndex < options.length ? `quick-jump-option-${activeIndex}` : undefined;

  useEffect(() => {
    if (!activeOptionId) return;
    document.getElementById(activeOptionId)?.scrollIntoView?.({ block: "nearest" });
  }, [activeOptionId]);

  const select = (option: DestinationOption) => {
    if (option.source === "navigation") {
      setRecentHrefs((current) => [option.href, ...current.filter((href) => href !== option.href)].slice(0, 4));
    }
    onClose();
    navigate(option.source === "navigation" ? workspaceLink(option.href, scope) : option.href);
  };

  const onInputKeyDown = (event: ReactKeyboardEvent<HTMLInputElement>) => {
    if (event.key === "ArrowDown") {
      if (!options.length) return;
      event.preventDefault();
      setActiveId(options[(activeIndex + 1) % options.length]?.id ?? null);
    } else if (event.key === "ArrowUp") {
      if (!options.length) return;
      event.preventDefault();
      setActiveId(options[activeIndex <= 0 ? options.length - 1 : activeIndex - 1]?.id ?? null);
    } else if (event.key === "Enter" && activeIndex >= 0 && options[activeIndex]) {
      event.preventDefault();
      select(options[activeIndex]);
    }
  };

  const currentSearch = search.query === normalizedQuery ? search : null;
  const searching = normalizedQuery.length >= 2 && (!currentSearch || currentSearch.status === "loading");
  const error = currentSearch?.status === "ready" ? currentSearch.error : null;
  const empty = !searching && !error && options.length === 0;

  return (
    <Modal open={open} title="Quick jump" onClose={onClose} className="command-modal">
      <label className="command-search">
        <span className="sr-only">Find a workspace or resource</span>
        <Icon name="search" size={17} />
        <input
          ref={inputRef}
          role="combobox"
          aria-autocomplete="list"
          aria-haspopup="listbox"
          aria-expanded="true"
          aria-controls="command-results"
          aria-activedescendant={activeOptionId}
          value={query}
          onKeyDown={onInputKeyDown}
          onChange={(event) => { setQuery(event.target.value); setActiveId(null); }}
          placeholder="Find projects, connectors, clients…"
          autoComplete="off"
        />
        <kbd>Esc</kbd>
      </label>
      <div className="command-results" id="command-results" role="listbox" aria-label="Quick jump destinations" aria-live="polite">
        {groups.map((group) => <section className="command-group" role="group" aria-label={group.label} key={group.label}>
          <h3>{group.label}</h3>
          {group.items.map((item) => {
            const index = options.findIndex((option) => option.id === item.id);
            return <button
              type="button"
              role="option"
              tabIndex={-1}
              id={`quick-jump-option-${index}`}
              aria-selected={activeIndex === index}
              className={activeIndex === index ? "command-result command-result-active" : "command-result"}
              key={item.id}
              onMouseMove={() => setActiveId(item.id)}
              onClick={() => select(item)}
            >
              <span className="command-result-icon">{item.system ? <SystemMark type={item.system} /> : <Icon name={item.icon} />}</span>
              <span><strong>{item.label}</strong><small>{item.description}</small></span>
              <Icon name="arrow" size={16} />
            </button>;
          })}
        </section>)}
        {searching ? <div className="command-empty" role="status"><strong>Searching platform records…</strong><span>Checking destinations available to your role.</span></div> : null}
        {error ? <div className="command-search-error" role="alert">{error}</div> : null}
        {normalizedQuery.length === 1 ? <div className="command-empty"><strong>Keep typing to search resources</strong><span>Enter at least two characters to search platform records.</span></div> : null}
        {empty ? <div className="command-empty"><strong>No destinations found</strong><span>Try a broader name or capability.</span></div> : null}
      </div>
      <p className="command-hint">Use ↑ and ↓ to move, Enter to open, and Esc to close. Destinations follow your current role.</p>
    </Modal>
  );
}
