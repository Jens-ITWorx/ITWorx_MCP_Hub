import { Suspense, createContext, lazy, useContext, useEffect, useMemo, useRef, useState, type ReactNode } from "react";
import type { ClientOnboardingResult, DashboardSnapshot, ManagementApiClient, ManagementRole, SessionStatus } from "./contracts";
import { routeTitle } from "./contracts";
import { ApiError, createApiClient, onUnauthorized, safeApiMessage } from "./api";
import { RbacProvider } from "./rbac-context";
import { can } from "./rbac";
import { basePath, connectorDetailId, projectDetailId, resourceKind, scopeForList, usePath, workspaceLink } from "./routing";
import { clearProjectCache } from "./hooks";
import { Brand } from "./components/Brand";
import { Breadcrumbs } from "./components/Breadcrumbs";
import { CommandMenu } from "./components/CommandMenu";
import { ErrorPanel } from "./components/ErrorPanel";
import { Icon } from "./components/Icon";
import { LoadingPanel } from "./components/LoadingPanel";
import { SessionMenu } from "./components/SessionMenu";
import { navigation } from "./navigation";
import { AuthGateway } from "./pages/AuthGateway";
import { Dashboard } from "./pages/Dashboard";
import { ForbiddenPanel } from "./pages/ForbiddenPanel";

// The overview ships in the first bundle; other pages load when first opened.
const loadOperations = () => import("./pages/Operations");
const loadProjectDetail = () => import("./pages/ProjectDetail");
const loadResourcePage = () => import("./pages/ResourcePage");
const loadSettingsPage = () => import("./pages/SettingsPage");
const loadConnectorDetail = () => import("./pages/ConnectorDetail");
const Operations = lazy(() => loadOperations().then((module) => ({ default: module.Operations })));
const ProjectDetail = lazy(() => loadProjectDetail().then((module) => ({ default: module.ProjectDetail })));
const ResourcePage = lazy(() => loadResourcePage().then((module) => ({ default: module.ResourcePage })));
const SettingsPage = lazy(() => loadSettingsPage().then((module) => ({ default: module.SettingsPage })));
const ConnectorDetail = lazy(() => loadConnectorDetail().then((module) => ({ default: module.ConnectorDetail })));
// Start the current page's chunk at once, in parallel with the session check.
if (typeof window !== "undefined") {
  const first = window.location.pathname;
  const loader = first === "/operations" ? loadOperations : first === "/settings" ? loadSettingsPage : first.startsWith("/projects/") ? loadProjectDetail : first.startsWith("/connectors/") ? loadConnectorDetail : first !== "/" ? loadResourcePage : null;
  if (loader) void loader().catch(() => undefined);
}
/** After sign-in, fetch the other pages while the console is idle. */
function prefetchPages() {
  const run = () => { void Promise.all([loadResourcePage(), loadOperations(), loadProjectDetail(), loadConnectorDetail(), loadSettingsPage()]).catch(() => undefined); };
  const idle = (window as Window & { requestIdleCallback?: (callback: () => void, options?: { timeout: number }) => number }).requestIdleCallback;
  if (idle) idle(run, { timeout: 2500 }); else window.setTimeout(run, 1200);
}
import { focusableElements, isolateOutside, lockBodyScroll, trapTab } from "./components/modal-focus";
import { InspectorProvider, InspectorSlot, useInspector } from "./components/Inspector";
import { SignalProvider, useSignals } from "./signal-store";
import { postureSummary } from "./signals";
import { useEcosystem } from "./use-ecosystem";
import { formatBrusselsClock } from "./format";
import { useDisplayPreferences } from "./display";
import { ShortcutHelp, isTypingTarget, pageShortcuts } from "./components/ShortcutHelp";
import { ChangeNotice } from "./components/ChangeNotice";

/** Below this width an open inspector borrows room from the rail. */
const INSPECTOR_ROOM = "(max-width: 1480px)";

function useMedia(query: string): boolean {
  const [matches, setMatches] = useState(() => window.matchMedia(query).matches);
  useEffect(() => {
    const media = window.matchMedia(query);
    const update = () => setMatches(media.matches);
    media.addEventListener("change", update);
    return () => media.removeEventListener("change", update);
  }, [query]);
  return matches;
}

/** The rail's effective state, including the automatic collapse for the inspector. */
const RailContext = createContext<{ collapsed: boolean; toggle: () => void }>({ collapsed: false, toggle: () => undefined });

function ShellFrame({ authenticated, railCollapsed, onToggleRail, children }: { authenticated: boolean; railCollapsed: boolean; onToggleRail: () => void; children: ReactNode }) {
  const { entry } = useInspector();
  const tight = useMedia(INSPECTOR_ROOM);
  const open = authenticated && entry !== null;
  // An explicit "expand" wins over the automatic collapse until the inspector closes.
  const [expandAnyway, setExpandAnyway] = useState(false);
  useEffect(() => { if (!open) setExpandAnyway(false); }, [open]);
  const auto = open && tight && !expandAnyway;
  const collapsed = authenticated && (railCollapsed || auto);
  const rail = useMemo(() => ({ collapsed, toggle: () => (auto && !railCollapsed ? setExpandAnyway(true) : onToggleRail()) }), [collapsed, auto, railCollapsed, onToggleRail]);
  const className = !authenticated ? "preauth-shell" : `app-shell${collapsed ? " rail-collapsed" : ""}${open ? " inspector-open" : ""}`;
  return <RailContext.Provider value={rail}><div className={className}>{children}{authenticated ? <InspectorSlot /> : null}</div></RailContext.Provider>;
}

function RailToggle() {
  const { collapsed, toggle } = useContext(RailContext);
  return <button type="button" className="rail-toggle" aria-pressed={collapsed} onClick={toggle}><Icon name="chevron" size={15} /><span>{collapsed ? "Expand navigation" : "Collapse navigation"}</span></button>;
}

/** The status strip's verdict on the request path, from the shared signals. */
function PostureIndicator({ navigate }: { navigate: (next: string) => void }) {
  const { signals, snapshot } = useSignals();
  if (!signals || !snapshot) return <span className="posture posture-stale" role="status"><span className="live-dot" aria-hidden="true" /><strong>Status unknown</strong><small>No snapshot</small></span>;
  const { tally, posture } = signals;
  const summary = `${tally.healthy} of ${tally.total} routes healthy${tally.unobserved ? `, ${tally.unobserved} not observed` : ""}${tally.down ? `, ${tally.down} unavailable` : ""}`;
  return <a className={`posture posture-${posture}`} href="/" title={summary} onClick={(event) => { if (event.button !== 0 || event.metaKey || event.ctrlKey) return; event.preventDefault(); navigate("/"); }}>
    <span className="live-dot" aria-hidden="true" />
    <strong>{postureSummary(signals)}</strong>
    <small>Synced {formatBrusselsClock(signals.checkedAt && Date.parse(signals.checkedAt) > Date.parse(snapshot.generatedAt) ? signals.checkedAt : snapshot.generatedAt)}</small>
    <span className="sr-only">{summary}</span>
  </a>;
}

/** Where you are. Records show their name, so the trail reads like the map. */
function TopbarTitle({ path, title, navigate }: { path: string; title: string; navigate: (next: string) => void }) {
  const ecosystem = useEcosystem();
  const project = projectDetailId(path);
  const connector = connectorDetailId(path);
  const current = project !== null ? ecosystem?.projects.find((item) => item.slug === project)?.name : connector !== null ? ecosystem?.systems.find((item) => item.id === connector)?.route.name : undefined;
  if (basePath(path) === "/") return <div className="topbar-title topbar-trail"><h1>{title}</h1></div>;
  // A list names itself in its own title; only a record needs the way back.
  return <div className="topbar-title topbar-trail"><h1>{title}</h1>{project !== null || connector !== null ? <Breadcrumbs path={path} navigate={navigate} current={current} /> : null}</div>;
}

export function App({ api: apiProp }: { api?: ManagementApiClient }) {
  const [api] = useState<ManagementApiClient>(() => apiProp ?? createApiClient());
  const [path, navigate] = usePath();
  const [rememberedScope, setRememberedScope] = useState("");
  const listScope = scopeForList(path);
  const scope = listScope ?? rememberedScope;
  const [session, setSession] = useState<SessionStatus>("checking");
  const [snapshot, setSnapshot] = useState<DashboardSnapshot | null>(null);
  const [loadState, setLoadState] = useState<"idle" | "loading" | "error">("loading");
  const [error, setError] = useState("The control API is unavailable.");
  const [forbidden, setForbidden] = useState(false);
  const [roles, setRoles] = useState<ManagementRole[]>([]);
  const [subject, setSubject] = useState<string | null>(null);
  const [navOpen, setNavOpen] = useState(false);
  const [commandOpen, setCommandOpen] = useState(false);
  const [createdClient, setCreatedClient] = useState<ClientOnboardingResult["client"] | null>(null);
  const display = useDisplayPreferences();
  const [helpOpen, setHelpOpen] = useState(false);
  const canReadAuditRef = useRef(false);
  const identitySubject = useRef<string | null>(null);
  const sessionRef = useRef<SessionStatus>(session);
  sessionRef.current = session;
  identitySubject.current = session === "authenticated" ? subject : null;
  const navTriggerRef = useRef<HTMLButtonElement>(null);
  const navCloseRef = useRef<HTMLButtonElement>(null);
  const navSidebarRef = useRef<HTMLElement>(null);
  const navBackdropRef = useRef<HTMLButtonElement>(null);
  const [compactNavigation, setCompactNavigation] = useState(() => window.matchMedia("(max-width: 840px)").matches);
  const title = useMemo(() => connectorDetailId(path) ? "Connector detail" : routeTitle(basePath(path)), [path]);

  useEffect(() => {
    if (session === "authenticated" && listScope !== null) setRememberedScope(listScope);
  }, [listScope, session]);
  const generation = useRef(0);
  const clearIdentity = () => {
    generation.current++;
    clearProjectCache(api);
    setRememberedScope("");
    setRoles([]);
    setSnapshot(null);
    setSubject(null);
    setCreatedClient(null);
  };

  const closeNavigation = () => setNavOpen(false);

  const load = async () => {
    const attempt = ++generation.current;
    clearProjectCache(api);
    setSession("checking");
    setLoadState("loading");
    setForbidden(false);
    let current;
    try {
      current = await api.session();
    } catch (caught) {
      if (caught instanceof ApiError && caught.status === 401) {
        clearIdentity();
        setSession("unauthenticated");
        setLoadState("idle");
        return;
      }
      clearIdentity();
      setSession("unauthenticated");
      setError(safeApiMessage(caught));
      setLoadState("error");
      return;
    }
    if (!current.authenticated) {
      clearIdentity();
      setSession("unauthenticated");
      setLoadState("idle");
      return;
    }
    setSession("authenticated");
    setRoles(current.session?.roles ?? []);
    setSubject(current.session?.subject ?? null);
    try {
      const next = await api.dashboard();
      if (attempt !== generation.current) return;
      setSnapshot(next);
      setLoadState("idle");
    } catch (caught) {
      if (attempt !== generation.current) return;
      if (caught instanceof ApiError && caught.status === 401) {
        clearIdentity();
        setSession("expired");
        setError(caught.message);
      } else {
        setForbidden(caught instanceof ApiError && caught.status === 403);
        setError(safeApiMessage(caught));
      }
      setLoadState("error");
    }
  };

  useEffect(() => { void load(); }, []);
  // Any 401 from the API client while signed in means the server-side session
  // is gone: switch the whole shell to the expired state (with its
  // re-authenticate link) instead of leaving a page-level dead-end Retry.
  useEffect(() => onUnauthorized(() => {
    if (sessionRef.current !== "authenticated") return;
    sessionRef.current = "expired";
    clearIdentity();
    setForbidden(false);
    setCommandOpen(false);
    setSession("expired");
    setError("Your management session has expired.");
    setLoadState("error");
  }), []);
  useEffect(() => {
    const detailName = projectDetailId(path) ?? connectorDetailId(path);
    const page = session === "unauthenticated" ? "Sign in" : session === "expired" ? "Session expired" : detailName ? `${detailName} · ${title}` : title;
    document.title = `${page} · ITWorx MCP Hub`;
  }, [path, session, title]);
  useEffect(() => { setNavOpen(false); }, [path]);
  useEffect(() => {
    const media = window.matchMedia("(max-width: 840px)");
    const update = () => {
      setCompactNavigation(media.matches);
      if (!media.matches) setNavOpen(false);
    };
    media.addEventListener("change", update);
    return () => media.removeEventListener("change", update);
  }, []);
  useEffect(() => {
    const sidebar = navSidebarRef.current;
    if (!navOpen || !compactNavigation || !sidebar) return;
    const previouslyFocused = document.activeElement instanceof HTMLElement ? document.activeElement : null;
    const backdrop = navBackdropRef.current;
    const restoreIsolation = isolateOutside(sidebar, backdrop ? [backdrop] : []);
    const restoreScroll = lockBodyScroll();
    const focusables = () => focusableElements(sidebar);
    const onFocusIn = (event: FocusEvent) => {
      if (event.target instanceof Node && sidebar.contains(event.target)) return;
      (focusables()[0] ?? sidebar).focus();
    };
    const onKeyDown = (event: KeyboardEvent) => {
      if (event.key === "Escape") {
        event.preventDefault();
        setNavOpen(false);
      } else {
        trapTab(event, sidebar);
      }
    };
    navCloseRef.current?.focus();
    document.addEventListener("focusin", onFocusIn, true);
    document.addEventListener("keydown", onKeyDown);
    return () => {
      document.removeEventListener("focusin", onFocusIn, true);
      document.removeEventListener("keydown", onKeyDown);
      restoreIsolation();
      restoreScroll();
      if (previouslyFocused?.isConnected) previouslyFocused.focus();
    };
  }, [navOpen, compactNavigation]);
  useEffect(() => {
    if (session !== "authenticated") return;
    const onKeyDown = (event: KeyboardEvent) => {
      if ((event.ctrlKey || event.metaKey) && event.key.toLowerCase() === "k") {
        event.preventDefault();
        setCommandOpen((current) => {
          if (!current && document.querySelector('[role="dialog"]')) return current;
          return !current;
        });
      }
    };
    document.addEventListener("keydown", onKeyDown);
    return () => document.removeEventListener("keydown", onKeyDown);
  }, [session]);
  useEffect(() => { if (session === "authenticated") prefetchPages(); }, [session]);
  // Single-key shortcuts: never while typing, never over an open dialog.
  const pendingGo = useRef(0);
  useEffect(() => {
    if (session !== "authenticated") return;
    const onKeyDown = (event: KeyboardEvent) => {
      if (event.ctrlKey || event.metaKey || event.altKey || event.defaultPrevented || isTypingTarget(event.target)) return;
      if (document.querySelector('[role="dialog"][aria-modal="true"]')) return;
      const key = event.key.toLowerCase();
      if (Date.now() - pendingGo.current < 1200) {
        pendingGo.current = 0;
        // The second key of a "g" sequence belongs to the sequence alone.
        event.stopPropagation();
        event.preventDefault();
        const target = pageShortcuts.find((item) => item.key === key && (!item.auditOnly || canReadAuditRef.current));
        if (target) navigate(workspaceLink(target.href, scope));
        return;
      }
      if (key === "g") { pendingGo.current = Date.now(); return; }
      if (event.key === "?") { event.preventDefault(); setHelpOpen(true); return; }
      if (key === "m") { display.toggleMotion(); return; }
      if (key === "h") { display.toggleContrast(); return; }
      if (event.key === "/") {
        const search = document.querySelector<HTMLInputElement>("main .filter-field input");
        event.preventDefault();
        if (search) search.focus(); else setCommandOpen(true);
      }
    };
    document.addEventListener("keydown", onKeyDown, true);
    return () => document.removeEventListener("keydown", onKeyDown, true);
  }, [session, navigate, display, scope]);

  const kind = resourceKind(path);
  const detail = basePath(path).startsWith("/projects/");
  const connectorId = connectorDetailId(path);
  const scopeParams = new URLSearchParams(path.split("?")[1] ?? "");
  const scopeKey = `${scopeParams.get("project") ?? ""}:${scopeParams.get("environment") ?? ""}`;
  const canReadAudit = can(roles, "audit.read");
  canReadAuditRef.current = canReadAudit;
  const active = (href: string) => basePath(path) === href || (href !== "/" && basePath(path).startsWith(`${href}/`));
  const authenticated = session === "authenticated";

  // A dashboard outage cannot make independent, authorized lists unavailable.
  const requiresSnapshot = !authenticated || basePath(path) === "/";
  const content = session === "checking" || (requiresSnapshot && loadState === "loading")
    ? <LoadingPanel variant={basePath(path) === "/" && session !== "checking" ? "overview" : "panel"} />
    : session === "unauthenticated" && loadState === "idle"
      ? <AuthGateway />
      : requiresSnapshot && loadState === "error"
        ? <ErrorPanel message={error} expired={session === "expired"} forbidden={forbidden} subject={subject} roles={roles} retry={() => void load()} />
        : detail
          ? <ProjectDetail key={basePath(path)} path={path} navigate={navigate} api={api} />
          : connectorId
            ? <ConnectorDetail key={`${connectorId}:${scopeKey}`} path={path} navigate={navigate} api={api} />
            : kind
              ? <ResourcePage key={`${kind}:${scopeKey}`} path={path} kind={kind} api={api} navigate={navigate} onClientCreated={(client) => { if (subject !== null && identitySubject.current === subject) setCreatedClient(client); }} />
              : snapshot && basePath(path) === "/"
                ? <Dashboard snapshot={snapshot} api={api} reload={() => void load()} navigate={navigate} path={path} />
                : basePath(path) === "/operations"
                  ? <Operations path={path} navigate={navigate} snapshot={snapshot} api={api} />
                  : basePath(path) === "/settings"
                    ? <SettingsPage display={display} path={path} navigate={navigate} subject={subject} roles={roles} />
                    : <ForbiddenPanel subject={subject} roles={roles} />;

  return (
    <RbacProvider roles={roles}>
    <SignalProvider key={subject ?? session} snapshot={snapshot}>
    <InspectorProvider resetKey={`${session}:${basePath(path)}`}>
      <a className="skip-link" href="#main-content">Skip to main content</a>
      <div className="ambient" aria-hidden="true" />
      <ShellFrame authenticated={authenticated} railCollapsed={display.rail === "collapsed"} onToggleRail={display.toggleRail}>
        {authenticated ? <>
          {navOpen ? <button ref={navBackdropRef} type="button" className="nav-backdrop" onClick={closeNavigation} aria-label="Dismiss navigation" aria-hidden="true" tabIndex={-1} /> : null}
          <aside
            ref={navSidebarRef}
            className={navOpen ? "sidebar sidebar-open" : "sidebar"}
            id="primary-navigation-panel"
            aria-label="Application navigation"
            role={compactNavigation && navOpen ? "dialog" : undefined}
            aria-modal={compactNavigation && navOpen ? true : undefined}
            aria-hidden={compactNavigation && !navOpen ? true : undefined}
            inert={compactNavigation && !navOpen}
          >
            <div className="sidebar-head">
              <a href="/" onClick={(event) => { event.preventDefault(); navigate("/"); }}><Brand /></a>
              <button ref={navCloseRef} type="button" className="nav-close" aria-label="Close navigation" onClick={closeNavigation}>×</button>
            </div>
            <nav aria-label="Primary navigation">
              {navigation.map((group) => {
                const items = group.items.filter((item) => !item.auditOnly || canReadAudit);
                return items.length ? <section className="nav-group" aria-label={group.label} key={group.label}>
                  {items.length > 1 ? <p>{group.label}</p> : null}
                  {items.map((item) => <a
                    aria-current={active(item.href) ? "page" : undefined}
                    className={active(item.href) ? "nav-link active" : "nav-link"}
                    href={workspaceLink(item.href, scope)}
                    key={item.href}
                    title={display.rail === "collapsed" ? item.label : undefined}
                    onClick={(event) => { if (event.ctrlKey || event.metaKey || event.shiftKey) return; event.preventDefault(); navigate(workspaceLink(item.href, scope)); }}
                  ><Icon name={item.icon} size={17} /><span>{item.label}</span></a>)}
                </section> : null;
              })}
            </nav>
            <div className="sidebar-foot">
              {snapshot?.health.hub === "healthy" && loadState !== "error" ? <span title="Policy boundary active"><span className="secure-dot" aria-hidden="true" />Policy boundary active</span> : null}
              {snapshot ? <small>Release {snapshot.version.application} · schema {snapshot.version.schema}</small> : null}
              <RailToggle />
            </div>
          </aside>
        </> : null}
        <main className="main-content" id="main-content" tabIndex={-1}>
          {authenticated ? <header className="topbar">
            <button ref={navTriggerRef} type="button" className="nav-trigger" aria-label="Open navigation" aria-expanded={navOpen} aria-controls="primary-navigation-panel" onClick={() => setNavOpen(true)}><span aria-hidden="true" /><span aria-hidden="true" /><span aria-hidden="true" /></button>
            <button className="command-trigger" type="button" onClick={() => setCommandOpen(true)} aria-label="Open quick jump">
              <Icon name="search" size={16} /><span>Search or jump to</span><kbd>Ctrl K</kbd>
            </button>
            <TopbarTitle path={path} title={title} navigate={navigate} />
            <div className="topbar-actions">
              <PostureIndicator navigate={navigate} />
              <button type="button" className="icon-toggle" aria-pressed={display.motion === "on"} aria-label="Motion" title={display.motion === "on" ? "Motion on: pause ambient animation" : "Motion off: resume ambient animation"} onClick={display.toggleMotion}><Icon name="motion" size={17} /></button>
              <button type="button" className="icon-toggle" aria-pressed={display.contrast === "high"} aria-label="High contrast" title={display.contrast === "high" ? "High contrast on" : "High contrast off"} onClick={display.toggleContrast}><Icon name="contrast" size={16} /></button>
              <SessionMenu subject={subject} roles={roles} />
            </div>
          </header> : null}
          {authenticated && createdClient ? <div className="notice notice-info client-created-notice" role="status"><span>Pending client {createdClient.name} created for {createdClient.project} / {createdClient.environment}.</span><a href={`/clients?onboard=${encodeURIComponent(createdClient.id)}`} onClick={(event) => { event.preventDefault(); navigate(`/clients?onboard=${encodeURIComponent(createdClient.id)}`); setCreatedClient(null); }}>Resume onboarding</a><button type="button" aria-label="Dismiss client creation notice" onClick={() => setCreatedClient(null)}>Dismiss</button></div> : null}
          <Suspense fallback={<LoadingPanel />}>{content}</Suspense>
        </main>
      </ShellFrame>
      {authenticated ? <ShortcutHelp open={helpOpen} onClose={() => setHelpOpen(false)} canReadAudit={canReadAudit} /> : null}
      {authenticated ? <ChangeNotice /> : null}
      {authenticated ? <CommandMenu scope={scope} open={commandOpen} api={api} canReadAudit={canReadAudit} navigate={navigate} onClose={() => setCommandOpen(false)} /> : null}
    </InspectorProvider>
    </SignalProvider>
    </RbacProvider>
  );
}
