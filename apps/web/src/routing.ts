import { useCallback, useEffect, useState } from "react";
import { flushSync } from "react-dom";
import type { ResourceKind } from "./contracts";

const resourceRoutes: Record<string, ResourceKind> = { "/projects": "projects", "/servers": "servers", "/tools": "tools", "/connectors": "connectors", "/clients": "clients", "/policies": "policies", "/audit": "audit" };

let currentPath = typeof window === "undefined" ? "/" : window.location.pathname + window.location.search;

export function usePath() {
  const [path, setPath] = useState(window.location.pathname + window.location.search);
  useEffect(() => { const onPopState = () => { currentPath = window.location.pathname + window.location.search; setPath(currentPath); }; window.addEventListener("popstate", onPopState); return () => window.removeEventListener("popstate", onPopState); }, []);
  const navigate = useCallback((next: string, options?: { replace?: boolean }) => {
    if (options?.replace) window.history.replaceState({}, "", next);
    else window.history.pushState({}, "", next);
    const pageChanges = basePath(next) !== basePath(currentPath);
    currentPath = next;
    const render = () => {
      flushSync(() => setPath(next));
      if (pageChanges) {
        window.scrollTo({ top: 0, behavior: "instant" });
        document.getElementById("main-content")?.focus({ preventScroll: true });
      }
    };
    const doc = document as Document & { startViewTransition?: (update: () => void) => unknown };
    if (!options?.replace && pageChanges && doc.startViewTransition && document.documentElement.dataset.motion === "on" && !window.matchMedia("(prefers-reduced-motion: reduce)").matches) {
      doc.startViewTransition(render);
      return;
    }
    if (pageChanges) render(); else setPath(next);
  }, []);
  return [path, navigate] as const;
}
export function basePath(path: string) { return (path.split("?")[0] ?? "").replace(/\/$/, "") || "/"; }
export function projectDetailId(path: string): string | null { return decodeDetailId(path, "projects"); }
export function connectorDetailId(path: string): string | null { return decodeDetailId(path, "connectors"); }
function decodeDetailId(path: string, collection: "projects" | "connectors"): string | null {
  const match = new RegExp(`^/${collection}/([^/]+)$`).exec(basePath(path));
  if (!match?.[1]) return null;
  try { return decodeURIComponent(match[1]); } catch { return null; }
}
export function resourceKind(path: string): ResourceKind | null { const base = basePath(path); if (projectDetailId(base)) return "projects"; if (connectorDetailId(base)) return null; return resourceRoutes[base] ?? null; }

/** Only list screens accept a project scope. Direct links own their explicit query. */
export function scopeForList(path: string): string | null {
  const page = basePath(path);
  if (!resourceRoutes[page] || page === "/projects") return null;
  const query = new URLSearchParams(path.split("?")[1]);
  const project = query.get("project");
  if (!project) return "";
  const result = new URLSearchParams({ project });
  const environment = query.get("environment");
  if (environment) result.set("environment", environment);
  return result.toString();
}
export function workspaceLink(href: string, scope: string) {
  return scope && !href.includes("?") && scopeForList(href) !== null ? href + "?" + scope : href;
}
