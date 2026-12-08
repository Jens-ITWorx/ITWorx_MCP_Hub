import { useCallback, useEffect, useRef, useState } from "react";
import { safeApiMessage } from "./api";

export type RefreshStatus = "current" | "refreshing" | "stale" | "disconnected" | "paused";
export const refreshLabel: Record<RefreshStatus, string> = { current: "Current · auto refresh", refreshing: "Refreshing…", stale: "Stale · refresh needed", disconnected: "Disconnected · retry available", paused: "Auto refresh paused" };

/** Read-only refresh: no overlapping calls, hidden-tab suspension, bounded backoff. */
export function useStatusRefresh<T>(initial: T | null, read: () => Promise<T>, stale: (value: T) => boolean) {
  const [value, setValue] = useState(initial);
  const [status, setStatus] = useState<RefreshStatus>(initial ? (stale(initial) ? "stale" : "current") : "refreshing");
  const [error, setError] = useState("");
  const active = useRef(false);
  const pending = useRef(false);
  const failures = useRef(0);
  const readRef = useRef(read);
  const staleRef = useRef(stale);
  const timer = useRef<number | undefined>(undefined);
  useEffect(() => { readRef.current = read; staleRef.current = stale; }, [read, stale]);
  const refresh = useCallback(async () => {
    if (pending.current || !active.current) return;
    if (document.hidden) { setStatus("paused"); return; }
    pending.current = true;
    window.clearTimeout(timer.current);
    setStatus("refreshing");
    try {
      const next = await readRef.current();
      if (active.current) { setValue(next); setError(""); setStatus(staleRef.current(next) ? "stale" : "current"); failures.current = 0; }
    } catch (caught) {
      if (active.current) { failures.current += 1; setError(safeApiMessage(caught)); setStatus("disconnected"); }
    } finally {
      pending.current = false;
      if (active.current && !document.hidden) timer.current = window.setTimeout(() => { void refresh(); }, Math.min(120_000, 30_000 * 2 ** Math.min(failures.current, 2)));
    }
  }, []);
  useEffect(() => {
    active.current = true;
    if (document.hidden) setStatus("paused");
    else if (initial) timer.current = window.setTimeout(() => { void refresh(); }, 30_000);
    else void refresh();
    const visibility = () => {
      window.clearTimeout(timer.current);
      if (document.hidden) setStatus("paused");
      else void refresh();
    };
    document.addEventListener("visibilitychange", visibility);
    return () => { active.current = false; window.clearTimeout(timer.current); document.removeEventListener("visibilitychange", visibility); };
  }, [refresh]);
  useEffect(() => {
    if (!value) return;
    const freshness = window.setInterval(() => { if (!document.hidden && staleRef.current(value)) setStatus((current) => current === "current" ? "stale" : current); }, 10_000);
    return () => window.clearInterval(freshness);
  }, [value]);
  return { value, status, error, refresh };
}
