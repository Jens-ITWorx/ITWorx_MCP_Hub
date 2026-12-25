import { createContext, useCallback, useContext, useEffect, useMemo, useRef, useState, type ReactNode } from "react";
import type { DashboardSnapshot, OperationsCheck } from "./contracts";
import { isSnapshotStale } from "./contracts";
import { deriveSignals, readingChanges, type SystemSignals } from "./signals";
import { onClockTick } from "./clock";

/**
 * The single source of truth for "what is the request path doing now".
 * Pages publish what they read (a refreshed snapshot, a live check), and every
 * consumer -- status strip, overview, ambient posture -- derives from here.
 */
/** What a new snapshot or live check changed, for feedback and pulses. */
export interface SignalChange { id: number; kind: "snapshot" | "live-check"; routes: string[]; message: string; details: string[]; observedAt: string; }

interface SignalStore {
  snapshot: DashboardSnapshot | null;
  check: OperationsCheck | null;
  signals: SystemSignals | null;
  change: SignalChange | null;
  history: SignalChange[];
  publishSnapshot: (snapshot: DashboardSnapshot) => void;
  publishCheck: (check: OperationsCheck) => void;
  /** The user asked for fresh data: report the result even if nothing changed. */
  expectFeedback: () => void;
}

const SignalContext = createContext<SignalStore | null>(null);

export function SignalProvider({ snapshot: initial, children }: { snapshot: DashboardSnapshot | null; children: ReactNode }) {
  const [snapshot, setSnapshot] = useState<DashboardSnapshot | null>(initial);
  const [check, setCheck] = useState<OperationsCheck | null>(null);
  const [now, setNow] = useState(() => Date.now());
  // A session reload hands in a new snapshot (or none after sign-out).
  useEffect(() => {
    if (!initial) { setSnapshot(null); setCheck(null); return; }
    setSnapshot(current => current && Date.parse(current.generatedAt) > Date.parse(initial.generatedAt) ? current : initial);
  }, [initial]);
  // Staleness is a function of time, so re-evaluate it while nothing arrives.
  useEffect(() => onClockTick(setNow), []);
  const publishSnapshot = useCallback((next: DashboardSnapshot) => {
    setSnapshot((current) => (current && Date.parse(current.generatedAt) > Date.parse(next.generatedAt) ? current : next));
  }, []);
  const publishCheck = useCallback((next: OperationsCheck) => setCheck(next), []);
  const signals = useMemo(() => (snapshot ? deriveSignals(snapshot, isSnapshotStale(snapshot, now), check) : null), [snapshot, check, now]);
  useEffect(() => {
    const root = document.documentElement;
    if (signals) root.dataset.posture = signals.posture;
    else delete root.dataset.posture;
  }, [signals]);
  // A posture change sweeps the strip once, so the shift is noticed, not jarring.
  const lastPosture = useRef<string | null>(null);
  const posture = signals?.posture ?? null;
  useEffect(() => {
    const before = lastPosture.current;
    lastPosture.current = posture;
    if (!before || !posture || before === posture) return;
    const root = document.documentElement;
    root.classList.remove("posture-shift");
    void root.offsetWidth;
    root.classList.add("posture-shift");
    const timer = window.setTimeout(() => root.classList.remove("posture-shift"), 1600);
    return () => window.clearTimeout(timer);
  }, [posture]);

  // Compare each new reading with the last one. Time passing (staleness) is
  // not a reading, so only a new snapshot or check produces a change.
  const [history, setHistory] = useState<SignalChange[]>([]);
  const [change, setChange] = useState<SignalChange | null>(null);
  const previous = useRef<{ snapshot: DashboardSnapshot; check: OperationsCheck | null; signals: SystemSignals } | null>(null);
  const wantsFeedback = useRef(false);
  const expectFeedback = useCallback(() => { wantsFeedback.current = true; }, []);
  useEffect(() => {
    if (!signals || !snapshot) {
      previous.current = null;
      wantsFeedback.current = false;
      setChange(null);
      setHistory([]);
      return;
    }
    const before = previous.current;
    if (before?.snapshot === snapshot && before.check === check) return;
    previous.current = { snapshot, check, signals };
    if (!before) return;
    const kind = before.check !== check ? "live-check" : "snapshot";
    const { routes, messages } = readingChanges(before.snapshot, snapshot, before.signals, signals);
    if (!messages.length && !wantsFeedback.current && kind === "snapshot") return;
    wantsFeedback.current = false;
    const label = kind === "live-check" ? "Live check complete" : "Snapshot updated";
    const summary = messages.slice(0, 3).join(" · ") || "No status changes";
    const update: SignalChange = {
      id: Date.now(), kind, routes, details: messages,
      observedAt: kind === "live-check" && check ? check.generatedAt : snapshot.generatedAt,
      message: `${label} · ${summary}${messages.length > 3 ? ` · +${messages.length - 3} more` : ""}`,
    };
    setChange(update);
    if (messages.length) setHistory(entries => [update, ...entries].slice(0, 12));
  }, [signals, snapshot, check]);

  const value = useMemo(() => ({ snapshot, check, signals, change, history, publishSnapshot, publishCheck, expectFeedback }), [snapshot, check, signals, change, history, publishSnapshot, publishCheck, expectFeedback]);
  return <SignalContext.Provider value={value}>{children}</SignalContext.Provider>;
}

const detached: SignalStore = { snapshot: null, check: null, signals: null, change: null, history: [], publishSnapshot: () => undefined, publishCheck: () => undefined, expectFeedback: () => undefined };
/** Outside a provider (isolated component tests) publishing is a no-op. */
export function useSignals(): SignalStore {
  return useContext(SignalContext) ?? detached;
}
