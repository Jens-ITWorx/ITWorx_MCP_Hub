import { createContext, useCallback, useContext, useEffect, useMemo, useRef, useState, type ReactNode } from "react";
import { Icon } from "./Icon";

/**
 * The inspector is a fixed slot in the shell grid (right column). Pages hand
 * it content; the shell decides where it lives. Escape closes it unless a
 * dialog is open above it, and focus returns to whatever opened it.
 */
export interface InspectorEntry { key: string; eyebrow: string; title: string; /** The record's own mark, when it has one. */ mark?: ReactNode; body: ReactNode; }
interface InspectorApi { entry: InspectorEntry | null; open: (entry: InspectorEntry) => void; close: () => void; }

const InspectorContext = createContext<InspectorApi>({ entry: null, open: () => undefined, close: () => undefined });

export function InspectorProvider({ resetKey, children }: { resetKey: string; children: ReactNode }) {
  const [entry, setEntry] = useState<InspectorEntry | null>(null);
  const opener = useRef<HTMLElement | null>(null);
  const closing = useRef<Animation | null>(null);
  const openKey = useRef<string | null>(null);
  const open = useCallback((next: InspectorEntry) => {
    // Remember what opened an entry; a live refresh of the same entry keeps it.
    if (openKey.current !== next.key) {
      closing.current?.cancel();
      closing.current = null;
    }
    const active = document.activeElement;
    if (openKey.current !== next.key && active instanceof HTMLElement && !active.closest(".inspector")) opener.current = active;
    openKey.current = next.key;
    setEntry(next);
  }, []);
  const close = useCallback(() => {
    if (closing.current) return;
    const finish = () => {
      closing.current = null;
      openKey.current = null;
      setEntry(null);
      const target = opener.current;
      opener.current = null;
      if (target?.isConnected) window.requestAnimationFrame(() => target.focus());
    };
    const panel = document.querySelector<HTMLElement>(".inspector");
    if (!panel?.animate || document.documentElement.dataset.motion !== "on" || window.matchMedia("(prefers-reduced-motion: reduce)").matches) {
      finish();
      return;
    }
    const animation = panel.animate([{ opacity: 0, transform: "translateX(12px)" }], { duration: 140, easing: "ease-out", fill: "forwards" });
    closing.current = animation;
    animation.onfinish = () => { if (closing.current === animation) finish(); };
  }, []);
  useEffect(() => {
    openKey.current = null;
    setEntry(null);
    opener.current = null;
    return () => { closing.current?.cancel(); closing.current = null; };
  }, [resetKey]);
  useEffect(() => {
    if (!entry) return;
    const onKeyDown = (event: KeyboardEvent) => {
      if (event.key !== "Escape" || event.defaultPrevented) return;
      if (document.querySelector('[role="dialog"][aria-modal="true"]')) return;
      event.preventDefault();
      close();
    };
    document.addEventListener("keydown", onKeyDown);
    return () => document.removeEventListener("keydown", onKeyDown);
  }, [entry, close]);
  const value = useMemo(() => ({ entry, open, close }), [entry, open, close]);
  return <InspectorContext.Provider value={value}>{children}</InspectorContext.Provider>;
}

export function useInspector(): InspectorApi { return useContext(InspectorContext); }

export function InspectorSlot() {
  const { entry, close } = useInspector();
  const heading = useRef<HTMLHeadingElement>(null);
  useEffect(() => { if (entry) heading.current?.focus(); }, [entry?.key]);
  if (!entry) return null;
  return <aside className="inspector" aria-labelledby="inspector-title">
    <header className="inspector-head">
      {entry.mark ? <span className="inspector-mark">{entry.mark}</span> : null}<div><p className="eyebrow">{entry.eyebrow}</p><h2 id="inspector-title" ref={heading} tabIndex={-1}>{entry.title}</h2></div>
      <button type="button" className="icon-toggle inspector-close" onClick={close} aria-label="Close inspector" title="Close (Esc)"><Icon name="close" size={16} /></button>
    </header>
    <div className="inspector-body">{entry.body}</div>
  </aside>;
}
