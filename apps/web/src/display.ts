import { useCallback, useState } from "react";
import { readPreference, writePreference } from "./preferences";

/**
 * Presentation switches that live on <html> as data attributes, so CSS alone
 * decides what they change. Motion "off" removes every decorative animation
 * rule (they are all scoped to [data-motion="on"]), which genuinely stops the
 * loops instead of hiding them.
 */
export type Motion = "on" | "off";
export type Contrast = "standard" | "high";
export type Rail = "expanded" | "collapsed";

function prefersReducedMotion(): boolean {
  try { return window.matchMedia("(prefers-reduced-motion: reduce)").matches; } catch { return false; }
}

export function initialMotion(): Motion {
  return readPreference("hub-motion", ["on", "off"], prefersReducedMotion() ? "off" : "on") as Motion;
}
export function initialContrast(): Contrast {
  return readPreference("hub-contrast", ["standard", "high"], "standard") as Contrast;
}
export function initialRail(): Rail {
  return readPreference("hub-rail", ["expanded", "collapsed"], "expanded") as Rail;
}

export function applyDisplay(motion: Motion, contrast: Contrast): void {
  document.documentElement.dataset.motion = motion;
  document.documentElement.dataset.contrast = contrast;
}

export function useDisplayPreferences() {
  const [motion, setMotionState] = useState<Motion>(initialMotion);
  const [contrast, setContrastState] = useState<Contrast>(initialContrast);
  const [rail, setRailState] = useState<Rail>(initialRail);
  const toggleMotion = useCallback(() => setMotionState((current) => {
    const next: Motion = current === "on" ? "off" : "on";
    writePreference("hub-motion", next);
    document.documentElement.dataset.motion = next;
    return next;
  }), []);
  const toggleContrast = useCallback(() => setContrastState((current) => {
    const next: Contrast = current === "standard" ? "high" : "standard";
    writePreference("hub-contrast", next);
    document.documentElement.dataset.contrast = next;
    return next;
  }), []);
  const toggleRail = useCallback(() => setRailState((current) => {
    const next: Rail = current === "expanded" ? "collapsed" : "expanded";
    writePreference("hub-rail", next);
    return next;
  }), []);
  return { motion, contrast, rail, toggleMotion, toggleContrast, toggleRail };
}
