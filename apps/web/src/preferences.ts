export type PreferenceKey = "hub-theme" | "hub-density" | "hub-motion" | "hub-contrast" | "hub-rail";
/** Only presentation values belong here. Storage may be denied by the browser. */
export function readPreference(key: PreferenceKey, values: readonly string[], fallback: string): string {
  try { const stored = localStorage.getItem(key); return stored && values.includes(stored) ? stored : fallback; } catch { return fallback; }
}
export function writePreference(key: PreferenceKey, value: string): void {
  try { localStorage.setItem(key, value); } catch { /* In-memory interaction continues when storage is unavailable. */ }
}
