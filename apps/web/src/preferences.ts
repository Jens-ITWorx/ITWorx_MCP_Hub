/** Only presentation values belong here. Storage may be denied by the browser. */
export function readPreference(key: "hub-theme" | "hub-density", values: readonly string[], fallback: string): string {
  try { const stored = localStorage.getItem(key); return stored && values.includes(stored) ? stored : fallback; } catch { return fallback; }
}
export function writePreference(key: "hub-theme" | "hub-density", value: string): void {
  try { localStorage.setItem(key, value); } catch { /* In-memory interaction continues when storage is unavailable. */ }
}
