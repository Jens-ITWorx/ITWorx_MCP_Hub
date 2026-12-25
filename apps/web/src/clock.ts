/**
 * One shared 10 s clock for everything that re-evaluates freshness, so the
 * console runs a single timer however many views are watching the time.
 */
type Listener = (now: number) => void;
const listeners = new Set<Listener>();
let timer: number | undefined;

export function onClockTick(listener: Listener): () => void {
  listeners.add(listener);
  if (timer === undefined) timer = window.setInterval(() => { const now = Date.now(); listeners.forEach((item) => item(now)); }, 10_000);
  return () => {
    listeners.delete(listener);
    if (!listeners.size && timer !== undefined) { window.clearInterval(timer); timer = undefined; }
  };
}
