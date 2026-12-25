import { useEffect, useState } from "react";
import { useSignals } from "../signal-store";

/** A short, self-dismissing report of what a refresh or live check changed. */
export function ChangeNotice() {
  const { change } = useSignals();
  const [visible, setVisible] = useState<number | null>(null);
  useEffect(() => {
    if (!change) return;
    setVisible(change.id);
    const timer = window.setTimeout(() => setVisible((current) => (current === change.id ? null : current)), 4500);
    return () => window.clearTimeout(timer);
  }, [change]);
  return <div className="change-notice-region" role="status" aria-live="polite">
    {change && visible === change.id ? <p className={`change-notice${change.details.length ? " change-notice-changed" : ""}`} key={change.id}><i aria-hidden="true" />{change.message}</p> : null}
  </div>;
}
