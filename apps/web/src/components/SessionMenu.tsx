import { useRef, useState } from "react";
import { logoutSession, safeApiMessage } from "../api";
import type { ManagementRole } from "../contracts";
import { Icon } from "./Icon";
import { SessionIdentityPanel } from "./SessionIdentityPanel";

export function SessionMenu({ subject, roles }: { subject: string | null; roles: ManagementRole[] }) {
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const pending = useRef(false);
  const initial = subject?.trim().charAt(0).toUpperCase() || "•";
  const signOut = async () => {
    if (pending.current) return;
    pending.current = true;
    setBusy(true);
    setError("");
    try {
      await logoutSession();
      window.location.assign("/");
    } catch (caught) {
      setError(`Sign-out did not complete. Your Hub session may still be active. ${safeApiMessage(caught)} Retry Sign out.`);
      setBusy(false);
      pending.current = false;
    }
  };
  return <div className="session-menu">
    <details className="session-account-help">
      <summary aria-label={`Account and access: ${subject ?? "Authenticated user"}`}>
        <span className="avatar" aria-hidden="true">{initial}</span>
        <span className="session-identity"><strong>{subject ?? "Authenticated user"}</strong><small>{roles.join(" · ") || "No management role"}</small></span>
      </summary>
      <SessionIdentityPanel subject={subject} roles={roles} />
    </details>
    <button
      className="button button-small button-quiet session-signout"
      type="button"
      aria-disabled={busy}
      aria-busy={busy}
      title="Sign out"
      onClick={() => void signOut()}
    ><Icon name="signout" size={16} /><span>{busy ? "Signing out…" : "Sign out"}</span></button>
    {error ? <span className="session-error" role="alert">{error}</span> : null}
  </div>;
}
