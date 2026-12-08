import { useState } from "react";
import { logoutSession, safeApiMessage } from "../api";
import type { ManagementRole } from "../contracts";

export function SessionMenu({ subject, roles }: { subject: string | null; roles: ManagementRole[] }) {
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const initial = subject?.trim().charAt(0).toUpperCase() || "•";
  const signOut = async () => {
    setBusy(true);
    setError("");
    try {
      await logoutSession();
      window.location.assign("/");
    } catch (caught) {
      setError(safeApiMessage(caught));
      setBusy(false);
    }
  };
  return <div className="session-menu">
    <span className="tag">Authenticated</span>
    <div className="session-identity">
      <span className="avatar" aria-hidden="true">{initial}</span>
      <span><strong>{subject ?? "Authenticated user"}</strong><small>{roles.join(" · ") || "management"}</small></span>
    </div>
    <button
      className="button button-small button-secondary session-signout"
      type="button"
      disabled={busy}
      aria-busy={busy}
      onClick={() => void signOut()}
    >{busy ? "Signing out…" : "Sign out"}</button>
    {error ? <span className="session-error" role="alert">{error}</span> : null}
  </div>;
}
