import type { ManagementRole } from "../contracts";
import "../styles/session-access.css";

export function SessionIdentityPanel({ subject, roles }: { subject: string | null; roles: readonly ManagementRole[] }) {
  return <div className="session-access-details">
    <dl><dt>Signed-in account</dt><dd>{subject || "Account identity not available"}</dd><dt>Hub roles in this session</dt><dd>{roles.length ? roles.join(" · ") : "No management role"}</dd></dl>
    {!roles.length ? <p>This account has no recognized Hub management role. Sign in with your existing authorized account, or ask the Hub administrator to check the account's assigned access.</p> : <p>These roles describe your current Hub session. Each action is checked against its required role and project scope.</p>}
    <p>To change accounts, sign out here, switch accounts at your identity provider, then sign in again. Hub sign-out does not end the identity-provider session.</p>
  </div>;
}
