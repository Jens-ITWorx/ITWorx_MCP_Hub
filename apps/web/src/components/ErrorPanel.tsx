import { Icon } from "./Icon";
import type { ManagementRole } from "../contracts";
import { SessionIdentityPanel } from "./SessionIdentityPanel";

export function ErrorPanel({ message, expired, forbidden = false, subject = null, roles = [], retry }: { message: string; expired?: boolean; forbidden?: boolean; subject?: string | null; roles?: ManagementRole[]; retry: () => void }) {
  return <section className="panel state-panel error-state" role="alert">
    <div className="state-icon" aria-hidden="true">!</div>
    <p className="eyebrow">{forbidden && !expired ? "Account access" : "Recoverable interruption"}</p>
    <h2>{expired ? "Session expired" : forbidden ? "Current account is not permitted" : "Management data unavailable"}</h2>
    <p>{forbidden && !expired ? "Your current account is not permitted to view this management data." : message}</p>
    {forbidden && !expired ? <SessionIdentityPanel subject={subject} roles={roles} /> : null}
    <div className="state-actions"><button className="button" onClick={retry}><Icon name="refresh" size={14} />{expired || forbidden ? "Check session again" : "Retry connection"}</button>{expired ? <a className="button button-secondary" href="/auth/login">Re-authenticate</a> : null}</div>
    <small className="state-footnote">No cached management data is shown while the control-plane response is untrusted.</small>
  </section>;
}
