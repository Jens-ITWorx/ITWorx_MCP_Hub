import type { ManagementRole } from "../contracts";
import { SessionIdentityPanel } from "../components/SessionIdentityPanel";

export function ForbiddenPanel({ subject = null, roles = [] }: { subject?: string | null; roles?: ManagementRole[] }) {
  return <section className="panel state-panel" role="alert"><div className="state-icon" aria-hidden="true">!</div><h2>Management route not permitted</h2><p>This path is not part of the authorized v1 management surface. Return to the overview to use a supported route.</p>{subject ? <SessionIdentityPanel subject={subject} roles={roles} /> : null}<a className="button" href="/">Return to overview</a></section>;
}
