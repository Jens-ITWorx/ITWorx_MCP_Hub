import type { ManagementRole } from "../contracts";

/** An unknown management path: say it plainly and offer the way back. */
export function ForbiddenPanel({ subject = null }: { subject?: string | null; roles?: ManagementRole[] }) {
  return <section className="panel state-panel" role="alert">
    <div className="state-icon" aria-hidden="true">?</div>
    <h2>Page not found</h2>
    <p>This address is not a supported route in the management console.</p>
    <a className="button" href="/">Return to overview</a>
    {subject ? <small className="state-footnote">Signed in as {subject}</small> : null}
  </section>;
}
