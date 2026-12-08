import { Icon } from "./Icon";

export function ErrorPanel({ message, expired, retry }: { message: string; expired?: boolean; retry: () => void }) {
  return <section className="panel state-panel error-state" role="alert">
    <div className="state-icon" aria-hidden="true">!</div>
    <p className="eyebrow">Recoverable interruption</p>
    <h2>{expired ? "Session expired" : "Management data unavailable"}</h2>
    <p>{message}</p>
    <div className="state-actions"><button className="button" onClick={retry}><Icon name="refresh" size={14} />{expired ? "Check session again" : "Retry connection"}</button>{expired ? <a className="button button-secondary" href="/auth/login">Re-authenticate</a> : null}</div>
    <small className="state-footnote">No cached management data is shown while the control-plane response is untrusted.</small>
  </section>;
}
