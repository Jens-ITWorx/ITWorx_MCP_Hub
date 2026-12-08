import { Brand } from "../components/Brand";
import { Icon } from "../components/Icon";
import { McpTopology } from "../components/McpTopology";

const trustPoints = [
  ["Project scoped", "Only assigned capabilities are visible"],
  ["Policy checked", "Identity and environment are evaluated per call"],
  ["Fully audited", "Every governed request receives a trace ID"],
] as const;

export function AuthGateway() {
  return (
    <section className="auth-layout" aria-labelledby="auth-heading">
      <div className="auth-copy">
        <Brand compact />
        <p className="eyebrow">Secure management access</p>
        <h1 id="auth-heading">Inspect your governed MCP estate.</h1>
        <p className="auth-lead">One operational view for project tools, connector health, policy decisions and audited client access.</p>
        <div className="auth-actions">
          <a className="button auth-button" href="/auth/login">Continue to sign in <Icon name="arrow" size={16} /></a>
          <span><span className="secure-dot" aria-hidden="true" />Same-origin Authentik session</span>
        </div>
        <small className="auth-help">Use your approved ITWorx identity. Tokens remain in the server-managed session and are never exposed to this browser.</small>
        <dl className="auth-trust-list">
          {trustPoints.map(([title, detail]) => <div key={title}><dt>{title}</dt><dd>{detail}</dd></div>)}
        </dl>
      </div>
      <div className="auth-visual" aria-label="How governed MCP access works">
        <div className="auth-visual-intro"><p className="eyebrow">Live control path</p><span className="tag">Operator console</span></div>
        <h2>Capability access without infrastructure exposure.</h2>
        <p>Requests move through explicit identity, policy and project boundaries before reaching a purpose-built connector.</p>
        <McpTopology compact />
        <div className="auth-boundary"><strong>Infrastructure stays behind the boundary</strong><span>No Docker socket, broad filesystem, unrestricted SQL or reusable source credentials reach the client.</span></div>
      </div>
    </section>
  );
}
