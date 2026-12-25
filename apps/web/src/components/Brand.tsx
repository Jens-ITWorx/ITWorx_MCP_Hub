/** The weave in one sign: requests enter in copper, pass one gate and answers return in cyan. */
export function Brand({ compact = false }: { compact?: boolean }) {
  return (
    <span className={compact ? "brand preauth-brand" : "brand"}>
      <span className="brand-mark" aria-hidden="true">
        <svg viewBox="0 0 32 32" width="30" height="30" fill="none" strokeWidth="2.5" strokeLinecap="round">
          <path className="brand-in" d="M3 6C10 6 9 13 16 13M3 16H16M3 26C10 26 9 19 16 19" />
          <path className="brand-out" d="M16 13C23 13 22 6 29 6M16 16H29M16 19C23 19 22 26 29 26" />
          <path className="brand-gate" d="M16 5V27" />
        </svg>
      </span>
      <span><strong>ITWorx</strong><small>MCP Hub</small></span>
    </span>
  );
}
