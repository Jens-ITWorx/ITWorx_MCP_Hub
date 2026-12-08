export function Brand({ compact = false }: { compact?: boolean }) {
  return (
    <span className={compact ? "brand preauth-brand" : "brand"}>
      <span className="brand-mark" aria-hidden="true">
        <svg viewBox="0 0 24 24" width="18" height="18" fill="none">
          <path d="M5.8 9.5 12 5.9l6.2 3.6v7L12 20.1l-6.2-3.6v-7Z" stroke="currentColor" strokeWidth="1.5" />
          <circle cx="12" cy="13" r="2.7" fill="currentColor" />
          <path d="M12 6v4.2M6 9.7l3.7 2.1M18 9.7l-3.7 2.1" stroke="currentColor" strokeWidth="1.4" />
        </svg>
      </span>
      <span><strong>ITWorx</strong><small>MCP Hub</small></span>
    </span>
  );
}
