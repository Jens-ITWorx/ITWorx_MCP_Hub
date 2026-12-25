import { Modal } from "./Modal";

export const pageShortcuts: Array<{ key: string; href: string; label: string; auditOnly?: boolean }> = [
  { key: "o", href: "/", label: "Overview" },
  { key: "p", href: "/projects", label: "Projects" },
  { key: "s", href: "/servers", label: "MCP Servers" },
  { key: "t", href: "/tools", label: "Catalog" },
  { key: "n", href: "/connectors", label: "Connectors" },
  { key: "c", href: "/clients", label: "Clients" },
  { key: "l", href: "/policies", label: "Policies" },
  { key: "a", href: "/audit", label: "Audit", auditOnly: true },
  { key: "x", href: "/operations", label: "Operations" },
  { key: "u", href: "/settings", label: "Account" },
];

/** True when a keystroke belongs to a field, not to the console. */
export function isTypingTarget(target: EventTarget | null): boolean {
  if (!(target instanceof HTMLElement)) return false;
  return target.isContentEditable || ["INPUT", "TEXTAREA", "SELECT"].includes(target.tagName);
}

export function ShortcutHelp({ open, onClose, canReadAudit }: { open: boolean; onClose: () => void; canReadAudit: boolean }) {
  const general: Array<[string, string]> = [["Ctrl K", "Quick jump"], ["/", "Search this page"], ["?", "This overview"], ["Esc", "Close overlay or inspector"], ["M", "Motion on or off"], ["H", "High contrast on or off"]];
  const overview: Array<[string, string]> = [["1 – 6", "Focus lens"], ["← ↑ → ↓", "Move between routes"], ["Enter", "Inspect the focused route"]];
  return <Modal open={open} title="Keyboard shortcuts" onClose={onClose} className="shortcut-modal">
    <div className="shortcut-grid">
      <section><h3>General</h3><dl>{general.map(([key, label]) => <div key={key}><dt><kbd>{key}</kbd></dt><dd>{label}</dd></div>)}</dl></section>
      <section><h3>Go to</h3><dl>{pageShortcuts.filter((item) => !item.auditOnly || canReadAudit).map((item) => <div key={item.key}><dt><kbd>G</kbd> <kbd>{item.key.toUpperCase()}</kbd></dt><dd>{item.label}</dd></div>)}</dl></section>
      <section><h3>Overview</h3><dl>{overview.map(([key, label]) => <div key={key}><dt><kbd>{key}</kbd></dt><dd>{label}</dd></div>)}</dl></section>
    </div>
  </Modal>;
}
