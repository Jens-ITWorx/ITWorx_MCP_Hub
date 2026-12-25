import type { ReactNode } from "react";

/**
 * One fixed mark per connected system. They are our own drawings, not vendor
 * logos: a mark says what the system does, and it is the same on every page.
 */
const marks: Record<string, ReactNode> = {
  gitea: <><circle cx="6.5" cy="5.5" r="2.2" /><circle cx="6.5" cy="18.5" r="2.2" /><circle cx="17.5" cy="9" r="2.2" /><path d="M6.5 7.7v8.6M17.5 11.2c0 3.8-5.2 3-9.3 5.7" /></>,
  knowledge: <path d="M12 6.8C9.8 5.2 7 4.7 3.5 5v13c3.5-.3 6.3.2 8.5 1.8 2.2-1.6 5-2.1 8.5-1.8V5c-3.5-.3-6.3.2-8.5 1.8Zm0 0v13" />,
  unraid: <path d="M4 10v4M8 7v10M12 4v16M16 7v10M20 10v4" />,
  deployment: <path d="M12 15V4M7.5 8.5 12 4l4.5 4.5M4.5 14.5V19h15v-4.5" />,
  projectbrain: <><circle cx="12" cy="12" r="2.4" /><circle cx="12" cy="4.5" r="1.7" /><circle cx="5" cy="17.5" r="1.7" /><circle cx="19" cy="17.5" r="1.7" /><path d="M12 6.2v3.4M10.1 13.5l-3.7 2.9M13.9 13.5l3.7 2.9" /></>,
  observability: <path d="M3 12h4l2.5-7 4.5 14 2.5-7H21" />,
  ingestion: <path d="M12 3v9M8.5 8.7 12 12.2l3.5-3.5M3.5 13.5V19h17v-5.5h-4.8a3.8 3.8 0 0 1-7.4 0H3.5Z" />,
  appops: <><circle cx="15" cy="7.5" r="2.2" /><circle cx="9" cy="16.5" r="2.2" /><path d="M4 7.5h8.8M17.2 7.5H20M4 16.5h2.8M11.2 16.5H20" /></>,
  opencode: <path d="M3.5 5h17v14h-17zM7 9.5l3 2.5-3 2.5M12.5 15h4.5" />,
  "opencode-readonly": <path d="M8 7l-4.5 5L8 17M16 7l4.5 5-4.5 5M13.5 5.5l-3 13" />,
  rombuilder: <path d="M7 7h10v10H7zM10 3.5V7M14 3.5V7M10 17v3.5M14 17v3.5M3.5 10H7M3.5 14H7M17 10h3.5M17 14h3.5" />,
  stitch: <path d="M4 20 20 4M7.5 12l4.5 4.5M12 7.5l4.5 4.5" />,
  devrunbook: <path d="M6 4h9l3 3v13H6zM9 10h6M9 14h6M9 18h3" />,
  mobilityops: <><circle cx="7.5" cy="17.5" r="1.9" /><circle cx="17" cy="17.5" r="1.9" /><path d="M5.6 17.5H3V7h11v10.5H9.4M14 10.5h4l3 3.5v3.5h-2.1M15.1 17.5H14" /></>,
  authentik: <><circle cx="8" cy="15.5" r="3.8" /><path d="M10.8 12.8 19.5 4.5M15.5 8.3l2.8 2.8" /></>,
  database: <><ellipse cx="12" cy="6" rx="7.5" ry="2.7" /><path d="M4.5 6v12c0 1.5 3.4 2.7 7.5 2.7s7.5-1.2 7.5-2.7V6M4.5 12c0 1.5 3.4 2.7 7.5 2.7s7.5-1.2 7.5-2.7" /></>,
  "nginx-proxy-manager": <><circle cx="12" cy="12" r="8.3" /><path d="M3.7 12h16.6M12 3.7c3.2 2.6 3.2 14 0 16.6M12 3.7c-3.2 2.6-3.2 14 0 16.6" /></>,
  control: <><path d="m12 3.5 7.5 4.3v8.4L12 20.5l-7.5-4.3V7.8L12 3.5Z" /><circle cx="12" cy="12" r="2.5" /></>,
};
const unknownMark = <><circle cx="12" cy="12" r="3" /><path d="M12 3.5V9M12 15v5.5" /></>;

export function SystemMark({ type, size = 18 }: { type: string | null | undefined; size?: number }) {
  return <svg className="system-mark" aria-hidden="true" width={size} height={size} viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.5" strokeLinecap="round" strokeLinejoin="round">
    {(type ? marks[type] : undefined) ?? unknownMark}
  </svg>;
}
