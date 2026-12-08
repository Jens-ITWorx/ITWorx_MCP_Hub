import type { IconName } from "./components/Icon";

export type NavigationItem = {
  href: string;
  label: string;
  description: string;
  icon: IconName;
  auditOnly?: boolean;
};

export type NavigationGroup = {
  label: string;
  items: NavigationItem[];
};

export const navigation: NavigationGroup[] = [
  {
    label: "Overview",
    items: [{ href: "/", label: "Overview", description: "Live platform signal and exceptions", icon: "overview" }],
  },
  {
    label: "Build",
    items: [
      { href: "/projects", label: "Projects", description: "Project environments and bindings", icon: "projects" },
      { href: "/servers", label: "MCP Servers", description: "Governed virtual MCP endpoints", icon: "servers" },
      { href: "/tools", label: "Catalog", description: "Discover and validate available tools", icon: "catalog" },
      { href: "/connectors", label: "Connectors", description: "Source integrations and health", icon: "connectors" },
    ],
  },
  {
    label: "Govern",
    items: [
      { href: "/clients", label: "Clients", description: "Scoped machine identities and config", icon: "clients" },
      { href: "/policies", label: "Policies", description: "Explain effective authorization", icon: "policies" },
      { href: "/audit", label: "Audit", description: "Trace governed requests and decisions", icon: "audit", auditOnly: true },
    ],
  },
  {
    label: "Operate",
    items: [{ href: "/operations", label: "Operations", description: "Checks, alerts, drift and recovery", icon: "operations" }],
  },
  {
    label: "Admin",
    items: [{ href: "/settings", label: "Account", description: "Signed-in account and display preferences", icon: "settings" }],
  },
];

export function availableNavigation(canReadAudit: boolean): NavigationItem[] {
  return navigation.flatMap((group) => group.items).filter((item) => !item.auditOnly || canReadAudit);
}
