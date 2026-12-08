import { useState } from "react";
import { readPreference, writePreference } from "../preferences";
import { Breadcrumbs } from "../components/Breadcrumbs";
import { SessionIdentityPanel } from "../components/SessionIdentityPanel";
import type { ManagementRole } from "../contracts";

function currentTheme(): "light" | "dark" {
  const rendered = document.documentElement.dataset.theme;
  const fallback = rendered === "light" || rendered === "dark" ? rendered : window.matchMedia("(prefers-color-scheme: light)").matches ? "light" : "dark";
  return readPreference("hub-theme", ["light", "dark"], fallback) as "light" | "dark";
}

export function SettingsPage({ path, navigate, subject = null, roles = [] }: { path: string; navigate: (next: string) => void; subject?: string | null; roles?: ManagementRole[] }) {
  const [theme, setThemeState] = useState<"light" | "dark">(currentTheme);
  const applyTheme = (next: "light" | "dark") => { document.documentElement.setAttribute("data-theme", next); writePreference("hub-theme", next); setThemeState(next); };
  return <section className="panel resource-page"><Breadcrumbs path={path} navigate={navigate}/><p className="eyebrow">Signed-in account</p><h2>Account</h2><SessionIdentityPanel subject={subject} roles={roles}/><h3>About this console</h3><dl className="recovery-record account-facts"><dt>Language</dt><dd>Labels are shown in English.</dd><dt>Times</dt><dd>Times are shown in the Europe/Brussels timezone, with their observation date.</dd><dt>Credentials</dt><dd>Secret values are held server-side and are never shown in this browser.</dd></dl><div className="theme-toggle" role="group" aria-label="Appearance"><span>Appearance</span><button type="button" className={theme === "dark" ? "button button-small active" : "button button-small button-secondary"} aria-pressed={theme === "dark"} onClick={() => applyTheme("dark")}>Dark</button><button type="button" className={theme === "light" ? "button button-small active" : "button button-small button-secondary"} aria-pressed={theme === "light"} onClick={() => applyTheme("light")}>Light</button></div><p className="muted">Appearance is saved in this browser. Server configuration is managed through authorized platform operations.</p><a href="/operations" onClick={(event) => { event.preventDefault(); navigate("/operations"); }}>Open current operational evidence</a></section>;
}
