import { useState } from "react";
import type { useDisplayPreferences } from "../display";
import { readPreference, writePreference } from "../preferences";
import { SessionIdentityPanel } from "../components/SessionIdentityPanel";
import type { ManagementRole } from "../contracts";

function currentTheme(): "light" | "dark" {
  const rendered = document.documentElement.dataset.theme;
  // Nachtwacht is dark by default; daylight is an explicit choice.
  const fallback = rendered === "light" || rendered === "dark" ? rendered : "dark";
  return readPreference("hub-theme", ["light", "dark"], fallback) as "light" | "dark";
}

export function SettingsPage({ display, path, navigate, subject = null, roles = [] }: { display?: ReturnType<typeof useDisplayPreferences>; path: string; navigate: (next: string) => void; subject?: string | null; roles?: ManagementRole[] }) {
  const [theme, setThemeState] = useState<"light" | "dark">(currentTheme);
  const applyTheme = (next: "light" | "dark") => { document.documentElement.setAttribute("data-theme", next); writePreference("hub-theme", next); setThemeState(next); };
  return <section className="panel resource-page"><h2>Account</h2><SessionIdentityPanel subject={subject} roles={roles}/><h3>About this console</h3><dl className="recovery-record account-facts"><dt>Language</dt><dd>Labels are shown in English.</dd><dt>Times</dt><dd>Times are shown in the Europe/Brussels timezone, with their observation date.</dd><dt>Credentials</dt><dd>Secret values are held server-side and are never shown in this browser.</dd></dl><div className="theme-toggle" role="group" aria-label="Appearance"><span>Appearance</span><button type="button" className={theme === "dark" ? "button button-small active" : "button button-small button-secondary"} aria-pressed={theme === "dark"} onClick={() => applyTheme("dark")}>Dark</button><button type="button" className={theme === "light" ? "button button-small active" : "button button-small button-secondary"} aria-pressed={theme === "light"} onClick={() => applyTheme("light")}>Light</button></div>
    {display && <div className="theme-toggle" role="group" aria-label="Accessibility">
      <span>Accessibility</span>
      <button className="button button-small button-secondary" aria-pressed={display.motion === "on"} onClick={display.toggleMotion}>Motion {display.motion}</button>
      <button className="button button-small button-secondary" aria-pressed={display.contrast === "high"} onClick={display.toggleContrast}>High contrast {display.contrast === "high" ? "on" : "off"}</button>
    </div>}
    <p className="muted">Appearance is saved in this browser. Server configuration is managed through authorized platform operations.</p><a className="button button-secondary" href="/operations" onClick={(event) => { event.preventDefault(); navigate("/operations"); }}>Open current operational evidence</a></section>;
}
