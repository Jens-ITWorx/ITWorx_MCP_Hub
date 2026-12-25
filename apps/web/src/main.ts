import { createRoot } from "react-dom/client";
import { createElement } from "react";
import { App } from "./app";
import "./styles.css";
import "./styles/operator.css";
import "./styles/details.css";
import "./styles/workflows.css";
import "./styles/shell.css";
import "./styles/overview.css";
import "./styles/weave.css";
import "./workspace.css";
import "./styles/surface.css";

import { readPreference } from "./preferences";
import { applyDisplay, initialContrast, initialMotion } from "./display";

const storedTheme = readPreference("hub-theme", ["light", "dark"], "");
if (storedTheme === "light" || storedTheme === "dark") {
  document.documentElement.setAttribute("data-theme", storedTheme);
}

applyDisplay(initialMotion(), initialContrast());

const root = document.querySelector<HTMLDivElement>("#root");
if (root) createRoot(root).render(createElement(App));