import { Icon } from "./Icon";

function jump(id: string) {
  const target = document.getElementById(id);
  if (!target) return;
  target.focus({ preventScroll: true });
  const animate = document.documentElement.dataset.motion === "on" && !window.matchMedia("(prefers-reduced-motion: reduce)").matches;
  target.scrollIntoView({ block: "start", behavior: animate ? "smooth" : "instant" });
}

export function SectionLinks({ sections }: { sections: string[][] }) {
  if (!sections.length) return null;
  return <nav className="section-links" aria-label="On this page">
    {sections.map(([id, label]) => id && <button key={id} type="button" onClick={() => jump(id)}>{label}<Icon name="arrow" size={13} /></button>)}
  </nav>;
}

export function BackToList() {
  return <button type="button" className="button button-small button-secondary back-to-list" onClick={() => jump("records")}>Back to records</button>;
}
