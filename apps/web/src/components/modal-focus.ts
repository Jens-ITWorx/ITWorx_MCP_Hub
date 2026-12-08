const FOCUSABLE_SELECTOR = [
  "a[href]",
  "area[href]",
  "button:not([disabled])",
  "input:not([disabled])",
  "select:not([disabled])",
  "textarea:not([disabled])",
  "iframe",
  "object",
  "embed",
  "[contenteditable='true']",
  "[tabindex]:not([tabindex='-1'])",
].join(",");

export function focusableElements(container: HTMLElement): HTMLElement[] {
  return Array.from(container.querySelectorAll<HTMLElement>(FOCUSABLE_SELECTOR)).filter((element) => {
    if (element.hidden || element.closest("[hidden], [inert], [aria-hidden='true']")) return false;
    const closedDetails = element.closest("details:not([open])");
    if (closedDetails && !closedDetails.querySelector(":scope > summary")?.contains(element)) return false;
    let ancestor: HTMLElement | null = element;
    while (ancestor) {
      const style = window.getComputedStyle(ancestor);
      if (style.display === "none" || style.visibility === "hidden" || style.contentVisibility === "hidden") return false;
      if (ancestor === container) break;
      ancestor = ancestor.parentElement;
    }
    return element.getClientRects().length > 0;
  });
}

export function trapTab(event: KeyboardEvent, container: HTMLElement): void {
  if (event.key !== "Tab") return;
  const focusable = focusableElements(container);
  const first = focusable[0];
  const last = focusable[focusable.length - 1];
  const active = document.activeElement;

  if (!first || !last) {
    event.preventDefault();
    container.focus();
    return;
  }
  if (!container.contains(active)) {
    event.preventDefault();
    (event.shiftKey ? last : first).focus();
  } else if (event.shiftKey && active === first) {
    event.preventDefault();
    last.focus();
  } else if (!event.shiftKey && active === last) {
    event.preventDefault();
    first.focus();
  }
}

/** Make everything outside a focus scope unavailable until its cleanup runs. */
export function isolateOutside(container: HTMLElement, interactiveExceptions: HTMLElement[] = []): () => void {
  const body = document.body;
  const changed = new Map<HTMLElement, { inert: boolean; ariaHidden: string | null }>();
  const protect = (element: HTMLElement) => {
    if (changed.has(element)) return;
    changed.set(element, { inert: element.inert, ariaHidden: element.getAttribute("aria-hidden") });
    element.inert = true;
    element.setAttribute("aria-hidden", "true");
  };
  const isException = (element: HTMLElement) => interactiveExceptions.some((exception) => element === exception || element.contains(exception));

  let branch: HTMLElement = container;
  let parent = branch.parentElement;
  while (parent) {
    for (const sibling of Array.from(parent.children)) {
      if (sibling !== branch && sibling instanceof HTMLElement && !isException(sibling)) protect(sibling);
    }
    if (parent === body) break;
    branch = parent;
    parent = parent.parentElement;
  }

  return () => {
    for (const [element, original] of changed) {
      element.inert = original.inert;
      if (original.ariaHidden === null) element.removeAttribute("aria-hidden");
      else element.setAttribute("aria-hidden", original.ariaHidden);
    }
  };
}

/** Lock document scrolling while preserving inline styles and the scroll position. */
export function lockBodyScroll(): () => void {
  const body = document.body;
  const root = document.documentElement;
  const scrollX = window.scrollX;
  const scrollY = window.scrollY;
  const styleNames = ["overflow", "position", "top", "left", "right", "width"] as const;
  const bodyStyles = new Map(styleNames.map((name) => [name, { value: body.style.getPropertyValue(name), priority: body.style.getPropertyPriority(name) }]));
  const rootOverflow = { value: root.style.getPropertyValue("overflow"), priority: root.style.getPropertyPriority("overflow") };

  body.style.overflow = "hidden";
  body.style.position = "fixed";
  body.style.top = `${-scrollY}px`;
  body.style.left = `${-scrollX}px`;
  body.style.right = "0";
  body.style.width = "100%";
  root.style.overflow = "hidden";

  return () => {
    for (const [name, original] of bodyStyles) {
      if (original.value) body.style.setProperty(name, original.value, original.priority);
      else body.style.removeProperty(name);
    }
    if (rootOverflow.value) root.style.setProperty("overflow", rootOverflow.value, rootOverflow.priority);
    else root.style.removeProperty("overflow");
    window.scrollTo(scrollX, scrollY);
  };
}
