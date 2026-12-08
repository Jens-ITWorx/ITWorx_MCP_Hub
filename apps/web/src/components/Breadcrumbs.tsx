import { Fragment } from "react";
import { routeTitle } from "../contracts";
import { basePath, connectorDetailId, projectDetailId } from "../routing";

type Crumb = { label: string; href?: string };

/** Crumbs derived from the route: Overview / <section> [/ <record>]. The last
 * crumb is the current page and is not a link. `current` overrides the label
 * of a detail record (e.g. the project's display name instead of its slug). */
export function breadcrumbsFor(path: string, current?: string): Crumb[] {
  const base = basePath(path);
  const crumbs: Crumb[] = [{ label: "Overview", href: "/" }];
  if (base === "/") return [{ label: "Overview" }];
  const project = projectDetailId(base);
  const connector = connectorDetailId(base);
  if (project !== null) return [...crumbs, { label: routeTitle("/projects"), href: "/projects" }, { label: current || project }];
  if (connector !== null) return [...crumbs, { label: routeTitle("/connectors"), href: "/connectors" }, { label: current || connector }];
  return [...crumbs, { label: routeTitle(base) }];
}

export function Breadcrumbs({ path, navigate, current }: { path: string; navigate: (next: string) => void; current?: string }) {
  const crumbs = breadcrumbsFor(path, current);
  return <nav className="breadcrumbs" aria-label="Breadcrumb">{crumbs.map((crumb, index) => {
    const last = index === crumbs.length - 1;
    const href = crumb.href;
    return <Fragment key={`${index}-${crumb.label}`}>
      {index > 0 ? <span aria-hidden="true">/</span> : null}
      {last || !href
        ? <strong aria-current={last ? "page" : undefined}>{crumb.label}</strong>
        : <a href={href} onClick={(event) => { event.preventDefault(); navigate(href); }}>{crumb.label}</a>}
    </Fragment>;
  })}</nav>;
}
