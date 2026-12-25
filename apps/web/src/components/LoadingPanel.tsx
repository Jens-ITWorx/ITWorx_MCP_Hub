/**
 * Loading states keep the final layout: the overview shows its own frame, so
 * nothing jumps when the data arrives. Other pages keep the compact panel.
 */
export function LoadingPanel({ variant = "panel" }: { variant?: "panel" | "overview" }) {
  if (variant === "overview") {
    return <div className="dashboard loading-state overview-skeleton" aria-live="polite" aria-busy="true">
      <span className="sr-only">Loading operational data</span>
      <div className="skeleton-header" aria-hidden="true"><i className="skeleton-line skeleton-short" /><i className="skeleton-line skeleton-title" /><i className="skeleton-line skeleton-mid" /></div>
      <div className="skeleton-lenses" aria-hidden="true">{Array.from({ length: 6 }, (_, index) => <i key={index} />)}</div>
      <div className="skeleton-weave" aria-hidden="true">{[0, 1].map((side) => <div key={side}>{Array.from({ length: 12 }, (_, index) => <i key={index} style={{ width: `${52 + ((index * 37 + side * 19) % 44)}%` }} />)}</div>)}</div>
      <div className="overview-grid" aria-hidden="true"><div className="panel skeleton-panel" /><div className="panel skeleton-panel" /></div>
    </div>;
  }
  return <section className="loading-state page-skeleton" aria-live="polite" aria-busy="true">
    <h2 className="sr-only">Loading operational data</h2>
    <div aria-hidden="true"><i className="skeleton-line skeleton-title" /><i className="skeleton-line skeleton-mid" />{Array.from({ length: 7 }, (_, index) => <i key={index} className="skeleton-row" />)}</div>
  </section>;
}
