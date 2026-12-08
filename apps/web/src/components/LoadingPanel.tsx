export function LoadingPanel() {
  return <section className="panel state-panel loading-state" aria-live="polite" aria-busy="true">
    <div className="state-orbit" aria-hidden="true"><span /><span /><span /></div>
    <div><p className="eyebrow">Synchronizing control plane</p><h2>Loading operational data</h2><p>Checking the authenticated session and refreshing bounded management views.</p></div>
    <div className="loading-skeleton" aria-hidden="true"><span /><span /><span /></div>
  </section>;
}
