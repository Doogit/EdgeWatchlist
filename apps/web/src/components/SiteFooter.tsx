// Shared footer for both the SPA routes and the static prerendered /coverage.html page.
// Uses static literal hrefs only (never dynamic) so it renders identically with JavaScript off.
export function SiteFooter() {
  return (
    <footer className="site-footer">
      <div className="site-footer-inner">
        <p className="site-footer-note">Zero telemetry. Matching runs in your browser; your inventory never leaves this tab.</p>
        <nav aria-label="Footer" className="site-footer-links">
          <a href="/coverage.html">Supported vendors</a>
          <a href="/coverage.html#method">Pilot method</a>
          <a href="https://github.com/Doogit/EdgeWatchlist/releases" rel="noreferrer">
            GitHub releases
          </a>
          <a href="https://github.com/Doogit/EdgeWatchlist" rel="noreferrer">
            Source (Apache-2.0)
          </a>
        </nav>
      </div>
    </footer>
  );
}
