import { useContext } from "react";
import { HashRouter, Link, Route, Routes, useLocation } from "react-router";
import { CheckPage } from "./check-page.tsx";
import { SiteFooter } from "./components/SiteFooter.tsx";
import { DataContext, DataProvider } from "./data.tsx";
import { RouteFocus } from "./page-focus.tsx";
import { CvePage } from "./pages/Cve.tsx";
import { Home } from "./pages/Home.tsx";

const shortUtc = (iso: string) => `${iso.slice(0, 10)} ${iso.slice(11, 16)} UTC`;

// Reads the shared data state passively so routes like 404 or invalid CVE IDs never trigger a sync.
function DataFreshnessPill() {
  const data = useContext(DataContext);
  if (!data || data.load.state === "loading") return null;
  if (!data.load.result.ok) return <span className="freshness-pill freshness-pill-warn">Data unavailable</span>;
  return <span className="freshness-pill">Data: {shortUtc(data.load.result.index.status.last_ingest_at)}</span>;
}

function SiteHeader() {
  const loc = useLocation();
  return (
    <header className="site-header">
      <nav>
        <Link to="/" className="brand-link">
          <svg className="brand-mark" width="20" height="20" viewBox="0 0 20 20" aria-hidden="true">
            <circle cx="10" cy="10" r="8" fill="none" stroke="currentColor" strokeWidth="1.5" opacity="0.45" />
            <circle cx="10" cy="10" r="4.5" fill="none" stroke="currentColor" strokeWidth="1.5" opacity="0.75" />
            <circle cx="10" cy="10" r="1.75" fill="currentColor" />
          </svg>
          Edge Watchlist
        </Link>
        <div className="nav-links">
          <Link to="/check" className={loc.pathname === "/check" ? "nav-link is-active" : "nav-link"}>
            Check devices
          </Link>
          <a href="/coverage.html" className="nav-link">
            Coverage
          </a>
        </div>
        <div className="nav-meta">
          <DataFreshnessPill />
          <a href="https://github.com/Doogit/EdgeWatchlist/releases" rel="noreferrer" className="nav-cli-link">
            Releases
          </a>
        </div>
      </nav>
    </header>
  );
}

// Hash routes keep the page static: Netlify serves one index.html and no route reaches a server.
// The provider holds the one data download and the device list for every route (U6.9).
export function App() {
  return (
    <DataProvider>
      <HashRouter>
        <SiteHeader />
        <main>
          <Routes>
            <Route path="/" element={<Home />} />
            <Route path="/check" element={<CheckPage />} />
            <Route path="/cve/:id" element={<CvePage />} />
            <Route path="*" element={<NotFound />} />
          </Routes>
        </main>
        <SiteFooter />
        <RouteFocus />
      </HashRouter>
    </DataProvider>
  );
}

function NotFound() {
  return (
    <section className="not-found">
      <h1>Page not found</h1>
      <p>
        <Link to="/">Back to the start</Link>
      </p>
    </section>
  );
}
