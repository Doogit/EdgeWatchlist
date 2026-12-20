import { HashRouter, Link, Route, Routes } from "react-router";
import { CheckPage } from "./check-page.tsx";
import { DataProvider } from "./data.tsx";
import { CvePage } from "./pages/Cve.tsx";

// Hash routes keep the page static: Netlify serves one index.html and no route reaches a server.
// The provider holds the one data download and the device list for every route (U6.9).
export function App() {
  return (
    <DataProvider>
      <HashRouter>
        <header>
          <nav>
            <Link to="/">Edge Watchlist</Link> <Link to="/check">Check devices</Link> <a href="/coverage.html">Coverage</a>
          </nav>
        </header>
        <main>
          <Routes>
            <Route path="/" element={<Home />} />
            <Route path="/check" element={<CheckPage />} />
            <Route path="/cve/:id" element={<CvePage />} />
            <Route path="*" element={<NotFound />} />
          </Routes>
        </main>
      </HashRouter>
    </DataProvider>
  );
}

function Home() {
  return (
    <>
      <h1>Edge Watchlist</h1>
      <p>Checks which vulnerabilities apply to the exact versions of your edge and network gear. Your device list stays in this browser.</p>
    </>
  );
}

function NotFound() {
  return (
    <>
      <h1>Page not found</h1>
      <p>
        <Link to="/">Back to the start</Link>
      </p>
    </>
  );
}
