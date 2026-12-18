import { HashRouter, Link, Route, Routes } from "react-router";
import { CheckPage } from "./check-page.tsx";

// Hash routes keep the page static: Netlify serves one index.html and no route reaches a server.
export function App() {
  return (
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
          <Route path="*" element={<NotFound />} />
        </Routes>
      </main>
    </HashRouter>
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
