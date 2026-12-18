// Static server for the built page (Node built-ins only). It applies the `/*` block of dist/_headers
// to every response, as Netlify does, so the browser tests see the real policy. CI never touches the
// live site. Env: E2E_DIST (default ../dist), E2E_PORT (default 4391).
import { readFileSync, statSync } from "node:fs";
import { createServer } from "node:http";
import { extname, join, normalize, resolve, sep } from "node:path";
import { fileURLToPath } from "node:url";
import { readRootHeaders } from "./headers.ts";

const port = Number(process.env.E2E_PORT ?? 4391);
const dist = resolve(process.env.E2E_DIST ?? fileURLToPath(new URL("../dist", import.meta.url)));
const headers = readRootHeaders(dist);

const TYPES: Record<string, string> = {
  ".html": "text/html; charset=utf-8",
  ".js": "text/javascript; charset=utf-8",
  ".css": "text/css; charset=utf-8",
  ".json": "application/json; charset=utf-8",
  ".svg": "image/svg+xml",
  ".png": "image/png",
  ".ico": "image/x-icon",
  ".woff2": "font/woff2",
  ".webmanifest": "application/manifest+json",
};

const server = createServer((req, res) => {
  const send = (status: number, type: string, body: Buffer | string) => {
    res.writeHead(status, { ...Object.fromEntries(headers), "content-type": type });
    res.end(req.method === "HEAD" ? undefined : body);
  };
  try {
    const path = decodeURIComponent(new URL(req.url ?? "/", "http://localhost").pathname);
    let file = join(dist, normalize(path));
    if (file !== dist && !file.startsWith(dist + sep)) return send(403, "text/plain", "forbidden");
    if (statSync(file, { throwIfNoEntry: false })?.isDirectory()) file = join(file, "index.html");
    if (!statSync(file, { throwIfNoEntry: false })?.isFile()) return send(404, "text/plain", "not found");
    send(200, TYPES[extname(file)] ?? "application/octet-stream", readFileSync(file));
  } catch {
    send(400, "text/plain", "bad request");
  }
});

server.listen(port, "127.0.0.1", () => console.log(`e2e server: ${dist} on http://127.0.0.1:${port}`));
