// U4.11b: the `fetch(` lint (CLAUDE.md rule 3). Only the sync module may reach the network, so a
// fetch anywhere else in the CLI's code (its own files and the matcher and display files it imports)
// fails. Other network APIs fail everywhere, sync included: sync uses fetch and nothing else.
// The lint reads the source text; it catches careless code, not code written to beat it (a name built
// at run time). The namespace run (no-network-run.sh) is the guard for the shipped binary.

// Repo-relative paths that may call fetch.
export const SYNC_MODULE: ReadonlySet<string> = new Set(["packages/cli/src/sync.ts", "packages/cli/src/commands/sync.ts"]);

const FETCH: readonly RegExp[] = [
  /\bfetch\s*\(/, // fetch(...)
  /\.\s*fetch\b/, // globalThis.fetch, self.fetch, deps.fetch passed on
  /\[\s*["'`]fetch["'`]\s*\]/, // globalThis["fetch"]
];

const OTHER_NETWORK: readonly RegExp[] = [
  /\bDeno\s*\.\s*(connect|connectTls|connectQuic|startTls|listen|listenTls|listenDatagram|resolveDns|serve|serveHttp|createHttpClient|upgradeWebSocket)\b/,
  /\bnew\s+(WebSocket|WebSocketStream|EventSource|XMLHttpRequest|WebTransport)\b/,
  /\bsendBeacon\b/,
  /["'](node:)?(http|https|http2|net|tls|dgram|dns|dns\/promises|undici)["']/,
];

export type Source = { path: string; text: string };

// Every line that breaks the rule, as "path:line: text".
export function fetchLintProblems(files: readonly Source[]): string[] {
  const out: string[] = [];
  for (const f of files) {
    const lines = f.text.split("\n");
    lines.forEach((line, i) => {
      const bad = OTHER_NETWORK.some((p) => p.test(line)) || (!SYNC_MODULE.has(f.path) && FETCH.some((p) => p.test(line)));
      if (bad) out.push(`${f.path}:${i + 1}: ${line.trim()}`);
    });
  }
  return out;
}

const RELATIVE = /(?:\bfrom\s*|\bimport\s*\(?\s*)["'](\.{1,2}\/[^"']+)["']/g;

// The CLI's code: every file reachable from the entry point by relative imports, repo-relative.
// repoRoot ends with "/". A relative import that cannot be read fails, so the walk cannot skip a file.
export function moduleGraph(repoRoot: URL, entry: string): Source[] {
  const seen = new Map<string, Source>();
  const queue = [new URL(entry, repoRoot)];
  while (queue.length > 0) {
    const url = queue.pop() as URL;
    const path = url.href.slice(repoRoot.href.length);
    if (seen.has(path)) continue;
    const text = Deno.readTextFileSync(url);
    seen.set(path, { path, text });
    for (const m of text.matchAll(RELATIVE)) queue.push(new URL(m[1], url));
  }
  return [...seen.values()].sort((a, b) => a.path.localeCompare(b.path));
}
