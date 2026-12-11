// Classifies changed paths as docs-only or code.
//
// Rules: a path is docs-class only if it is repo-relative with forward slashes and is
// `NOTICE`, or under `docs/`, or a Markdown file at the repo root (README.md and similar).
// Markdown anywhere else (.github/, packages/, apps/, ...) is code, because it can be
// a template, a prompt or a fixture. Everything else is code.
// An empty list is code (fail safe).
//
// Usage: node scripts/classify-changes.ts < paths.txt   (newline-separated paths; Node 22 strips
// the types, so CI needs no npm ci; keep it to erasable syntax and node:* imports), or via tsx.
// Prints exactly `code=true` or `code=false` and exits 0. Any error prints `code=true`.
import { readFileSync, realpathSync } from "node:fs";
import { fileURLToPath } from "node:url";

export function isDocsPath(path: string): boolean {
  if (path === "" || path.includes("\\") || path.startsWith("/") || path.startsWith("./")) return false;
  if (path === "NOTICE") return true;
  // docs/labels/ feeds the labelled-set gate (D-63), so it is code.
  if (path.startsWith("docs/labels/")) return false;
  if (path.startsWith("docs/")) return true;
  return path.endsWith(".md") && !path.includes("/");
}

export function classify(paths: string[]): { code: boolean } {
  if (paths.length === 0) return { code: true };
  return { code: !paths.every(isDocsPath) };
}

function main(): void {
  let code = true;
  try {
    const paths = readFileSync(0, "utf8")
      .split("\n")
      .map((l) => l.replace(/\r$/, ""))
      .filter((l) => l.trim() !== "");
    code = classify(paths).code;
  } catch {
    code = true;
  }
  console.log(`code=${code}`);
}

if (process.argv[1] && realpathSync(process.argv[1]) === realpathSync(fileURLToPath(import.meta.url))) {
  main();
}
