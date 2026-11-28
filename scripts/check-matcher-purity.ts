// Purity tripwire for packages/matcher (rule 1: deterministic, dependency-free, offline).
//
// This is a regex tripwire over raw text. It catches accidents, not deliberate evasion.
// Comments and strings are scanned too: a banned word in a comment trips it. Reword the
// comment or add a reviewed exception here. The banned list is the plan's list plus
// performance, Temporal and navigator, added after review.
import { existsSync, readdirSync, readFileSync, realpathSync } from "node:fs";
import { join, relative } from "node:path";
import { fileURLToPath } from "node:url";

export type Rule = "import" | "token" | "dependencies" | "parse";
export interface Violation {
  file: string;
  line: number;
  rule: Rule;
  detail: string;
}

// [name shown in the report, pattern]. Identifier starts/ends use lookarounds so
// `update`, `candidate` and `prefetchable` do not trip.
const BANNED: [string, RegExp][] = [
  ["fetch", /(?<![\w$])fetch(?![\w$])/],
  ["XMLHttpRequest", /(?<![\w$])XMLHttpRequest(?![\w$])/],
  ["WebSocket", /(?<![\w$])WebSocket(?![\w$])/],
  ["Deno.", /(?<![\w$])Deno\s*\./],
  ["process.", /(?<![\w$])process\s*\./],
  ["require(", /(?<![\w$])require\s*\(/],
  ["import(", /(?<![\w$])import\s*\(/],
  ["globalThis[", /(?<![\w$])globalThis\s*\[/],
  ["node:", /(?<![\w$])node:/],
  ["Date", /(?<![\w$])Date(?![\w$])/],
  ["Math.random", /(?<![\w$])Math\s*\.\s*random(?![\w$])/],
  ["crypto", /(?<![\w$])crypto(?![\w$])/],
  ["localeCompare", /(?<![\w$])localeCompare(?![\w$])/],
  ["toLocale", /(?<![\w$])toLocale/],
  ["Intl", /(?<![\w$])Intl(?![\w$])/],
  ["performance", /(?<![\w$])performance(?![\w$])/],
  ["Temporal", /(?<![\w$])Temporal(?![\w$])/],
  ["navigator", /(?<![\w$])navigator(?![\w$])/],
];

// A real `from` never follows a quote; skipping that case ignores prose like `"5.8" from "5.8.x"` in comments.
const FROM_IMPORT = /(?<!["']\s*)\bfrom\s*(["'])([^"'\n]*)\1/g;
const BARE_IMPORT = /\bimport\s*(["'])(.*?)\1/g;
const ALLOWED_SPECIFIER = /^\.\/[^/\\]+\.ts$/;

function lineAt(text: string, index: number): number {
  let line = 1;
  for (let i = 0; i < index; i++) if (text.charCodeAt(i) === 10) line++;
  return line;
}

export function checkSource(path: string, text: string): Violation[] {
  const out: Violation[] = [];

  for (const re of [FROM_IMPORT, BARE_IMPORT]) {
    for (const m of text.matchAll(re)) {
      const spec = m[2];
      if (ALLOWED_SPECIFIER.test(spec) && !spec.includes("..")) continue;
      const at = (m.index ?? 0) + m[0].length - spec.length - 1;
      out.push({
        file: path,
        line: lineAt(text, at),
        rule: "import",
        detail: `import specifier "${spec}" is not a single relative ./name.ts file`,
      });
    }
  }

  const lines = text.split("\n");
  lines.forEach((l, i) => {
    for (const [name, re] of BANNED) {
      if (re.test(l)) {
        out.push({ file: path, line: i + 1, rule: "token", detail: `banned token ${name}` });
      }
    }
  });

  return out.sort((a, b) => a.line - b.line);
}

const DEP_KEYS = ["dependencies", "peerDependencies", "optionalDependencies", "bundledDependencies", "bundleDependencies"];

export function checkManifest(path: string, text: string): Violation[] {
  let json: unknown;
  try {
    json = JSON.parse(text);
  } catch (e) {
    return [{ file: path, line: 1, rule: "parse", detail: `cannot parse JSON: ${(e as Error).message}` }];
  }
  if (typeof json !== "object" || json === null || Array.isArray(json)) {
    return [{ file: path, line: 1, rule: "parse", detail: "manifest is not a JSON object" }];
  }
  const out: Violation[] = [];
  for (const key of DEP_KEYS) {
    if (!Object.hasOwn(json, key)) continue;
    const m = new RegExp(`"${key}"\\s*:`).exec(text);
    out.push({
      file: path,
      line: m ? lineAt(text, m.index) : 1,
      rule: "dependencies",
      detail: `matcher must have no runtime dependencies, found ${key}`,
    });
  }
  return out;
}

function walk(dir: string): string[] {
  const out: string[] = [];
  for (const e of readdirSync(dir, { withFileTypes: true })) {
    const p = join(dir, e.name);
    if (e.isDirectory()) out.push(...walk(p));
    else if (e.isFile()) out.push(p);
  }
  return out;
}

export function checkMatcher(root: string): Violation[] {
  const out: Violation[] = [];
  const rel = (p: string) => relative(root, p).split("\\").join("/");
  const src = join(root, "packages", "matcher", "src");
  const manifest = join(root, "packages", "matcher", "package.json");

  if (!existsSync(src)) {
    out.push({ file: rel(src), line: 1, rule: "parse", detail: "matcher src directory not found" });
  } else {
    for (const f of walk(src).sort()) {
      out.push(...checkSource(rel(f), readFileSync(f, "utf8")));
    }
  }
  if (!existsSync(manifest)) {
    out.push({ file: rel(manifest), line: 1, rule: "parse", detail: "matcher package.json not found" });
  } else {
    out.push(...checkManifest(rel(manifest), readFileSync(manifest, "utf8")));
  }
  return out;
}

const self = fileURLToPath(import.meta.url);
if (process.argv[1] && realpathSync(process.argv[1]) === realpathSync(self)) {
  const violations = checkMatcher(process.argv[2] ?? fileURLToPath(new URL("..", import.meta.url)));
  for (const v of violations) console.error(`${v.file}:${v.line} ${v.rule} ${v.detail}`);
  if (violations.length > 0) process.exit(1);
  console.log("check-matcher-purity: OK");
}
