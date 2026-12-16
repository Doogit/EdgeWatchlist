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

// Matched on the code with comments and string contents blanked: any use of the name fetch, so an
// alias (`const f = fetch`, `{ fetch: send } = globalThis`, a default parameter `= fetch`, or `fetch`
// and `(` on two lines) fails too, while prose such as "fetch the public data" does not.
const FETCH_NAME = /(?<![\w$])fetch(?![\w$])/;

const OTHER_NETWORK: readonly RegExp[] = [
  /\bDeno\s*\.\s*(connect|connectTls|connectQuic|startTls|listen|listenTls|listenDatagram|resolveDns|serve|serveHttp|createHttpClient|upgradeWebSocket|Command|run)\b/,
  /\bnew\s+(WebSocket|WebSocketStream|EventSource|XMLHttpRequest|WebTransport|Worker|SharedWorker)\b/,
  /\bsendBeacon\b/,
  /["'](node:)?(http|https|http2|net|tls|dgram|dns|dns\/promises|undici|child_process|worker_threads|cluster)["']/,
  // An import of anything but a relative file at run time (a remote URL, npm:, jsr:, a built name).
  // A template specifier fails even when relative: the import walk does not follow it.
  /\bimport\s*\(\s*(?!["']\.{1,2}\/)/,
  // Ways past the canary test's spies, which swap Deno's file calls and fetch only while a command
  // runs: node:fs, and a member taken off Deno or the global object by destructuring (at load time,
  // say), such as `const { writeTextFileSync: keep } = Deno` or `const { fetch: send } = globalThis`.
  /["'](node:)?fs(\/promises)?["']/,
  /\}\s*=\s*(Deno|globalThis|self|window)\b/,
  // Web storage and Deno KV write to Deno's own data folder, where the file-call spy does not look.
  /\b(localStorage|sessionStorage|indexedDB|caches)\b/,
  /\bDeno\s*\.\s*openKv\b/,
  // The bracket form of each name above (`globalThis["localStorage"]`, `Deno['openKv']`), as for
  // `["fetch"]`.
  /\[\s*["'`](connect|connectTls|connectQuic|startTls|listen|listenTls|listenDatagram|resolveDns|serve|serveHttp|createHttpClient|upgradeWebSocket|Command|run|openKv|WebSocket|WebSocketStream|EventSource|XMLHttpRequest|WebTransport|Worker|SharedWorker|sendBeacon|localStorage|sessionStorage|indexedDB|caches)["'`]\s*\]/,
];

export type Source = { path: string; text: string };

// The text with every comment and the contents of every string, template or regular expression
// literal replaced by spaces, line breaks kept, so line numbers still match. The code inside a
// template's `${...}` is kept. A `/` opens a regular expression after an operator, an opening
// bracket, a comma, a semicolon or a keyword such as `return`; after `++`, `--`, `]`, a name, a number
// or a literal it divides. After `)` or `}` it depends on the bracket (review r3 adversary-3, U4.11c):
// the `)` of `if`, `while`, `for`, `with`, `catch` or `switch` (the keyword not after a `.`) and the
// `}` that ends a block are followed by a statement, so a regular expression; any other `)` or `}`
// (a call, a group, an object literal, a function, arrow or class body) by division. A `{` is a block
// only where it cannot start an expression: at the start, after `;`, `{` or `}`, after one of those
// keyword `)`, and after `else`, `do`, `try` or `finally`.
// Where that guess is wrong it must not hide code (review r1 S2): a string or regular expression
// literal that does not close on its line was misread, so its opening character is kept as code and
// the rest of the line is read as code too.
export function codeOnly(text: string): string {
  const blank = (s: string) => s.replace(/[^\n]/g, " ");
  let out = "";
  // For each open bracket, whether a regular expression may follow its close; and the indexes in out
  // of the closes after which one may.
  const open: boolean[] = [];
  const regexAfter = new Set<number>();
  const EXPR_WORD = /^(return|typeof|case|do|else|in|of|void|delete|throw|new|yield|await|instanceof)$/;
  // The last character of out that is not white space (its index, or -1), and the name ending there.
  const before = (): { k: number; p: string; word: string } => {
    let k = out.length - 1;
    while (k >= 0 && /\s/.test(out[k])) k--;
    const word = k < 0 ? "" : (/[\w$]+$/.exec(out.slice(Math.max(0, k - 11), k + 1))?.[0] ?? "");
    return { k, p: k < 0 ? "" : out[k], word };
  };
  const regexCanStart = (): boolean => {
    const { k, p, word } = before();
    if (k < 0) return true;
    if ((p === "+" || p === "-") && out[k - 1] === p) return false;
    if (p === ")" || p === "}") return regexAfter.has(k);
    if ("=(,:[!&|?{;+-*%<>~^".includes(p)) return true;
    return EXPR_WORD.test(word);
  };
  const isBlock = (): boolean => {
    const { k, p, word } = before();
    if (k < 0 || ";{}".includes(p)) return true;
    if (p === ")") return regexAfter.has(k);
    return /^(else|do|try|finally)$/.test(word);
  };
  // Whether a `(` here follows a statement keyword (`if`, not `obj.if`).
  const afterKeyword = (): boolean => {
    const { k, word } = before();
    if (!/^(if|while|for|with|catch|switch)$/.test(word)) return false;
    let j = k - word.length;
    while (j >= 0 && /\s/.test(out[j])) j--;
    return out[j] !== ".";
  };
  // Copies code from i; inside a `${...}` it stops at the closing brace and returns its index.
  const code = (start: number, inTemplate: boolean): number => {
    let i = start;
    let depth = 0;
    while (i < text.length) {
      const c = text[i];
      if (c === "}" && inTemplate && depth === 0) return i;
      if (c === "{") depth++;
      if (c === "}") depth--;
      if (c === "/" && (text[i + 1] === "/" || text[i + 1] === "*")) {
        let end = text[i + 1] === "/" ? text.indexOf("\n", i) : text.indexOf("*/", i + 2);
        end = end < 0 ? text.length : text[i + 1] === "/" ? end : end + 2;
        out += blank(text.slice(i, end));
        i = end;
      } else if (c === "`") {
        out += c;
        i = template(i + 1);
      } else if (c === '"' || c === "'" || (c === "/" && regexCanStart())) {
        let j = i + 1;
        let inClass = false;
        for (; j < text.length && text[j] !== "\n"; j++) {
          const d = text[j];
          if (d === "\\") j++;
          else if (c === "/" && d === "[") inClass = true;
          else if (c === "/" && d === "]") inClass = false;
          else if (d === c && !inClass) break;
        }
        if (text[j] === c) {
          out += c + blank(text.slice(i + 1, j)) + c;
          i = j + 1;
        } else {
          out += c;
          i++;
        }
      } else {
        if (c === "(") open.push(afterKeyword());
        else if (c === "{") open.push(isBlock());
        else if (c === "[") open.push(false);
        else if ((c === ")" || c === "}" || c === "]") && open.pop()) regexAfter.add(out.length);
        out += c;
        i++;
      }
    }
    return i;
  };
  // Blanks a template's text from i; returns the index after its closing backtick.
  const template = (start: number): number => {
    let i = start;
    while (i < text.length) {
      const c = text[i];
      if (c === "\\") {
        out += blank(text.slice(i, i + 2));
        i += 2;
      } else if (c === "`") {
        out += c;
        return i + 1;
      } else if (c === "$" && text[i + 1] === "{") {
        out += "${";
        i = code(i + 2, true);
        if (i < text.length) out += "}";
        i++;
      } else {
        out += blank(c);
        i++;
      }
    }
    return i;
  };
  code(0, false);
  return out;
}

// True when the pattern matches the line at a place that is code: the match's first character is not
// blanked in the code-only line. So a pattern that must see a string (`["fetch"]`, a module name, an
// `import("...")`) matches from the code before it or the literal's opening quote, which are kept, and
// nothing inside a comment or inside another literal counts.
const inCode = (p: RegExp, line: string, code: string) =>
  [...line.matchAll(new RegExp(p.source, `${p.flags}g`))].some((m) => code[m.index] !== undefined && code[m.index] !== " ");

// Every line that breaks the rule, as "path:line: text".
export function fetchLintProblems(files: readonly Source[]): string[] {
  const out: string[] = [];
  for (const f of files) {
    const lines = f.text.split("\n");
    const code = codeOnly(f.text).split("\n");
    lines.forEach((line, i) => {
      const fetchUse = FETCH.some((p) => inCode(p, line, code[i])) || FETCH_NAME.test(code[i]);
      const bad = OTHER_NETWORK.some((p) => inCode(p, line, code[i])) || (!SYNC_MODULE.has(f.path) && fetchUse);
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
