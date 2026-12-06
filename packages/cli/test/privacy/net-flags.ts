// Static check of how the CLI tests are run (U4.11a): every deno command in packages/cli/deno.json
// tasks and every ci.yml command that mentions packages/cli. No network permission except exactly
// --allow-net=127.0.0.1 on `deno test` of *.net.test.ts files; never -A, --allow-all, -N, remote
// imports or a permission set from the config file.

export const ALLOWED_NET = "--allow-net=127.0.0.1";
export const NET_TEST = /\.net\.test\.ts$/;
export const NAMESPACE_SCRIPT = "packages/cli/test/privacy/no-network-run.sh";

// Flags whose value may follow as the next word, so that word is not a test path.
const VALUE_FLAGS = new Set(["--config", "-c", "--filter", "--import-map", "--reporter", "--location", "--lock", "--cert"]);

// Shell words with quotes removed. Enough for the one-line commands in ci.yml and deno.json.
export function words(line: string): string[] {
  const out: string[] = [];
  let cur = "";
  let quote: string | null = null;
  let quoted = false;
  for (const c of line) {
    if (quote) {
      if (c === quote) quote = null;
      else cur += c;
    } else if (c === "'" || c === '"') {
      quote = c;
      quoted = true;
    } else if (/\s/.test(c)) {
      if (cur || quoted) out.push(cur);
      cur = "";
      quoted = false;
    } else cur += c;
  }
  if (cur || quoted) out.push(cur);
  return out;
}

const isDeno = (w: string) => /(^|[=(`])deno$/.test(w);

// Every shell line that runs deno, with backslash continuations joined. Comment lines are skipped.
export function denoCommands(text: string): string[] {
  return text
    .replace(/\s*\\\r?\n\s*/g, " ")
    .split(/\r?\n/)
    .map((l) => l.trim())
    .filter((l) => !l.startsWith("#") && words(l).some(isDeno));
}

// The words of the first deno command in the line, up to a shell operator or the end of $( ... ).
function denoArgs(line: string): string[] {
  const w = words(line);
  const args: string[] = [];
  for (const t of w.slice(w.findIndex(isDeno) + 1)) {
    if (/^(\||&&|;|[0-9]*>)/.test(t)) break;
    if (/[);]$/.test(t)) {
      args.push(t.slice(0, -1));
      break;
    }
    args.push(t);
  }
  return args;
}

// Problems in one deno command; empty when it is allowed.
export function netProblems(line: string): string[] {
  const args = denoArgs(line);
  const problems: string[] = [];
  let net = false;
  const targets: string[] = [];
  for (let i = 1; i < args.length; i++) {
    const t = args[i];
    if (t.startsWith("--")) {
      const name = t.split("=")[0];
      if (name === "--allow-all") problems.push(`${t} grants every permission`);
      else if (name === "--allow-net") {
        if (t === ALLOWED_NET) net = true;
        else problems.push(`${t} (only ${ALLOWED_NET} is allowed)`);
      } else if (name === "--allow-import") problems.push(`${t} allows remote imports`);
      else if (name === "--permission-set") problems.push(`${t} loads permissions from the config file`);
      else if (VALUE_FLAGS.has(t)) i++;
    } else if (/^-[A-Za-z]/.test(t)) {
      const letters = t.slice(1).split("=")[0];
      if (letters.includes("A")) problems.push(`${t} grants every permission`);
      if (letters.includes("N")) problems.push(`${t} is --allow-net (write ${ALLOWED_NET} in full)`);
      if (letters.includes("I")) problems.push(`${t} allows remote imports`);
      if (letters.includes("P")) problems.push(`${t} loads permissions from the config file`);
      if (VALUE_FLAGS.has(t)) i++;
    } else targets.push(t);
  }
  if (net && (args[0] !== "test" || targets.length === 0 || !targets.every((t) => NET_TEST.test(t)))) {
    problems.push(`${ALLOWED_NET} only on \`deno test\` of *.net.test.ts files`);
  }
  return problems;
}

const isNetTest = (line: string) => denoArgs(line)[0] === "test" && denoArgs(line).includes(ALLOWED_NET);

function hasKey(v: unknown, key: string): boolean {
  if (Array.isArray(v)) return v.some((x) => hasKey(x, key));
  if (typeof v !== "object" || v === null) return false;
  return Object.entries(v).some(([k, x]) => k === key || hasKey(x, key));
}

// Every problem in the CLI's deno.json and ci.yml.
export function checkSources(denoJson: string, ciYml: string): string[] {
  const out: string[] = [];
  const config = JSON.parse(denoJson) as { tasks?: Record<string, string | { command?: string }> };
  if (hasKey(config, "permissions")) out.push("deno.json: a `permissions` key is not allowed (pass flags on the command)");
  for (const [name, task] of Object.entries(config.tasks ?? {})) {
    const cmd = typeof task === "string" ? task : (task.command ?? "");
    for (const line of denoCommands(cmd)) for (const p of netProblems(line)) out.push(`deno.json task ${name}: ${p}`);
  }
  const ci = denoCommands(ciYml).filter((l) => l.includes("packages/cli"));
  for (const line of ci) for (const p of netProblems(line)) out.push(`ci.yml: ${p}: ${line}`);
  const tests = ci.filter((l) => denoArgs(l)[0] === "test");
  if (!tests.some((l) => !isNetTest(l))) out.push("ci.yml: no CLI `deno test` step without network");
  if (!tests.some(isNetTest)) out.push(`ci.yml: no CLI \`deno test\` step with ${ALLOWED_NET} for *.net.test.ts`);
  const runsScript = ciYml.split(/\r?\n/).some((l) => !l.trim().startsWith("#") && l.includes(NAMESPACE_SCRIPT));
  if (!runsScript) out.push(`ci.yml: does not run ${NAMESPACE_SCRIPT}`);
  return out;
}
