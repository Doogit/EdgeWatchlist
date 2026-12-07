// Static check of how the CLI tests are run (U4.11a): every deno command in packages/cli/deno.json
// tasks and every ci.yml command that mentions packages/cli. No network permission except exactly
// --allow-net=127.0.0.1 on `deno test` of *.net.test.ts files; never -A, --allow-all, -N, remote
// imports or a permission set from the config file.

export const ALLOWED_NET = "--allow-net=127.0.0.1";
export const NET_TEST = /\.net\.test\.ts$/;
export const NAMESPACE_SCRIPT = "packages/cli/test/privacy/no-network-run.sh";

// Flags whose value may follow as the next word, so that word is not a test path.
const VALUE_FLAGS = new Set(["--config", "-c", "--filter", "--import-map", "--reporter", "--location", "--lock", "--cert"]);

const OPERATOR = /^[;&|()`]$/;

// Shell words with quotes removed; each of ; & | ( ) ` outside quotes is a word of its own.
// Enough for the one-line commands in ci.yml and deno.json.
export function words(line: string): string[] {
  const out: string[] = [];
  let cur = "";
  let quote: string | null = null;
  let quoted = false;
  const end = () => {
    if (cur || quoted) out.push(cur);
    cur = "";
    quoted = false;
  };
  for (const c of line) {
    if (quote) {
      if (c === quote) quote = null;
      else cur += c;
    } else if (c === "'" || c === '"') {
      quote = c;
      quoted = true;
    } else if (/\s/.test(c)) end();
    else if (OPERATOR.test(c)) {
      end();
      out.push(c);
    } else cur += c;
  }
  end();
  return out;
}

const isDeno = (w: string) => w === "deno";

// The arguments of every deno command in a line (the words after deno, up to a shell operator).
export function denoCalls(line: string): string[][] {
  const calls: string[][] = [];
  let cmd: string[] = [];
  const end = () => {
    const i = cmd.findIndex(isDeno);
    if (i >= 0) calls.push(cmd.slice(i + 1));
    cmd = [];
  };
  for (const w of words(line)) {
    if (OPERATOR.test(w)) end();
    else cmd.push(w);
  }
  end();
  return calls;
}

// Every shell line that runs deno, with backslash continuations joined. Comment lines are skipped.
export function denoCommands(text: string): string[] {
  return text
    .replace(/\s*\\\r?\n\s*/g, " ")
    .split(/\r?\n/)
    .map((l) => l.trim())
    .filter((l) => !l.startsWith("#") && denoCalls(l).length > 0);
}

// Problems in every deno command in the line; empty when all are allowed.
export function netProblems(line: string): string[] {
  return denoCalls(line).flatMap(callProblems);
}

// Problems in one deno command, given its arguments.
function callProblems(args: string[]): string[] {
  const problems: string[] = [];
  if (args[0] !== "test" && args[0] !== "check") {
    problems.push(`deno ${args[0] ?? ""}: only \`deno test\` and \`deno check\` are allowed`);
  }
  let net = false;
  const targets: string[] = [];
  for (let i = 1; i < args.length; i++) {
    const t = args[i];
    if (/^[0-9]*[<>]/.test(t)) {
      if (/^[0-9]*[<>]+$/.test(t)) i++; // the redirect target is the next word
    } else if (t.startsWith("--")) {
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

const isTest = (args: string[]) => args[0] === "test";
const isNetTest = (args: string[]) => isTest(args) && args.includes(ALLOWED_NET);

function hasKey(v: unknown, key: string): boolean {
  if (Array.isArray(v)) return v.some((x) => hasKey(x, key));
  if (typeof v !== "object" || v === null) return false;
  return Object.entries(v).some(([k, x]) => k === key || hasKey(x, key));
}

// The part of ci.yml whose deno commands are checked: every job that checks out the repository
// (a job with no checkout and no git has no packages/cli to run), or all of it if there is no jobs: key.
function checkedJobs(ciYml: string): string {
  const lines = ciYml.split(/\r?\n/);
  const start = lines.findIndex((l) => /^jobs:\s*$/.test(l));
  if (start < 0) return ciYml;
  const jobs: string[][] = [];
  for (const l of lines.slice(start + 1)) {
    if (jobs.length === 0 || /^ {2}[A-Za-z0-9_-]+:\s*$/.test(l)) jobs.push([]);
    jobs[jobs.length - 1].push(l);
  }
  return jobs
    .map((j) => j.join("\n"))
    .filter((j) => /actions\/checkout|\bgit\b/.test(j))
    .join("\n");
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
  const ci = denoCommands(checkedJobs(ciYml));
  for (const line of ci) for (const p of netProblems(line)) out.push(`ci.yml: ${p}: ${line}`);
  const tests = ci.flatMap(denoCalls).filter((a) => isTest(a) && a.some((w) => w.includes("packages/cli")));
  if (!tests.some((l) => !isNetTest(l))) out.push("ci.yml: no CLI `deno test` step without network");
  if (!tests.some(isNetTest)) out.push(`ci.yml: no CLI \`deno test\` step with ${ALLOWED_NET} for *.net.test.ts`);
  const runsScript = ciYml.split(/\r?\n/).some((l) => !l.trim().startsWith("#") && l.includes(NAMESPACE_SCRIPT));
  if (!runsScript) out.push(`ci.yml: does not run ${NAMESPACE_SCRIPT}`);
  return out;
}
