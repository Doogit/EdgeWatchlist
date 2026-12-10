// D3 schedule watch (D-44 dated line 2026-12-09, C29 panel docs/reviews/2026-12-09-c29-60-day-panel.md).
//
// GitHub disables scheduled workflows in a public repo after 60 days without repository activity.
// That would stop the daily ops check and its Supabase keepalive without a sign. This script gives
// the two scheduled workflows (WATCHED) a way to notice it, with read-only access:
//
//   schedule-watch.ts --workflows <path>...   every listed workflow must have state exactly `active`
//   schedule-watch.ts --watched-except <p>    the same for every WATCHED workflow but <p> (the caller),
//                                             so a workflow added to WATCHED is checked without a YAML edit
//   schedule-watch.ts --inactivity           fail from day 45 since the last commit on the default branch
//
// Env: GITHUB_REPOSITORY (owner/name) and GITHUB_TOKEN (a read-only token is enough). Exit 1 on any
// failed check, HTTP error, timeout or unparseable answer (rule 2: never fail silently). The API
// answers are untrusted input: size-limited, parsed, type-checked; text from them reaches the log
// only through sanitize(). Error messages are never echoed (they can hold request headers).
import { realpathSync } from "node:fs";
import { fileURLToPath } from "node:url";

export const WATCHED: readonly string[] = [".github/workflows/ops-check.yml", ".github/workflows/weekly.yml"];
export const WARN_AFTER_DAYS = 45;
export const MAX_BODY_BYTES = 256 * 1024;
export const FUTURE_SKEW_MS = 5 * 60 * 1000;
export const FETCH_TIMEOUT_MS = 15_000;
export const MAX_EXCERPT = 100;

const DAY_MS = 86_400_000;
const API = "https://api.github.com";

export type InactivityResult = { ok: true; days: number } | { ok: false; reason: string };
export type FetchLike = (url: string, init: RequestInit) => Promise<Response>;
export interface RunDeps {
  argv: string[];
  repo: string | undefined;
  token: string | undefined;
  fetch: FetchLike;
  now: () => Date;
  log: (line: string) => void;
  timeoutMs?: number;
}
type Got = { ok: true; body: string } | { ok: false; reason: string };

export function sanitize(text: string, max: number = MAX_EXCERPT): string {
  let out = "";
  for (const ch of text) {
    const c = ch.codePointAt(0) ?? 0;
    out += c < 0x20 || (c >= 0x7f && c <= 0x9f) ? " " : ch;
  }
  return out.slice(0, max);
}

// Returns one failure per expected path whose state is not exactly "active" (missing and unknown
// states included), or a single failure when the body is not a usable list.
export function checkStates(body: string, expected: readonly string[]): string[] {
  if (Buffer.byteLength(body) > MAX_BODY_BYTES) return ["workflow list is too large"];
  let j: unknown;
  try {
    j = JSON.parse(body);
  } catch {
    return ["workflow list is not JSON"];
  }
  const list = j !== null && typeof j === "object" && !Array.isArray(j) ? (j as Record<string, unknown>).workflows : undefined;
  if (!Array.isArray(list)) return ["workflow list has no workflows array"];
  const fails: string[] = [];
  for (const path of expected) {
    const states: unknown[] = [];
    for (const w of list) {
      if (w !== null && typeof w === "object" && !Array.isArray(w) && (w as Record<string, unknown>).path === path) {
        states.push((w as Record<string, unknown>).state);
      }
    }
    const name = sanitize(path, 200);
    if (states.length === 0) {
      fails.push(`${name} is not in the workflow list`);
      continue;
    }
    const i = states.findIndex((s) => s !== "active");
    if (i !== -1) {
      const bad = states[i];
      const shown = typeof bad === "string" ? JSON.stringify(sanitize(bad)) : "(not a string)";
      fails.push(`${name} is not active: state ${shown}`);
    }
  }
  return fails;
}

const ISO = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d+)?(Z|[+-]\d{2}:\d{2})$/;

export function inactivityDays(lastCommitIso: string, now: Date): InactivityResult {
  if (!ISO.test(lastCommitIso)) return { ok: false, reason: "last commit date is not an ISO 8601 timestamp with a zone" };
  const t = Date.parse(lastCommitIso);
  if (Number.isNaN(t)) return { ok: false, reason: "last commit date does not parse" };
  const age = now.getTime() - t;
  if (age < -FUTURE_SKEW_MS) return { ok: false, reason: "last commit date is in the future" };
  return { ok: true, days: Math.max(0, Math.floor(age / DAY_MS)) };
}

async function get(url: string, d: RunDeps): Promise<Got> {
  // A ref'd timer, not AbortSignal.timeout: that one is unref'd, so a request that holds no
  // handle of its own could let the process exit before the timeout fires, and no FAIL is printed.
  const ac = new AbortController();
  const timer = setTimeout(() => ac.abort(new DOMException("timeout", "TimeoutError")), d.timeoutMs ?? FETCH_TIMEOUT_MS);
  try {
    const res = await d.fetch(url, {
      method: "GET",
      redirect: "error",
      signal: ac.signal,
      headers: {
        Authorization: `Bearer ${d.token}`,
        Accept: "application/vnd.github+json",
        "X-GitHub-Api-Version": "2022-11-28",
        "User-Agent": "edge-watchlist-schedule-watch",
      },
    });
    const body = await res.text();
    if (!res.ok) return { ok: false, reason: `HTTP ${res.status}` };
    if (Buffer.byteLength(body) > MAX_BODY_BYTES) return { ok: false, reason: "body too large" };
    return { ok: true, body };
  } catch (e) {
    return { ok: false, reason: `request failed (${sanitize(e instanceof Error ? e.name : "error", 40)})` };
  } finally {
    clearTimeout(timer);
  }
}

const obj = (v: unknown): Record<string, unknown> | undefined =>
  v !== null && typeof v === "object" && !Array.isArray(v) ? (v as Record<string, unknown>) : undefined;

const REPO = /^[A-Za-z0-9._-]+\/[A-Za-z0-9._-]+$/;
const BRANCH = /^[A-Za-z0-9._/-]{1,100}$/;

export async function runScheduleWatch(d: RunDeps): Promise<number> {
  const fail = (m: string): number => {
    d.log(`FAIL ${m}`);
    return 1;
  };
  const [mode, ...rest] = d.argv;
  // --watched-except <caller>: every WATCHED workflow but the caller (a workflow cannot check itself).
  const except = mode === "--watched-except" && rest.length === 1 && WATCHED.includes(rest[0]) ? rest[0] : undefined;
  const workflows =
    mode === "--workflows" && rest.length > 0 && rest.every((a) => !a.startsWith("-"))
      ? rest
      : except !== undefined
        ? WATCHED.filter((p) => p !== except)
        : undefined;
  const inactivity = mode === "--inactivity" && rest.length === 0;
  if (!workflows && !inactivity) return fail("usage: schedule-watch.ts --workflows <path>... | --watched-except <caller on WATCHED> | --inactivity");
  const repo = d.repo ?? "";
  if (!REPO.test(repo) || repo.split("/").some((s) => s === "." || s === "..")) return fail("config: GITHUB_REPOSITORY is missing or not owner/name");
  if (!d.token) return fail("config: GITHUB_TOKEN is missing");

  if (workflows) {
    const r = await get(`${API}/repos/${repo}/actions/workflows?per_page=100`, d);
    if (!r.ok) return fail(`workflow list: ${r.reason}`);
    const fails = checkStates(r.body, workflows);
    for (const f of fails) d.log(`FAIL ${f}`);
    if (fails.length === 0) d.log(`ok ${workflows.length} scheduled workflow(s) active`);
    return fails.length ? 1 : 0;
  }

  const r1 = await get(`${API}/repos/${repo}`, d);
  if (!r1.ok) return fail(`repository: ${r1.reason}`);
  let branch: unknown;
  try {
    branch = obj(JSON.parse(r1.body))?.default_branch;
  } catch {
    return fail("repository: body is not JSON");
  }
  if (typeof branch !== "string" || !BRANCH.test(branch) || branch.split("/").some((s) => s === "" || s === "." || s === "..")) {
    return fail("repository: default_branch is missing or not a branch name");
  }
  const r2 = await get(`${API}/repos/${repo}/commits/${branch.split("/").map(encodeURIComponent).join("/")}`, d);
  if (!r2.ok) return fail(`last commit: ${r2.reason}`);
  let date: unknown;
  try {
    date = obj(obj(obj(JSON.parse(r2.body))?.commit)?.committer)?.date;
  } catch {
    return fail("last commit: body is not JSON");
  }
  if (typeof date !== "string") return fail("last commit: no committer date");
  const days = inactivityDays(date, d.now());
  if (!days.ok) return fail(`last commit: ${days.reason}`);
  if (days.days >= WARN_AFTER_DAYS) {
    d.log(`WARN last commit on ${branch} was ${days.days} days ago; GitHub disables scheduled workflows at 60 days without activity`);
    return 1;
  }
  d.log(`ok last commit on ${branch} was ${days.days} days ago (warns from day ${WARN_AFTER_DAYS})`);
  return 0;
}

if (process.argv[1] && realpathSync(process.argv[1]) === realpathSync(fileURLToPath(import.meta.url))) {
  runScheduleWatch({
    argv: process.argv.slice(2),
    repo: process.env.GITHUB_REPOSITORY,
    token: process.env.GITHUB_TOKEN,
    fetch: (url, init) => fetch(url, init),
    now: () => new Date(),
    log: (line) => console.log(line),
  }).then(
    (code) => process.exit(code),
    () => process.exit(1),
  );
}
