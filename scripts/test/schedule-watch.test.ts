// D3 schedule watch: expected behaviour (D-44 dated line 2026-12-09, C29 panel
// docs/reviews/2026-12-09-c29-60-day-panel.md, section "What gets built").
// Offline: fetch and the clock are injected. Part of `npm test`.
// The list-workflows bodies are synthetic but follow GitHub's documented shape
// (`total_count`, `workflows[].path`, `workflows[].state`; states `active`,
// `deleted`, `disabled_fork`, `disabled_inactivity`, `disabled_manually`).
//
// API pinned here (the implementation may add to it, not change it):
//   checkStates(body, expected)    -> string[] failures, [] when every expected path is `active`;
//                                     each failure names the path
//   inactivityDays(iso, now)       -> { ok: true, days } | { ok: false, reason }
//   runScheduleWatch({ argv, repo, token, fetch, now, log, timeoutMs? }) -> exit code
//     argv `--workflows <path>...`  one GET repos/{repo}/actions/workflows
//     argv `--inactivity`           GET repos/{repo} (default_branch), then
//                                   GET repos/{repo}/commits/{default_branch} (commit.committer.date)
//   Failure lines start with "FAIL", the warning line with "WARN", success with "ok".
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { readFileSync } from "node:fs";
import { test } from "node:test";
import { fileURLToPath } from "node:url";
import { parse } from "yaml";
import {
  checkStates,
  type FetchLike,
  FUTURE_SKEW_MS,
  inactivityDays,
  MAX_BODY_BYTES,
  runScheduleWatch,
  WARN_AFTER_DAYS,
  WATCHED,
} from "../schedule-watch.ts";

const OPS = ".github/workflows/ops-check.yml";
const WEEKLY = ".github/workflows/weekly.yml";
const REPO = "Doogit/EdgeWatchlist";
const TOKEN = "ghs_FAKETOKEN0123456789";
const DAY = 86_400_000;
const NOW = new Date("2026-12-09T12:00:00.000Z");
const iso = (ms: number) => new Date(ms).toISOString();
const daysAgo = (d: number, extraMs = 0) => iso(NOW.getTime() - d * DAY - extraMs);

function listBody(states: Record<string, string>, extra: Record<string, string> = {}): string {
  const all = { ...states, ...extra };
  return JSON.stringify({
    total_count: Object.keys(all).length,
    workflows: Object.entries(all).map(([path, state], i) => ({ id: i + 1, name: path, path, state })),
  });
}
const ALL_ACTIVE = listBody({ [OPS]: "active", [WEEKLY]: "active" }, { ".github/workflows/ci.yml": "active" });

// ----------------------------------------------------------------- WATCHED

test("WATCHED is the ops check and the weekly scan, and the warn threshold is day 45", () => {
  assert.deepEqual([...WATCHED].sort(), [OPS, WEEKLY]);
  assert.equal(WARN_AFTER_DAYS, 45);
});

// ------------------------------------------------------------- checkStates

test("checkStates passes when both watched workflows are active, whatever the other workflows are", () => {
  assert.deepEqual(checkStates(ALL_ACTIVE, WATCHED), []);
  const other = listBody({ [OPS]: "active", [WEEKLY]: "active" }, { ".github/workflows/seed.yml": "disabled_manually" });
  assert.deepEqual(checkStates(other, WATCHED), []);
  assert.equal(checkStates(listBody({ [OPS]: "disabled_manually", [WEEKLY]: "active" }), WATCHED).length, 1);
});

for (const state of ["disabled_inactivity", "disabled_manually", "disabled_fork", "deleted", "paused", "Active", "ACTIVE", ""]) {
  test(`checkStates fails and names the workflow when its state is ${JSON.stringify(state)}`, () => {
    assert.deepEqual(checkStates(ALL_ACTIVE, [OPS]), []);
    for (const bad of [OPS, WEEKLY]) {
      const body = listBody({ [OPS]: "active", [WEEKLY]: "active", [bad]: state });
      const fails = checkStates(body, WATCHED);
      assert.equal(fails.length, 1, JSON.stringify(fails));
      assert.ok(fails[0].includes(bad), fails[0]);
      assert.ok(!fails[0].includes(bad === OPS ? WEEKLY : OPS), "names only the failing workflow");
    }
  });
}

test("checkStates reports each failing workflow once", () => {
  const fails = checkStates(listBody({ [OPS]: "disabled_inactivity", [WEEKLY]: "disabled_manually" }), WATCHED);
  assert.equal(fails.length, 2);
  assert.ok(fails.some((f) => f.includes(OPS)));
  assert.ok(fails.some((f) => f.includes(WEEKLY)));
});

test("checkStates fails for a watched path that is missing from the list", () => {
  assert.deepEqual(checkStates(ALL_ACTIVE, [OPS, WEEKLY]), []);
  const fails = checkStates(listBody({ [OPS]: "active" }, { ".github/workflows/ci.yml": "active" }), WATCHED);
  assert.equal(fails.length, 1);
  assert.ok(fails[0].includes(WEEKLY), fails[0]);
  const gone = checkStates(ALL_ACTIVE, [OPS, ".github/workflows/gone.yml"]);
  assert.equal(gone.length, 1);
  assert.ok(gone[0].includes(".github/workflows/gone.yml"), gone[0]);
});

test("checkStates fails on an empty list, naming every expected workflow", () => {
  assert.deepEqual(checkStates(ALL_ACTIVE, WATCHED), []);
  const fails = checkStates(JSON.stringify({ total_count: 0, workflows: [] }), WATCHED);
  assert.equal(fails.length, 2);
});

test("checkStates fails closed on a body that is not a usable list", () => {
  assert.deepEqual(checkStates(ALL_ACTIVE, WATCHED), []);
  const bodies: Record<string, string> = {
    "not JSON": "<html>Service Unavailable</html>",
    empty: "",
    "a JSON array": JSON.stringify([{ path: OPS, state: "active" }]),
    "null": "null",
    "a string": '"active"',
    "workflows missing": JSON.stringify({ total_count: 2 }),
    "workflows an object": JSON.stringify({ workflows: { [OPS]: "active", [WEEKLY]: "active" } }),
    "workflows a string": JSON.stringify({ workflows: "active" }),
    "entries not objects": JSON.stringify({ workflows: [null, 5, "active", [OPS]] }),
    "path not a string": JSON.stringify({ workflows: [{ path: 1, state: "active" }, { path: [OPS], state: "active" }] }),
    "state not a string": JSON.stringify({
      workflows: [
        { path: OPS, state: true },
        { path: WEEKLY, state: null },
      ],
    }),
    "state missing": JSON.stringify({ workflows: [{ path: OPS }, { path: WEEKLY }] }),
  };
  for (const [what, body] of Object.entries(bodies)) {
    const fails = checkStates(body, WATCHED);
    assert.ok(fails.length >= 1, `${what}: expected a failure`);
  }
  // A good entry does not rescue a bad sibling: OPS is active, WEEKLY has no string state.
  const half = checkStates(JSON.stringify({ workflows: [{ path: OPS, state: "active" }, { path: WEEKLY, state: 7 }] }), WATCHED);
  assert.equal(half.length, 1);
  assert.ok(half[0].includes(WEEKLY), half[0]);
});

test("checkStates fails on a body over the size limit, even when it would otherwise pass", () => {
  assert.deepEqual(checkStates(ALL_ACTIVE, WATCHED), []);
  assert.ok(Buffer.byteLength(ALL_ACTIVE) < MAX_BODY_BYTES);
  const big = JSON.stringify({ workflows: [{ path: OPS, state: "active" }, { path: WEEKLY, state: "active" }], pad: "x".repeat(MAX_BODY_BYTES) });
  assert.ok(Buffer.byteLength(big) > MAX_BODY_BYTES);
  assert.ok(checkStates(big, WATCHED).length >= 1);
});

test("checkStates ignores unknown fields and unknown entries", () => {
  const body = JSON.stringify({
    total_count: 3,
    future_field: { a: 1 },
    workflows: [
      { id: 1, path: OPS, state: "active", badge_url: "x", surprise: [1, 2] },
      { id: 2, path: WEEKLY, state: "active" },
      { id: 3, path: ".github/workflows/new.yml", state: "a-state-we-do-not-know" },
    ],
  });
  assert.deepEqual(checkStates(body, WATCHED), []);
  assert.equal(checkStates(body, [".github/workflows/new.yml"]).length, 1);
});

// ---------------------------------------------------------- inactivityDays

test("inactivityDays returns whole days since the last commit", () => {
  assert.deepEqual(inactivityDays(daysAgo(0), NOW), { ok: true, days: 0 });
  assert.deepEqual(inactivityDays(daysAgo(1), NOW), { ok: true, days: 1 });
  assert.deepEqual(inactivityDays(daysAgo(44), NOW), { ok: true, days: 44 });
  assert.deepEqual(inactivityDays(daysAgo(45), NOW), { ok: true, days: 45 });
  assert.deepEqual(inactivityDays(daysAgo(59), NOW), { ok: true, days: 59 });
  assert.deepEqual(inactivityDays(daysAgo(61), NOW), { ok: true, days: 61 });
});

test("inactivityDays rounds down: 44 days and 23 hours is still day 44", () => {
  assert.deepEqual(inactivityDays(daysAgo(44, DAY - 60_000), NOW), { ok: true, days: 44 });
  assert.deepEqual(inactivityDays(daysAgo(45, 60_000), NOW), { ok: true, days: 45 });
});

test("inactivityDays reads a numeric UTC offset", () => {
  assert.deepEqual(inactivityDays("2026-10-25T05:00:00-07:00", NOW), { ok: true, days: 45 });
});

test("inactivityDays accepts a date up to 5 minutes in the future as day 0, and refuses one beyond that", () => {
  assert.deepEqual(inactivityDays(iso(NOW.getTime() + FUTURE_SKEW_MS - 1000), NOW), { ok: true, days: 0 });
  assert.equal(FUTURE_SKEW_MS, 5 * 60 * 1000);
  for (const ms of [FUTURE_SKEW_MS + 1000, 60 * 60 * 1000, DAY]) {
    const r = inactivityDays(iso(NOW.getTime() + ms), NOW);
    assert.equal(r.ok, false, `+${ms} ms`);
  }
});

test("inactivityDays refuses a date it cannot parse", () => {
  assert.deepEqual(inactivityDays(daysAgo(3), NOW), { ok: true, days: 3 });
  for (const bad of ["", "yesterday", "not a date", "2026-13-45T00:00:00Z", "2026-12-09", "1796000000", "null", "2026-12-09T12:00:00"]) {
    const r = inactivityDays(bad, NOW);
    assert.equal(r.ok, false, JSON.stringify(bad));
    if (!r.ok) assert.ok(r.reason.length > 0 && r.reason.length <= 300);
  }
});

// ----------------------------------------------------------- runScheduleWatch

type Call = { url: string; init: RequestInit };
function fakeFetch(answer: (call: Call) => Promise<Response> | Response): FetchLike & { calls: Call[] } {
  const calls: Call[] = [];
  const f = (async (url: string, init: RequestInit) => {
    const call = { url, init };
    calls.push(call);
    return answer(call);
  }) as FetchLike & { calls: Call[] };
  f.calls = calls;
  return f;
}
const reply = (text: string, status = 200) => fakeFetch(() => new Response(text, { status }));

function commitFetch(lastCommit: string, branch = "main") {
  return fakeFetch(({ url }) => {
    const path = new URL(url).pathname;
    if (path === `/repos/${REPO}`) return new Response(JSON.stringify({ default_branch: branch }), { status: 200 });
    if (path === `/repos/${REPO}/commits/${branch}`) {
      return new Response(JSON.stringify({ commit: { committer: { date: lastCommit } } }), { status: 200 });
    }
    return new Response("{}", { status: 404 });
  });
}

interface RunOpts {
  repo?: string | undefined;
  token?: string | undefined;
  now?: Date;
  timeoutMs?: number;
}
async function run(argv: string[], f: FetchLike, opts: RunOpts = {}) {
  const lines: string[] = [];
  const code = await runScheduleWatch({
    argv,
    repo: "repo" in opts ? opts.repo : REPO,
    token: "token" in opts ? opts.token : TOKEN,
    fetch: f,
    now: () => opts.now ?? NOW,
    log: (l) => lines.push(l),
    ...(opts.timeoutMs !== undefined ? { timeoutMs: opts.timeoutMs } : {}),
  });
  return { code, lines, log: lines.join("\n") };
}

function hasControl(s: string): boolean {
  for (const ch of s) {
    const c = ch.codePointAt(0) ?? 0;
    if (c < 0x20 || (c >= 0x7f && c <= 0x9f)) return true;
  }
  return false;
}
// No control characters, no workflow command at a line start, no token, bounded.
function assertSafeLog(lines: string[]): void {
  for (const l of lines) {
    assert.ok(!hasControl(l), `log line has a control character: ${JSON.stringify(l)}`);
    assert.ok(!l.trimStart().startsWith("::"), `log line starts a workflow command: ${JSON.stringify(l)}`);
    assert.ok(!l.includes(TOKEN), "log line holds the token");
    assert.ok(l.length <= 500, `log line longer than 500 chars (${l.length})`);
  }
}

const WF = ["--workflows", OPS, WEEKLY];

test("--workflows: both active exits 0 after one authenticated GET of the repository's workflow list", async () => {
  const f = reply(ALL_ACTIVE);
  const r = await run(WF, f);
  assert.equal(r.code, 0, r.log);
  assert.ok(r.lines.some((l) => l.startsWith("ok")), r.log);
  assert.equal(f.calls.length, 1);
  const { url, init } = f.calls[0];
  const u = new URL(url);
  assert.equal(u.origin, "https://api.github.com");
  assert.equal(u.pathname, `/repos/${REPO}/actions/workflows`);
  assert.equal((init.method ?? "GET").toUpperCase(), "GET");
  assert.equal(init.body ?? null, null, "no body");
  assert.equal(init.redirect, "error", "redirects are refused");
  assert.ok(init.signal, "a timeout signal is passed");
  assert.equal(new Headers(init.headers).get("authorization"), `Bearer ${TOKEN}`);
  assertSafeLog(r.lines);
});

test("--workflows: every non-active state exits 1, with a FAIL line that names the workflow", async () => {
  assert.equal((await run(WF, reply(ALL_ACTIVE))).code, 0);
  for (const state of ["disabled_inactivity", "disabled_manually", "disabled_fork", "deleted", "paused"]) {
    for (const bad of [OPS, WEEKLY]) {
      const r = await run(WF, reply(listBody({ [OPS]: "active", [WEEKLY]: "active", [bad]: state })));
      assert.equal(r.code, 1, `${bad} ${state}`);
      assert.ok(r.lines.some((l) => l.startsWith("FAIL") && l.includes(bad)), r.log);
      assert.ok(!r.lines.some((l) => l.startsWith("ok")), r.log);
      assertSafeLog(r.lines);
    }
  }
});

test("--workflows: only the paths on the command line are checked", async () => {
  const body = listBody({ [OPS]: "disabled_inactivity", [WEEKLY]: "active" });
  assert.equal((await run(["--workflows", WEEKLY], reply(body))).code, 0);
  assert.equal((await run(["--workflows", OPS], reply(body))).code, 1);
  assert.equal((await run(["--workflows", OPS, WEEKLY], reply(body))).code, 1);
});

test("--workflows: a missing workflow, an empty list and an unusable body each exit 1", async () => {
  assert.equal((await run(WF, reply(ALL_ACTIVE))).code, 0);
  const bodies = [
    listBody({ [OPS]: "active" }),
    JSON.stringify({ total_count: 0, workflows: [] }),
    "not json",
    "",
    JSON.stringify({ workflows: "active" }),
    JSON.stringify([]),
    JSON.stringify({ workflows: [{ path: OPS, state: "active" }, { path: WEEKLY, state: "active" }], pad: "x".repeat(MAX_BODY_BYTES) }),
  ];
  for (const b of bodies) {
    const r = await run(WF, reply(b));
    assert.equal(r.code, 1, b.slice(0, 60));
    assert.ok(r.lines.some((l) => l.startsWith("FAIL")), r.log);
    assertSafeLog(r.lines);
  }
});

test("--workflows: an HTTP error exits 1 even when its body looks healthy, and the token is not logged", async () => {
  assert.equal((await run(WF, reply(ALL_ACTIVE, 200))).code, 0);
  for (const status of [301, 401, 403, 404, 429, 500, 502, 503]) {
    const r = await run(WF, reply(ALL_ACTIVE, status));
    assert.equal(r.code, 1, `HTTP ${status}`);
    assert.ok(r.lines.some((l) => l.startsWith("FAIL")), r.log);
    assertSafeLog(r.lines);
  }
  const echo = await run(WF, reply(`{"message":"bad credentials for ${TOKEN}"}`, 403));
  assert.equal(echo.code, 1);
  assertSafeLog(echo.lines);
});

test("--workflows: a network error, a timeout and a throwing fetch exit 1 and keep the token out of the log", async () => {
  assert.equal((await run(WF, reply(ALL_ACTIVE))).code, 0);
  const boom = fakeFetch(() => {
    throw new Error(`connect ECONNRESET with Authorization: Bearer ${TOKEN}\n::error::forged`);
  });
  const r1 = await run(WF, boom);
  assert.equal(r1.code, 1);
  assertSafeLog(r1.lines);
  const slow = fakeFetch(
    ({ init }) =>
      new Promise<Response>((_, reject) => {
        init.signal?.addEventListener("abort", () => reject(new Error("aborted")));
      }),
  );
  const r2 = await run(WF, slow, { timeoutMs: 20 });
  assert.equal(r2.code, 1);
  assert.ok(r2.lines.some((l) => l.startsWith("FAIL")), r2.log);
  assertSafeLog(r2.lines);
});

test("--workflows: a response whose headers arrive but whose body stalls is still cut off by the timeout", { timeout: 5000 }, async () => {
  const stalled = fakeFetch(
    ({ init }) =>
      new Promise<Response>((resolve) => {
        const body = new ReadableStream<Uint8Array>({
          start(ctl) {
            // never sends a byte; a real fetch errors the body when the signal aborts
            init.signal?.addEventListener("abort", () => ctl.error(new Error("aborted")), { once: true });
          },
        });
        resolve(new Response(body, { status: 200 }));
      }),
  );
  const r = await run(WF, stalled, { timeoutMs: 20 });
  assert.equal(r.code, 1, r.log);
  assert.ok(r.lines.some((l) => l.startsWith("FAIL")), r.log);
  assertSafeLog(r.lines);
});

test("--workflows: hostile text in a state or a path never reaches the log as a control character or a workflow command", async () => {
  assert.equal((await run(WF, reply(ALL_ACTIVE))).code, 0);
  const hostile = JSON.stringify({
    workflows: [
      { path: OPS, state: `x\n::error::pwn\u001b[31m${"y".repeat(2000)}` },
      { path: WEEKLY, state: "active" },
      { path: "a\n::set-output name=x::y", state: "deleted" },
    ],
  });
  const r = await run(WF, reply(hostile));
  assert.equal(r.code, 1);
  assertSafeLog(r.lines);
});

test("a missing token or repository exits 1 without any request", async () => {
  assert.equal((await run(WF, reply(ALL_ACTIVE))).code, 0);
  for (const opts of [{ token: undefined }, { token: "" }, { repo: undefined }, { repo: "" }, { repo: "no-slash" }, { repo: "a/b/../c" }, { repo: "a b/c" }] as RunOpts[]) {
    const f = reply(ALL_ACTIVE);
    const r = await run(WF, f, opts);
    assert.equal(r.code, 1, JSON.stringify(opts));
    assert.equal(f.calls.length, 0, `no request for ${JSON.stringify(opts)}`);
    assert.ok(r.lines.some((l) => l.startsWith("FAIL")), r.log);
  }
});

test("--watched-except <caller>: checks WATCHED minus the caller, so a new watched workflow is checked by every other one", async () => {
  const f = reply(ALL_ACTIVE);
  assert.equal((await run(["--watched-except", OPS], f)).code, 0);
  assert.equal(f.calls.length, 1);
  // the other watched file is checked, the caller is not
  const weeklyOff = listBody({ [OPS]: "active", [WEEKLY]: "disabled_inactivity" });
  const r = await run(["--watched-except", OPS], reply(weeklyOff));
  assert.equal(r.code, 1, r.log);
  assert.ok(r.lines.some((l) => l.startsWith("FAIL") && l.includes(WEEKLY)), r.log);
  const opsOff = listBody({ [OPS]: "disabled_inactivity", [WEEKLY]: "active" });
  assert.equal((await run(["--watched-except", OPS], reply(opsOff))).code, 0);
  assert.equal((await run(["--watched-except", WEEKLY], reply(opsOff))).code, 1);
  // a watched file missing from the list fails
  assert.equal((await run(["--watched-except", OPS], reply(listBody({ [OPS]: "active" })))).code, 1);
});

test("--watched-except: a caller that is not on the watch list, or a bad command line, exits 1 without any request", async () => {
  assert.equal((await run(["--watched-except", OPS], reply(ALL_ACTIVE))).code, 0);
  for (const argv of [
    ["--watched-except"],
    ["--watched-except", ".github/workflows/ci.yml"],
    ["--watched-except", OPS, WEEKLY],
    ["--watched-except", "--inactivity"],
  ]) {
    const f = reply(ALL_ACTIVE);
    const r = await run(argv, f);
    assert.equal(r.code, 1, JSON.stringify(argv));
    assert.equal(f.calls.length, 0, JSON.stringify(argv));
  }
});

test("an unknown or incomplete command line exits 1 without any request", async () => {
  assert.equal((await run(WF, reply(ALL_ACTIVE))).code, 0);
  for (const argv of [[], ["--workflows"], ["--bogus"], ["--workflows", "--inactivity"], ["--inactivity", "--workflows", OPS], ["ops-check.yml"]]) {
    const f = reply(ALL_ACTIVE);
    const r = await run(argv, f);
    assert.equal(r.code, 1, JSON.stringify(argv));
    assert.equal(f.calls.length, 0, JSON.stringify(argv));
  }
});

// ------------------------------------------------------------- --inactivity

test("--inactivity: a last commit 0 and 44 days old exits 0 after reading the default branch's last commit", async () => {
  for (const d of [0, 1, 30, 44]) {
    const f = commitFetch(daysAgo(d));
    const r = await run(["--inactivity"], f);
    assert.equal(r.code, 0, `${d} days: ${r.log}`);
    assert.ok(!r.lines.some((l) => l.startsWith("WARN") || l.startsWith("FAIL")), r.log);
    assert.ok(r.lines.some((l) => l.includes(String(d))), "the day count is logged");
    assertSafeLog(r.lines);
    assert.equal(f.calls.length, 2);
    assert.equal(new URL(f.calls[0].url).pathname, `/repos/${REPO}`);
    assert.equal(new URL(f.calls[1].url).pathname, `/repos/${REPO}/commits/main`);
    for (const c of f.calls) {
      assert.equal(new URL(c.url).origin, "https://api.github.com");
      assert.equal((c.init.method ?? "GET").toUpperCase(), "GET");
      assert.equal(c.init.redirect, "error");
      assert.equal(new Headers(c.init.headers).get("authorization"), `Bearer ${TOKEN}`);
    }
  }
});

test("--inactivity: the branch name comes from the repository, not a constant", async () => {
  const f = commitFetch(daysAgo(2), "trunk");
  const r = await run(["--inactivity"], f);
  assert.equal(r.code, 0, r.log);
  assert.equal(new URL(f.calls[1].url).pathname, `/repos/${REPO}/commits/trunk`);
});

test("--inactivity: day 45, 59 and later exit 1 with a WARN line that holds the day count", async () => {
  assert.equal((await run(["--inactivity"], commitFetch(daysAgo(44)))).code, 0);
  for (const d of [45, 52, 59, 60, 75]) {
    const r = await run(["--inactivity"], commitFetch(daysAgo(d)));
    assert.equal(r.code, 1, `${d} days`);
    const warn = r.lines.find((l) => l.startsWith("WARN"));
    assert.ok(warn?.includes(`${d} days`), r.log);
    assertSafeLog(r.lines);
  }
});

test("--inactivity: 44 days 23 hours exits 0 and 45 days exactly exits 1", async () => {
  assert.equal((await run(["--inactivity"], commitFetch(daysAgo(44, DAY - 60_000)))).code, 0);
  assert.equal((await run(["--inactivity"], commitFetch(daysAgo(45)))).code, 1);
});

test("--inactivity: an oversize repository or commit body exits 1, even when it would otherwise pass", async () => {
  const pad = "x".repeat(MAX_BODY_BYTES);
  const good = { repo: JSON.stringify({ default_branch: "main" }), commit: JSON.stringify({ commit: { committer: { date: daysAgo(3) } } }) };
  const ok = fakeFetch(({ url }) => new Response(new URL(url).pathname === `/repos/${REPO}` ? good.repo : good.commit, { status: 200 }));
  assert.equal((await run(["--inactivity"], ok)).code, 0);
  for (const big of [
    { repo: JSON.stringify({ default_branch: "main", pad }), commit: good.commit },
    { repo: good.repo, commit: JSON.stringify({ commit: { committer: { date: daysAgo(3) } }, pad }) },
  ]) {
    const f = fakeFetch(({ url }) => new Response(new URL(url).pathname === `/repos/${REPO}` ? big.repo : big.commit, { status: 200 }));
    const r = await run(["--inactivity"], f);
    assert.equal(r.code, 1, r.log);
    assert.ok(r.lines.some((l) => l.startsWith("FAIL")), r.log);
    assertSafeLog(r.lines);
  }
});

test("--inactivity: an unparseable date, a future date, a missing field and an HTTP error each exit 1", async () => {
  assert.equal((await run(["--inactivity"], commitFetch(daysAgo(3)))).code, 0);
  for (const date of ["", "yesterday", "2026-12-09", iso(NOW.getTime() + 60 * 60 * 1000)]) {
    const r = await run(["--inactivity"], commitFetch(date));
    assert.equal(r.code, 1, JSON.stringify(date));
    assert.ok(r.lines.some((l) => l.startsWith("FAIL")), r.log);
    assertSafeLog(r.lines);
  }
  const bodies = [
    { repo: "{}", commit: "{}" },
    { repo: '{"default_branch":""}', commit: "{}" },
    { repo: '{"default_branch":"main"}', commit: "not json" },
    { repo: '{"default_branch":"main"}', commit: '{"commit":{}}' },
    { repo: '{"default_branch":"main"}', commit: '{"commit":{"committer":{"date":12345}}}' },
    { repo: '{"default_branch":"../../x"}', commit: "{}" },
    { repo: "not json", commit: "{}" },
  ];
  for (const b of bodies) {
    const f = fakeFetch(({ url }) => new Response(new URL(url).pathname === `/repos/${REPO}` ? b.repo : b.commit, { status: 200 }));
    const r = await run(["--inactivity"], f);
    assert.equal(r.code, 1, JSON.stringify(b));
    assertSafeLog(r.lines);
  }
  for (const status of [403, 404, 500]) {
    const r = await run(["--inactivity"], fakeFetch(() => new Response("{}", { status })));
    assert.equal(r.code, 1, `HTTP ${status}`);
    assertSafeLog(r.lines);
  }
  const second = fakeFetch(({ url }) =>
    new URL(url).pathname === `/repos/${REPO}` ? new Response('{"default_branch":"main"}') : new Response("{}", { status: 500 }),
  );
  assert.equal((await run(["--inactivity"], second)).code, 1);
  const throws = fakeFetch(() => {
    throw new Error(`offline ${TOKEN}`);
  });
  const t = await run(["--inactivity"], throws);
  assert.equal(t.code, 1);
  assertSafeLog(t.lines);
});

// ------------------------------------------------------------------ the CLI

const script = fileURLToPath(new URL("../schedule-watch.ts", import.meta.url));
function cli(args: string[]) {
  const env = Object.fromEntries(Object.entries(process.env).filter(([k]) => !/^(GITHUB_|GH_)/.test(k)));
  return spawnSync(process.execPath, ["--import", "tsx", script, ...args], { encoding: "utf8", env });
}

test("the script exits 1, with a FAIL line and no request, when it has no token or repository", () => {
  for (const args of [["--workflows", OPS, WEEKLY], ["--inactivity"], []]) {
    const r = cli(args);
    assert.equal(r.status, 1, `${args.join(" ")}: ${r.stdout}${r.stderr}`);
    assert.match(`${r.stdout}${r.stderr}`, /FAIL/);
  }
});

// ------------------------------------------------- the workflow files, statically

const GH_TOKEN_EXPR = `\${{ github.token }}`;
const wf = (name: string) => parse(readFileSync(fileURLToPath(new URL(`../../.github/workflows/${name}`, import.meta.url)), "utf8"));
const hasWrite = (perms: unknown, except: string[] = []): string[] =>
  perms && typeof perms === "object"
    ? Object.entries(perms as Record<string, unknown>)
        .filter(([k, v]) => v === "write" && !except.includes(k))
        .map(([k]) => k)
    : perms === "write-all"
      ? ["write-all"]
      : [];

const normIf = (v: unknown): string => String(v).replace(/^\$\{\{|\}\}$/g, "").replace(/\s+/g, "");
// Returns the run text of the step with id `deps` (the npm ci step), or "" when there is none.
const depsStep = (steps: { id?: string; run?: string }[]): string => steps.find((s) => s.id === "deps")?.run ?? "";

test("ops-check.yml: the job reads contents and actions only, and a step watches weekly.yml even after a failure", () => {
  const w = wf("ops-check.yml");
  assert.deepEqual(w.jobs.check.permissions, { contents: "read", actions: "read" });
  assert.deepEqual(w.permissions, {});
  assert.deepEqual(hasWrite(w.jobs.check.permissions), []);
  const steps = w.jobs.check.steps as { run?: string; if?: string; env?: Record<string, string> }[];
  const watch = steps.filter((s) => /schedule-watch\.ts/.test(s.run ?? ""));
  assert.equal(watch.length, 1, "one schedule-watch step");
  assert.match(watch[0].run ?? "", /--watched-except\s+\.github\/workflows\/ops-check\.yml\s*$/);
  assert.equal(normIf(watch[0].if), "!cancelled()&&steps.deps.outcome=='success'");
  assert.equal(depsStep(steps), "npm ci", "the install step has id deps");
  assert.equal(watch[0].env?.GITHUB_TOKEN, GH_TOKEN_EXPR);
  const ops = steps.findIndex((s) => (s.run ?? "").includes("scripts/ops-check.ts"));
  assert.ok(ops >= 0, "the ops-check call stays");
  assert.ok(steps.findIndex((s) => /schedule-watch\.ts/.test(s.run ?? "")) > ops, "the watch step comes after the ops-check step");
  assert.equal(steps[ops].env?.SUPABASE_URL, `\${{ vars.SUPABASE_URL }}`);
  assert.ok(!JSON.stringify(w).includes("secrets."), "no secret");
});

test("weekly.yml: the inactivity job adds actions: read only, checks the ops-check workflow and the commit age, and notify still files an issue", () => {
  const w = wf("weekly.yml");
  const job = w.jobs.inactivity;
  assert.deepEqual(job.permissions, { contents: "read", actions: "read", issues: "write" });
  assert.deepEqual(hasWrite(job.permissions, ["issues"]), []);
  assert.deepEqual(w.permissions, {});
  const runs = (job.steps as { run?: string; env?: Record<string, string> }[]).map((s) => s.run ?? "").join("\n");
  assert.match(runs, /schedule-watch\.ts\s+--watched-except\s+\.github\/workflows\/weekly\.yml/);
  assert.match(runs, /schedule-watch\.ts\s+--inactivity/);
  assert.match(runs, /gh issue (create|comment)/, "the issue is still filed");
  assert.ok((job.steps as { env?: Record<string, string> }[]).some((s) => s.env?.GITHUB_TOKEN === GH_TOKEN_EXPR));
  assert.deepEqual(w.jobs.notify.needs, ["scan", "inactivity", "desc-check"]);
  assert.equal(w.jobs.notify.if, "failure()");
  assert.deepEqual(w.jobs.notify.permissions, { issues: "write" });
  assert.deepEqual(w.jobs.scan.permissions, { contents: "read" });
});

test("weekly.yml: the day-45 check cannot stop the issue step, the state check always runs, and the run fails at the end", () => {
  const steps = wf("weekly.yml").jobs.inactivity.steps as {
    id?: string;
    if?: string;
    run?: string;
    "continue-on-error"?: boolean;
  }[];
  const age = steps.findIndex((s) => /schedule-watch\.ts\s+--inactivity/.test(s.run ?? ""));
  assert.ok(age >= 0, "the age step exists");
  assert.equal(steps[age].id, "age");
  assert.equal(steps[age]["continue-on-error"], true, "a failed age check must not skip the issue step");
  const issue = steps.findIndex((s) => /gh issue (create|comment)/.test(s.run ?? ""));
  assert.ok(issue > age, "the issue step follows the age step");
  assert.equal(normIf(steps[issue].if), "steps.age.outcome=='failure'");
  // Anyone can open an issue with this title, so only the bot's own issue is reused.
  assert.match(steps[issue].run ?? "", /gh api\b.*issues\?state=open&creator=github-actions%5Bbot%5D/);
  assert.match(steps[issue].run ?? "", /select\(\.pull_request == null and \.title == env\.TITLE\) \| \.number/);
  assert.doesNotMatch(steps[issue].run ?? "", /gh issue list/);
  const state = steps.findIndex((s) => /schedule-watch\.ts\s+--watched-except/.test(s.run ?? ""));
  assert.ok(state > issue, "the state check follows the issue step");
  assert.equal(normIf(steps[state].if), "!cancelled()&&steps.deps.outcome=='success'");
  assert.equal(depsStep(steps), "npm ci --ignore-scripts", "the install step has id deps and runs no install scripts");
  const last = steps.length - 1;
  assert.ok(last > state, "a final step follows the state check");
  assert.equal(normIf(steps[last].if), "always()&&steps.age.outcome=='failure'");
  assert.match(steps[last].run ?? "", /exit 1\s*$/, "the final step fails the run");
});

test("every scheduled workflow checks all the other watched ones, so none is only watched on paper", () => {
  const checked = new Set<string>();
  for (const p of WATCHED) {
    const name = p.split("/").pop() ?? "";
    const jobs = Object.values(wf(name).jobs) as { steps?: { run?: string }[] }[];
    const runs = jobs.flatMap((j) => j.steps ?? []).map((s) => s.run ?? "");
    const m = runs.map((r) => /schedule-watch\.ts\s+--watched-except\s+(\S+)/.exec(r)?.[1]).filter(Boolean);
    assert.deepEqual(m, [p], `${name} calls --watched-except with its own path`);
    for (const other of WATCHED) if (other !== p) checked.add(other);
  }
  assert.deepEqual([...checked].sort(), [...WATCHED].sort());
});

test("both scheduled workflows stay on the watch list, so each is checked by the other", () => {
  assert.deepEqual([...WATCHED].sort(), [OPS, WEEKLY]);
  for (const p of WATCHED) {
    const name = p.split("/").pop() ?? "";
    assert.ok(wf(name).on.schedule, `${name} has a schedule`);
  }
});
