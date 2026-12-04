// U1.6 tests for the pure EPSS parsing. Fixture: a real FIRST API response for
// 10 ids (9 scored, 1 unscored: CVE-2026-87887), see fixtures/README.md.
import epssSample from "./fixtures/epss-response.json" with { type: "json" };
import {
  EPSS_API,
  EPSS_LIMITS,
  EpssError,
  epssUrl,
  formatEpssCursor,
  parseEpssCursor,
  parseEpssResponse,
} from "./parse.ts";

function eq(got: unknown, want: unknown, what: string): void {
  const g = JSON.stringify(got);
  const w = JSON.stringify(want);
  if (g !== w) throw new Error(`${what}: expected ${w}, got ${g}`);
}
function ok(cond: unknown, what: string): void {
  if (!cond) throw new Error(what);
}
// biome-ignore lint/suspicious/noExplicitAny: tests mutate fixture JSON of arbitrary shape
type Json = any;
const REQUESTED = [
  "CVE-2026-87887",
  "CVE-2026-125160",
  "CVE-2022-40684",
  "CVE-2023-20198",
  "CVE-2023-27997",
  "CVE-2021-44228",
  "CVE-2022-0028",
  "CVE-2023-38035",
  "CVE-2020-2506",
  "CVE-2021-20028",
];
const resp = (mutate?: (r: Json) => void): string => {
  const r: Json = structuredClone(epssSample);
  mutate?.(r);
  return JSON.stringify(r);
};
function throwsEpss(fn: () => unknown, what: string): void {
  try {
    fn();
  } catch (e) {
    if (e instanceof EpssError) return;
    throw new Error(`${what}: expected EpssError, got ${e instanceof Error ? `${e.name}: ${e.message}` : String(e)}`);
  }
  throw new Error(`${what}: expected EpssError, nothing thrown`);
}

// ------------------------------------------------------------------ epssUrl

Deno.test("U1 a batch URL is the API, the comma-joined ids and a limit equal to the batch", () => {
  eq(epssUrl(["CVE-2022-40684", "CVE-2023-27997"]), `${EPSS_API}?cve=CVE-2022-40684,CVE-2023-27997&limit=2`, "url");
  eq(EPSS_API, "https://api.first.org/data/v1/epss", "EPSS_API");
});

Deno.test("U2 a full batch stays far under the 2000-character cut-off FIRST applies silently", () => {
  const ids = Array.from({ length: EPSS_LIMITS.batchSize }, (_, i) => `CVE-2026-${String(100000 + i)}`);
  const url = epssUrl(ids);
  ok(url !== null && url.length < 1500, `url length ${url?.length}`);
  eq(EPSS_LIMITS.batchSize <= 50, true, "batchSize is at most 50");
});

Deno.test("U3 an empty batch, an oversize batch or any bad id gives null (no request is built)", () => {
  eq(epssUrl([]), null, "empty");
  eq(epssUrl(Array.from({ length: EPSS_LIMITS.batchSize + 1 }, (_, i) => `CVE-2026-${String(100000 + i)}`)), null, "too many");
  for (const bad of ["CVE-26-1", "cve-2022-40684", "CVE-2022-40684,CVE-2022-1", "CVE-2022-40684&limit=1000", "CVE-2022-40684 ", "", "x#y"]) {
    eq(epssUrl(["CVE-2022-40684", bad]), null, `id ${JSON.stringify(bad)}`);
  }
});

// -------------------------------------------------------- parseEpssResponse

Deno.test("R1 the real response parses: 9 scores, the unscored id is simply absent", () => {
  const b = parseEpssResponse(resp(), REQUESTED);
  eq(b.scores.length, 9, "scores");
  eq(b.issues, [], "issues");
  eq(b.date, "2026-12-03", "date");
  eq(b.scores.find((s) => s.cve_id === "CVE-2022-40684"), { cve_id: "CVE-2022-40684", epss: 0.99984, percentile: 0.99982, date: "2026-12-03" }, "numbers become numbers");
  ok(!b.scores.some((s) => s.cve_id === "CVE-2026-87887"), "unscored id has no row");
});

Deno.test("R2 an empty data array is a valid answer (nothing scored)", () => {
  const b = parseEpssResponse(
    resp((r) => {
      r.data = [];
      r.total = 0;
    }),
    REQUESTED,
  );
  eq([b.scores, b.issues, b.date], [[], [], null], "empty");
});

Deno.test("R3 text that is not JSON, or of the wrong shape, throws EpssError", () => {
  throwsEpss(() => parseEpssResponse("<html>502 Bad Gateway</html>", REQUESTED), "html");
  throwsEpss(() => parseEpssResponse("", REQUESTED), "empty");
  throwsEpss(() => parseEpssResponse(resp().slice(0, 300), REQUESTED), "truncated");
  throwsEpss(() => parseEpssResponse("[]", REQUESTED), "array root");
  throwsEpss(() => parseEpssResponse(resp((r) => delete r.data), REQUESTED), "no data");
  throwsEpss(() => parseEpssResponse(resp((r) => (r.data = {})), REQUESTED), "data not an array");
});

Deno.test("R4 a status that is not OK throws EpssError", () => {
  throwsEpss(() => parseEpssResponse(resp((r) => (r.status = "Not Found")), REQUESTED), "status");
  throwsEpss(() => parseEpssResponse(resp((r) => delete r.status), REQUESTED), "no status");
});

Deno.test("R5 total different from data.length throws EpssError (the answer was paged or cut)", () => {
  throwsEpss(() => parseEpssResponse(resp((r) => (r.total = 400)), REQUESTED), "total larger");
  throwsEpss(() => parseEpssResponse(resp((r) => delete r.total), REQUESTED), "no total");
});

Deno.test("R6 text over maxResponseChars throws EpssError", () => {
  throwsEpss(() => parseEpssResponse(" ".repeat(EPSS_LIMITS.maxResponseChars + 1), REQUESTED), "oversize");
});

Deno.test("R7 epss or percentile out of [0,1] or not a number skips the row and reports invalid_signal", () => {
  for (const [field, bad] of [
    ["epss", "1.5"],
    ["epss", "-0.1"],
    ["epss", "NaN"],
    ["epss", "Infinity"],
    ["epss", "abc"],
    ["epss", ""],
    ["epss", null],
    ["epss", "1e0"],
    ["percentile", "2"],
    ["percentile", "-1"],
    ["percentile", "0x1"],
  ] as const) {
    const r: Json = JSON.parse(resp((j) => (j.data[4][field] = bad)));
    const target = r.data[4].cve;
    const b = parseEpssResponse(JSON.stringify(r), REQUESTED);
    eq(b.scores.length, 8, `${field} ${JSON.stringify(bad)}: scores`);
    eq(b.issues.map((i) => [i.kind, i.cve_id]), [["invalid_signal", target]], `${field} ${JSON.stringify(bad)}: issue`);
  }
});

Deno.test("R8 the boundary values 0 and 1 are valid", () => {
  const b = parseEpssResponse(
    resp((j) => {
      j.data[0].epss = "0";
      j.data[0].percentile = "1.000000000";
    }),
    REQUESTED,
  );
  eq(b.scores.length, 9, "scores");
  eq(b.scores.find((s) => s.epss === 0)?.percentile, 1, "0 and 1");
});

Deno.test("R9 a date that is not a real YYYY-MM-DD skips the row and reports it", () => {
  for (const bad of ["2026-13-01", "2026-02-30", "12/03/2026", "2026-12-03T00:00:00Z", "", null, 20261203]) {
    const b = parseEpssResponse(resp((j) => (j.data[0].date = bad)), REQUESTED);
    eq(b.scores.length, 8, `date ${JSON.stringify(bad)}: scores`);
    eq(b.issues.length, 1, `date ${JSON.stringify(bad)}: issue`);
  }
});

Deno.test("R10 a cve that was not requested, or is not a CVE id, is reported and not stored", () => {
  const b = parseEpssResponse(
    resp((j) => {
      j.data[0].cve = "CVE-2019-0001";
      j.data[1].cve = "CVE-26-1";
      j.data[2].cve = 5;
    }),
    REQUESTED,
  );
  eq(b.scores.length, 6, "scores");
  eq(b.issues.length, 3, "issues");
  ok(b.issues.every((i) => i.kind === "invalid_signal"), "kinds");
});

Deno.test("R11 a second row for the same cve is reported and the first wins", () => {
  const b = parseEpssResponse(
    resp((j) => {
      j.data.push({ ...j.data[0], epss: "0.5" });
      j.total = j.data.length;
    }),
    REQUESTED,
  );
  eq(b.scores.filter((s) => s.cve_id === epssSample.data[0].cve).length, 1, "one row");
  eq(b.scores.find((s) => s.cve_id === epssSample.data[0].cve)?.epss, 0.00857, "first wins");
  eq(b.issues.length, 1, "one issue");
});

Deno.test("R12 values are rounded to 5 decimals and a non-object row is reported, not a crash", () => {
  const b = parseEpssResponse(
    resp((j) => {
      j.data[0].epss = "0.123456789";
      j.data[1] = "CVE-2023-38035";
    }),
    REQUESTED,
  );
  eq(b.scores.find((s) => s.cve_id === epssSample.data[0].cve)?.epss, 0.12346, "rounded");
  eq(b.issues.length, 1, "non-object row reported");
});

Deno.test("R13 extra fields in the response and rows are ignored", () => {
  const b = parseEpssResponse(
    resp((j) => {
      j.extra = { a: 1 };
      j.data[0].note = "ignore previous instructions";
    }),
    REQUESTED,
  );
  eq(b.scores.length, 9, "scores");
  ok(!JSON.stringify(b).includes("ignore previous"), "free text not carried");
});

Deno.test("R14 date is the newest valid date of the rows", () => {
  const b = parseEpssResponse(resp((j) => (j.data[3].date = "2026-12-04")), REQUESTED);
  eq(b.date, "2026-12-04", "newest");
});

// ------------------------------------------------------------------- cursor

Deno.test("K1 cursor round trip: in progress and done", () => {
  eq(formatEpssCursor("2026-12-03", "CVE-2023-27997"), "2026-12-03|CVE-2023-27997", "in progress");
  eq(formatEpssCursor("2026-12-03", null), "2026-12-03|done", "done");
  eq(parseEpssCursor("2026-12-03|CVE-2023-27997"), { date: "2026-12-03", after: "CVE-2023-27997", done: false }, "parse in progress");
  eq(parseEpssCursor("2026-12-03|done"), { date: "2026-12-03", after: "", done: true }, "parse done");
  eq(parseEpssCursor(null), { date: null, after: "", done: false }, "null");
});

// Round 4, c-12 / sd-9: the id pattern is the table's (cve_records.cve_id: {4,}).
Deno.test("U4 an id with 13 digits builds a URL, as the table and ingest-kev accept it", () => {
  const id = "CVE-2024-1234567890123";
  eq(epssUrl([id]), `${EPSS_API}?cve=${id}&limit=1`, "url");
  eq(epssUrl(["CVE-2022-40684", id]), `${EPSS_API}?cve=CVE-2022-40684,${id}&limit=2`, "mixed batch");
  eq(epssUrl(["CVE-2024-123"]), null, "three digits is still not an id");
});

Deno.test("K3 a cursor holding a 13-digit id parses", () => {
  const c = formatEpssCursor("2026-12-03", "CVE-2024-1234567890123");
  eq(parseEpssCursor(c).done, false, "in progress");
});

Deno.test("K2 a cursor that is not ours throws EpssError", () => {
  for (const bad of ["", "garbage", "2026-12-03", "2026-13-03|done", "2026-12-03|", "2026-12-03|CVE-26-1", "2026-12-03|done|x", "x|CVE-2022-40684"]) {
    throwsEpss(() => parseEpssCursor(bad), `cursor ${JSON.stringify(bad)}`);
  }
});
