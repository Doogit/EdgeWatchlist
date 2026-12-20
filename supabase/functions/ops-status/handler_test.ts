// U1.8 tests for the ops-status handler. Offline, no DB, no env.
// Run: deno test --allow-env=EDGE_FUNCTION_SECRET supabase/functions/ops-status/
// The values below are fake test values.
import {
  FAILED_BODY,
  handle,
  makeReader,
  type ReadSnapshot,
  SCHEMA_VERSION,
  SNAPSHOT_FIELDS,
  SNAPSHOT_TABLE,
  type Snapshot,
  type SnapshotClient,
} from "./handler.ts";

// `satisfies`, not a cast, so a field later added to Snapshot but missing here is a type error.
const ROW = {
  generated_at: "2026-12-03T06:00:00+00:00",
  cvelist_last_ok_at: "2026-12-03T05:45:12.345+00:00",
  kev_last_ok_at: null,
  epss_last_ok_at: null,
  alias_reconcile_last_ok_at: "2026-12-03T05:49:00+00:00",
  failed_jobs: 0,
  function_failures: 2,
  unmapped_over_24h: 3,
  cvelist_data_lag_seconds: 4321,
  held_jobs: 0,
  oldest_held_at: null,
  queue_depth: 0,
  oldest_pending_at: null,
  stuck_running_jobs: 0,
  kev_not_pulled_in_over_24h: [],
  kev_not_pulled_in_bad_ids: 0,
  oldest_unpublished_at: null,
  index_last_at: "2026-12-03T05:50:00+00:00",
  unparsed_version_over_24h: 354,
  vendor_near_miss_over_24h: 206,
  invalid_record_over_24h: 8,
  invalid_signal_over_24h: 0,
  record_fetch_failed_over_24h: 0,
  other_issues_over_24h: 0,
  database_bytes: 1_234_567_890,
  wal_bytes: 33_554_432,
  custom_login_roles: 0,
} satisfies Snapshot;
const URL_BASE = "http://localhost/functions/v1/ops-status";

// Object keys are sorted before comparing, so field order does not matter.
function canon(v: unknown): string {
  return JSON.stringify(v, (_k, x) =>
    x && typeof x === "object" && !Array.isArray(x)
      ? Object.fromEntries(Object.entries(x).sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0)))
      : x);
}

function eq<T>(got: T, want: T, what: string): void {
  const a = canon(got);
  const b = canon(want);
  if (a !== b) throw new Error(`${what}: expected ${b}, got ${a}`);
}
function ok(cond: unknown, what: string): void {
  if (!cond) throw new Error(what);
}

// A reader that records how often, and with which arguments, it was called.
function reader(result: () => Promise<Snapshot | null>): ReadSnapshot & { calls: unknown[][] } {
  const calls: unknown[][] = [];
  const f = ((...args: unknown[]) => {
    calls.push(args);
    return result();
  }) as ReadSnapshot & { calls: unknown[][] };
  f.calls = calls;
  return f;
}

Deno.test("GET returns the snapshot row as JSON with schema_version", async () => {
  const read = reader(() => Promise.resolve({ ...ROW }));
  const res = await handle(new Request(URL_BASE), read);
  eq(res.status, 200, "status");
  eq(await res.json(), { schema_version: SCHEMA_VERSION, ...ROW }, "body");
  eq(read.calls.length, 1, "one read");
  ok((res.headers.get("content-type") ?? "").startsWith("application/json"), "content-type is JSON");
  eq(res.headers.get("cache-control"), "no-store", "cache-control");
});

Deno.test("U2.1 P8 the served snapshot fields include unmapped_over_24h and keep the old ones (add only)", async () => {
  const fields: readonly string[] = SNAPSHOT_FIELDS;
  for (const f of ["generated_at", "cvelist_last_ok_at", "kev_last_ok_at", "epss_last_ok_at", "failed_jobs", "function_failures"]) {
    ok(fields.includes(f), `${f} is still served`);
  }
  ok(fields.includes("unmapped_over_24h"), "unmapped_over_24h is served");
  const res = await handle(new Request(URL_BASE), reader(() => Promise.resolve({ ...ROW })));
  const body = await res.json();
  eq(body.unmapped_over_24h, 3, "unmapped_over_24h in the body");
});

Deno.test("R4-5 the served snapshot fields include alias_reconcile_last_ok_at (add only)", async () => {
  const fields: readonly string[] = SNAPSHOT_FIELDS;
  ok(fields.includes("alias_reconcile_last_ok_at"), "alias_reconcile_last_ok_at is served");
  for (const f of ["epss_last_ok_at", "unmapped_over_24h", "failed_jobs"]) ok(fields.includes(f), `${f} is still served`);
  const res = await handle(new Request(URL_BASE), reader(() => Promise.resolve({ ...ROW })));
  const body = await res.json();
  eq(body.alias_reconcile_last_ok_at, "2026-12-03T05:49:00+00:00", "alias_reconcile_last_ok_at in the body");
  const nul = await handle(
    new Request(URL_BASE),
    reader(() => Promise.resolve({ ...ROW, alias_reconcile_last_ok_at: null })),
  );
  eq((await nul.json()).alias_reconcile_last_ok_at, null, "a null last_ok_at is served as null");
});

Deno.test("D2 the body is schema_version 1.6 (1.1 added cvelist_data_lag_seconds, 1.2 the queue fields, 1.3 kev_not_pulled_in_over_24h, 1.4 the U7.4 fields, 1.5 the U7.10 disk fields, 1.6 custom_login_roles) and serves cvelist_data_lag_seconds (add only)", async () => {
  eq(SCHEMA_VERSION, "1.6", "schema_version after the additive fields");
  const fields: readonly string[] = SNAPSHOT_FIELDS;
  ok(fields.includes("cvelist_data_lag_seconds"), "cvelist_data_lag_seconds is served");
  for (const f of ["cvelist_last_ok_at", "alias_reconcile_last_ok_at", "unmapped_over_24h", "failed_jobs"]) {
    ok(fields.includes(f), `${f} is still served`);
  }
  const res = await handle(new Request(URL_BASE), reader(() => Promise.resolve({ ...ROW })));
  const body = await res.json();
  eq(body.schema_version, "1.6", "schema_version in the body");
  eq(body.cvelist_data_lag_seconds, 4321, "cvelist_data_lag_seconds in the body");
});

Deno.test("D2 a null cvelist_data_lag_seconds (never measured) and a zero are served as they are", async () => {
  const nul = await handle(
    new Request(URL_BASE),
    reader(() => Promise.resolve({ ...ROW, cvelist_data_lag_seconds: null })),
  );
  eq((await nul.json()).cvelist_data_lag_seconds, null, "null is served as null, not dropped or defaulted");
  const zero = await handle(
    new Request(URL_BASE),
    reader(() => Promise.resolve({ ...ROW, cvelist_data_lag_seconds: 0 })),
  );
  eq((await zero.json()).cvelist_data_lag_seconds, 0, "0 is served as 0");
});

// U3.7 (nits 310, 367, 382, 988, 1020): schema 1.2 (additive) serves the queue fields 0022 adds to ops_status.
const U37 = ["held_jobs", "oldest_held_at", "queue_depth", "oldest_pending_at", "stuck_running_jobs"];
Deno.test("U3.7 SNAPSHOT_FIELDS adds held_jobs, oldest_held_at, queue_depth, oldest_pending_at and stuck_running_jobs (add only), served as they are", async () => {
  const fields: readonly string[] = SNAPSHOT_FIELDS;
  for (const f of U37) ok(fields.includes(f), `${f} is served`);
  for (const f of ["cvelist_data_lag_seconds", "failed_jobs", "unmapped_over_24h"]) ok(fields.includes(f), `${f} is still served`);
  const row = { ...ROW, held_jobs: 0, oldest_held_at: null, queue_depth: 7, oldest_pending_at: "2026-12-03T05:30:00+00:00", stuck_running_jobs: 1 } as unknown as Snapshot;
  const body = await (await handle(new Request(URL_BASE), reader(() => Promise.resolve(row)))).json();
  eq([body.held_jobs, body.oldest_held_at, body.queue_depth, body.oldest_pending_at, body.stuck_running_jobs],
    [0, null, 7, "2026-12-03T05:30:00+00:00", 1], "the new fields in the body");
});

// ops-status 1.3 (additive): the CVE ids of KEV records not pulled in for over 24 hours, a list served as stored.
Deno.test("1.3 SNAPSHOT_FIELDS adds kev_not_pulled_in_over_24h (add only); the list and an empty list are served as they are", async () => {
  const fields: readonly string[] = SNAPSHOT_FIELDS;
  ok(fields.includes("kev_not_pulled_in_over_24h"), "kev_not_pulled_in_over_24h is served");
  for (const f of [...U37, "cvelist_data_lag_seconds", "unmapped_over_24h"]) ok(fields.includes(f), `${f} is still served`);
  const ids = ["CVE-2008-4128", "CVE-2010-5330"];
  const body = await (await handle(new Request(URL_BASE), reader(() => Promise.resolve({ ...ROW, kev_not_pulled_in_over_24h: ids })))).json();
  eq(body.kev_not_pulled_in_over_24h, ids, "the list in the body, in order");
  const empty = await (await handle(new Request(URL_BASE), reader(() => Promise.resolve({ ...ROW })))).json();
  eq(empty.kev_not_pulled_in_over_24h, [], "an empty list is served as [], not dropped");
});

// 1.3 also serves the count of such issues whose cve_id is not a CVE id (the list leaves them out; rule 2).
Deno.test("1.3 SNAPSHOT_FIELDS adds kev_not_pulled_in_bad_ids, served as stored (0 included)", async () => {
  const fields: readonly string[] = SNAPSHOT_FIELDS;
  ok(fields.includes("kev_not_pulled_in_bad_ids"), "kev_not_pulled_in_bad_ids is served");
  const body = await (await handle(new Request(URL_BASE), reader(() => Promise.resolve({ ...ROW, kev_not_pulled_in_bad_ids: 3 })))).json();
  eq(body.kev_not_pulled_in_bad_ids, 3, "the count in the body");
  const zero = await (await handle(new Request(URL_BASE), reader(() => Promise.resolve({ ...ROW })))).json();
  eq(zero.kev_not_pulled_in_bad_ids, 0, "0 is served as 0");
});

// ops-status 1.4 (U7.4, 0027, additive): the oldest unpublished change, the newest index, and the open issue counts
// over 24 hours by kind. Served as stored; null and 0 included.
const U74 = [
  "oldest_unpublished_at",
  "index_last_at",
  "unparsed_version_over_24h",
  "vendor_near_miss_over_24h",
  "invalid_record_over_24h",
  "invalid_signal_over_24h",
  "record_fetch_failed_over_24h",
  "other_issues_over_24h",
];
Deno.test("1.4 SNAPSHOT_FIELDS adds the eight U7.4 fields (add only), served as stored", async () => {
  const fields: readonly string[] = SNAPSHOT_FIELDS;
  for (const f of U74) ok(fields.includes(f), `${f} is served`);
  for (const f of [...U37, "kev_not_pulled_in_over_24h", "kev_not_pulled_in_bad_ids", "kev_last_ok_at", "epss_last_ok_at"]) {
    ok(fields.includes(f), `${f} is still served`);
  }
  eq(fields.slice(-U74.length - 3, -3), U74, "the new fields are appended, the old order kept");
  const body = await (await handle(new Request(URL_BASE), reader(() => Promise.resolve({ ...ROW })))).json();
  eq(U74.map((f) => body[f]), [null, "2026-12-03T05:50:00+00:00", 354, 206, 8, 0, 0, 0], "the new fields in the body");
  const late = await (
    await handle(
      new Request(URL_BASE),
      reader(() => Promise.resolve({ ...ROW, oldest_unpublished_at: "2026-12-03T03:00:00+00:00", index_last_at: null, other_issues_over_24h: 2 })),
    )
  ).json();
  eq([late.oldest_unpublished_at, late.index_last_at, late.other_issues_over_24h], ["2026-12-03T03:00:00+00:00", null, 2], "set values and a null index served as they are");
});

// ops-status 1.5 (U7.10, 0028, additive): database_bytes (all databases) and wal_bytes (pg_wal), integers or null.
Deno.test("1.5 SNAPSHOT_FIELDS keeps database_bytes and wal_bytes in order; values and null are served as stored", async () => {
  const fields: readonly string[] = SNAPSHOT_FIELDS;
  eq(fields.slice(-3, -1), ["database_bytes", "wal_bytes"], "old order kept before 1.6 field");
  const body = await (await handle(new Request(URL_BASE), reader(() => Promise.resolve({ ...ROW })))).json();
  eq([body.database_bytes, body.wal_bytes], [1_234_567_890, 33_554_432], "the new fields in the body");
  const nul = await (
    await handle(new Request(URL_BASE), reader(() => Promise.resolve({ ...ROW, database_bytes: null, wal_bytes: null })))
  ).json();
  eq([nul.database_bytes, nul.wal_bytes], [null, null], "null (not measured) is served as null, not dropped");
});

// ops-status 1.6 (U7.3e, 0029, additive): custom_login_roles, non-null integer >= 0 (no role names).
Deno.test("1.6 SNAPSHOT_FIELDS ends with custom_login_roles; 0 and positive counts are served as stored; key set is exact", async () => {
  eq(SCHEMA_VERSION, "1.6", "schema_version after U7.3e");
  const fields: readonly string[] = SNAPSHOT_FIELDS;
  eq(fields.at(-1), "custom_login_roles", "appended last, old order kept");
  const zero = await (await handle(new Request(URL_BASE), reader(() => Promise.resolve({ ...ROW })))).json();
  eq(zero.custom_login_roles, 0, "0 is served as 0");
  eq(Object.keys(zero).sort(), ["schema_version", ...fields].sort(), "the 1.6 key set is schema_version plus SNAPSHOT_FIELDS");
  const pos = await (
    await handle(new Request(URL_BASE), reader(() => Promise.resolve({ ...ROW, custom_login_roles: 2 })))
  ).json();
  eq(pos.custom_login_roles, 2, "positive count served as stored");
});

Deno.test("GET serves only the known snapshot fields, never an extra column", async () => {
  const read = reader(() =>
    Promise.resolve({ ...ROW, last_error: "boom: secret-u18", payload: { a: 1 } } as unknown as Snapshot)
  );
  const res = await handle(new Request(URL_BASE), read);
  const body = await res.json();
  eq(Object.keys(body).sort(), ["schema_version", ...SNAPSHOT_FIELDS].sort(), "keys");
});

Deno.test("POST gets 405 and reads nothing", async () => {
  const read = reader(() => Promise.resolve(ROW));
  const res = await handle(new Request(URL_BASE, { method: "POST", body: "{}" }), read);
  eq(res.status, 405, "status");
  eq(read.calls.length, 0, "no read");
  await res.body?.cancel();
});

Deno.test("every method other than GET gets 405 and reads nothing", async () => {
  for (const method of ["PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"]) {
    const read = reader(() => Promise.resolve(ROW));
    const res = await handle(new Request(URL_BASE, { method }), read);
    eq(res.status, 405, `${method} status`);
    eq(read.calls.length, 0, `${method} reads nothing`);
    await res.body?.cancel();
  }
});

Deno.test("an internal error gives the fixed 503 body with no detail", async () => {
  const logged: string[] = [];
  const read = reader(() => Promise.reject(new Error("connect failed: key sb_secret_fake_u18 at db.internal:5432")));
  const res = await handle(new Request(URL_BASE), read, { log: (l) => logged.push(l) });
  eq(res.status, 503, "status");
  eq(await res.text(), FAILED_BODY, "body");
  eq(FAILED_BODY, '{"error":"status unavailable"}', "the fixed body");
  for (const l of logged) ok(!l.includes("sb_secret_fake_u18"), "the log does not carry the key-like text");
});

Deno.test("a missing snapshot row gives the fixed 503 body", async () => {
  const res = await handle(new Request(URL_BASE), reader(() => Promise.resolve(null)));
  eq(res.status, 503, "status");
  eq(await res.text(), FAILED_BODY, "body");
});

Deno.test("no parameter, header or body changes the query", async () => {
  const requests = [
    new Request(URL_BASE),
    new Request(`${URL_BASE}?id=2&select=*&order=generated_at.desc&limit=1000`),
    new Request(`${URL_BASE}?since=1970-01-01&window=100 years`),
    new Request(URL_BASE, {
      headers: {
        Authorization: "Bearer fake-u18",
        apikey: "fake-u18",
        Range: "0-1000",
        Prefer: "count=exact",
        "Accept-Profile": "ops",
        "x-edge-secret": "fake-u18",
      },
    }),
  ];
  const bodies: string[] = [];
  for (const req of requests) {
    const read = reader(() => Promise.resolve({ ...ROW }));
    const res = await handle(req, read);
    eq(res.status, 200, `status for ${req.url}`);
    eq(read.calls, [[]], `one read with no arguments for ${req.url}`);
    bodies.push(await res.text());
  }
  for (const b of bodies) eq(b, bodies[0], "same body for every request");
});

// A chainable fake of the supabase-js query builder that records each step.
function fakeClient(answer: { data: Record<string, unknown> | null; error: { message: string } | null }) {
  const steps: unknown[][] = [];
  const client: SnapshotClient = {
    from(table) {
      steps.push(["from", table]);
      return {
        select(columns) {
          steps.push(["select", columns]);
          return {
            eq(column, value) {
              steps.push(["eq", column, value]);
              return {
                maybeSingle() {
                  steps.push(["maybeSingle"]);
                  return Promise.resolve(answer);
                },
              };
            },
          };
        },
      };
    },
  };
  return { client, steps };
}

Deno.test("makeReader reads ops_status row 1 with the fixed column list", async () => {
  const { client, steps } = fakeClient({ data: { ...ROW }, error: null });
  const got = await makeReader(client)();
  eq(steps, [["from", SNAPSHOT_TABLE], ["select", SNAPSHOT_FIELDS.join(",")], ["eq", "id", 1], ["maybeSingle"]], "query");
  eq(SNAPSHOT_TABLE, "ops_status", "table");
  eq(got, ROW, "row");
});

Deno.test("makeReader returns null when there is no row", async () => {
  const { client } = fakeClient({ data: null, error: null });
  eq(await makeReader(client)(), null, "row");
});

Deno.test("a query error becomes the fixed 503", async () => {
  const { client } = fakeClient({ data: null, error: { message: "permission denied for table ops_status" } });
  const read = makeReader(client);
  let threw = false;
  try {
    await read();
  } catch {
    threw = true;
  }
  ok(threw, "makeReader throws on a query error");
  const res = await handle(new Request(URL_BASE), read, { log: () => {} });
  eq(res.status, 503, "status");
  eq(await res.text(), FAILED_BODY, "body");
});
