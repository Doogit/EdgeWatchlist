// U1.6 ingest-kev Edge Function entry. STUB: the build stage wires the real
// Deps (PostgREST RPCs with the service-role key, fetch with redirect: "error",
// a streamed size cap and AbortSignal.timeout, console), as ingest-cves/index.ts.
// Needs `[functions.ingest-kev] verify_jwt = false` (see 0004_function_auth.sql).
import { SECRET_ENV } from "../_shared/auth.ts";
import { type Db, handle, MAX_PULL_INS } from "./handler.ts";

const notImplemented = (): never => {
  throw new Error("not implemented");
};

const db: Db = { start: notImplemented, catalog: notImplemented, held: notImplemented, apply: notImplemented, skip: notImplemented, fail: notImplemented };

Deno.serve((req) =>
  handle(req, {
    secret: Deno.env.get(SECRET_ENV),
    db,
    fetchText: notImplemented,
    log: (line) => console.log(line),
    maxPullIns: MAX_PULL_INS,
    now: () => performance.now(),
    sleep: (ms) => new Promise((resolve) => setTimeout(resolve, ms)),
  }),
);
