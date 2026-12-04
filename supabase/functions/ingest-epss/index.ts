// U1.6 ingest-epss Edge Function entry. STUB: the build stage wires the real
// Deps, as ingest-cves/index.ts. Needs `[functions.ingest-epss] verify_jwt = false`.
import { SECRET_ENV } from "../_shared/auth.ts";
import { type Db, handle, MAX_IDS } from "./handler.ts";

const notImplemented = (): never => {
  throw new Error("not implemented");
};

const db: Db = { start: notImplemented, heldIds: notImplemented, apply: notImplemented, skip: notImplemented, fail: notImplemented };

Deno.serve((req) =>
  handle(req, {
    secret: Deno.env.get(SECRET_ENV),
    db,
    fetchText: notImplemented,
    log: (line) => console.log(line),
    maxIds: MAX_IDS,
    now: () => performance.now(),
    sleep: (ms) => new Promise((resolve) => setTimeout(resolve, ms)),
  }),
);
