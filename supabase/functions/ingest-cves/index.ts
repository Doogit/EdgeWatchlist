// U1.4 ingest-cves Edge Function entry. STUB from the test stage: the build
// stage wires real Deps (supabase-js service-role client, fetch, console).
// Needs `[functions.ingest-cves] verify_jwt = false` (see 0004_function_auth.sql).
import { handle } from "./handler.ts";

Deno.serve((req) =>
  handle(req, {
    secret: undefined,
    db: {
      start: () => Promise.reject(new Error("not implemented")),
      catalog: () => Promise.reject(new Error("not implemented")),
      apply: () => Promise.reject(new Error("not implemented")),
      fail: () => Promise.reject(new Error("not implemented")),
    },
    fetchText: () => Promise.reject(new Error("not implemented")),
    log: () => {},
    maxItems: 20,
  })
);
