// U1.8 ops-status Edge Function. Public (verify_jwt = false, no secret): it
// returns one snapshot row of timestamps and counts. The read uses the function's
// own service role key, which is never logged or returned. See handler.ts.
import { createClient } from "npm:@supabase/supabase-js@2.120.1";
import { FAILED_BODY, handle, makeReader, type ReadSnapshot, type SnapshotClient } from "./handler.ts";

function reader(): ReadSnapshot {
  const url = Deno.env.get("SUPABASE_URL");
  const key = Deno.env.get("SUPABASE_SERVICE_ROLE_KEY");
  if (!url || !key) throw new Error("Supabase env is not configured");
  const sb = createClient(url, key, { auth: { persistSession: false, autoRefreshToken: false } });
  // supabase-js's generic types are too deep to check against the narrow shape.
  return makeReader(sb as unknown as SnapshotClient);
}

Deno.serve((req) => {
  let read: ReadSnapshot;
  try {
    read = reader();
  } catch {
    console.error("ops-status: not configured");
    return new Response(FAILED_BODY, { status: 503, headers: { "Content-Type": "application/json", "Cache-Control": "no-store" } });
  }
  return handle(req, read);
});
