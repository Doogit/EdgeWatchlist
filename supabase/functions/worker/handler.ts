// U1.5 request handler. Pure: the secret and the run function are injected, so
// it needs no env, DB or network in tests.
import { checkSecret } from "../_shared/auth.ts";
import type { RunSummary } from "./loop.ts";

const JSON_HEADERS = { "Content-Type": "application/json" };

// Order: checkSecret first (401 missing or wrong, 500 if no secret configured;
// `run` is never called on a rejection), then method (405 unless POST), then
// run(): 200 with the RunSummary as JSON. If run throws: 500 with the fixed body
// {"error":"worker failed"}; the thrown message is never echoed (it may carry
// a secret) and no response ever contains the expected or supplied secret.
// The message is logged once via opts.log (default console.error), with the
// expected secret and every opts.redact value replaced by "[redacted]".
export async function handle(
  req: Request,
  expectedSecret: string | undefined,
  run: () => Promise<RunSummary>,
  opts: { log?: (line: string) => void; redact?: string[] } = {},
): Promise<Response> {
  const rejected = checkSecret(req, expectedSecret);
  if (rejected) return rejected;
  if (req.method !== "POST") {
    return new Response(JSON.stringify({ error: "method not allowed" }), { status: 405, headers: JSON_HEADERS });
  }
  try {
    return new Response(JSON.stringify(await run()), { status: 200, headers: JSON_HEADERS });
  } catch (e) {
    let line = e instanceof Error ? e.message : String(e);
    for (const secret of [expectedSecret, ...(opts.redact ?? [])]) {
      if (secret) line = line.replaceAll(secret, "[redacted]");
    }
    (opts.log ?? console.error)(line);
    return new Response(JSON.stringify({ error: "worker failed" }), { status: 500, headers: JSON_HEADERS });
  }
}
