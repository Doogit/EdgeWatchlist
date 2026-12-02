// U1.5 request handler. STUB from the test stage. Pure: the secret and the run
// function are injected, so it needs no env, DB or network in tests.
import type { RunSummary } from "./loop.ts";

// Order: checkSecret first (401 missing or wrong, 500 if no secret configured;
// `run` is never called on a rejection), then method (405 unless POST), then
// run(): 200 with the RunSummary as JSON. If run throws: 500 with the fixed body
// {"error":"worker failed"}; the thrown message is never echoed (it may carry
// a secret) and no response ever contains the expected or supplied secret.
export function handle(
  _req: Request,
  _expectedSecret: string | undefined,
  _run: () => Promise<RunSummary>,
): Promise<Response> {
  throw new Error("not implemented");
}
