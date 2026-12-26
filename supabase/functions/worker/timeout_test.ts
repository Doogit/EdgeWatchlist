// U7.11 expected behaviour: every worker RPC and Storage call has a bounded timeout, so a hung call cannot hold the
// job lease (and the publish lock) until the 400 s Pro wall clock stops the run. Offline: injected fetches only.
//
// CONTRACT: supabase/functions/worker/timeout.ts
//   export const CALL_TIMEOUT_MS: number   // > 0 and far under the lease
//   export function withTimeout(f: typeof fetch, ms: number): typeof fetch
//     The wrapped fetch passes a signal that aborts after ms (and still honours a caller's own signal, in init or on
//     a Request); a fetch that never answers rejects within about ms.
//   export function rpcClientOptions(f?: typeof fetch, ms?: number)   // supabase-js options; requests use withTimeout
// CONTRACT: supabase/functions/worker/storage.ts
//   makeStorage(o: { ...; timeoutMs?: number }) bounds each put, list and remove request by timeoutMs
//   (default CALL_TIMEOUT_MS); a hung request rejects, and the error never carries the key.
import { createClient } from "npm:@supabase/supabase-js@2.120.1";
import { LEASE_SECONDS } from "./loop.ts";
import { makeStorage } from "./storage.ts";
import { CALL_TIMEOUT_MS, rpcClientOptions, withTimeout } from "./timeout.ts";

const KEY = "sb_secret_test-key-never-logged";
const URL_BASE = "https://example.supabase.co";

// A fetch that never answers; it rejects only when its signal aborts. Records whether a signal was passed.
function hangingFetch(seen: { signal: boolean }[]): typeof fetch {
  return ((_input: string | URL | Request, init: RequestInit = {}) => {
    seen.push({ signal: init.signal instanceof AbortSignal });
    return new Promise<Response>((_resolve, reject) => {
      init.signal?.addEventListener("abort", () => reject(init.signal?.reason ?? new Error("aborted")));
    });
  }) as typeof fetch;
}

// Resolves with the rejection (or "resolved") and the elapsed ms; fails the test if the call outlives limitMs.
async function settleWithin(p: Promise<unknown>, limitMs: number): Promise<{ err: unknown; ms: number }> {
  const t0 = Date.now();
  let timer: ReturnType<typeof setTimeout> | undefined;
  const guard = new Promise<never>((_r, reject) => {
    timer = setTimeout(() => reject(new Error(`call still pending after ${limitMs} ms: no timeout`)), limitMs);
  });
  try {
    await Promise.race([p, guard]);
    return { err: "resolved", ms: Date.now() - t0 };
  } catch (e) {
    if (e instanceof Error && e.message.includes("no timeout")) throw e;
    return { err: e, ms: Date.now() - t0 };
  } finally {
    clearTimeout(timer);
  }
}

Deno.test("TO1 withTimeout aborts a fetch that never answers", async () => {
  const seen: { signal: boolean }[] = [];
  const f = withTimeout(hangingFetch(seen), 50);
  const { err, ms } = await settleWithin(f("https://example.invalid/rest/v1/rpc/claim_jobs", { method: "POST" }), 2000);
  if (err === "resolved") throw new Error("a hung fetch resolved");
  if (ms < 40) throw new Error(`aborted too early: ${ms} ms`);
  if (!seen[0]?.signal) throw new Error("no AbortSignal was passed to the inner fetch");
});

Deno.test("TO2 withTimeout still honours the caller's own signal", async () => {
  const ac = new AbortController();
  const f = withTimeout(hangingFetch([]), 60_000);
  const p = f("https://example.invalid/x", { signal: ac.signal });
  ac.abort(new Error("caller abort"));
  const { err } = await settleWithin(p, 2000);
  if (err === "resolved") throw new Error("an aborted fetch resolved");
});

Deno.test("TO3 withTimeout passes a normal answer through", async () => {
  const ok = (() => Promise.resolve(new Response("{}", { status: 200 }))) as typeof fetch;
  const res = await withTimeout(ok, 1000)("https://example.invalid/x");
  if (res.status !== 200) throw new Error(`status ${res.status}`);
});

Deno.test("TO4 the default call timeout is positive and far under the lease", () => {
  // One hung call ends within CALL_TIMEOUT_MS, so its job fails (and is retried) and the lock is released long
  // before the lease would expire. The 400 s wall clock, under the lease, still bounds a handler's whole run.
  if (!(CALL_TIMEOUT_MS > 0)) throw new Error(`CALL_TIMEOUT_MS ${CALL_TIMEOUT_MS} is not positive`);
  if (CALL_TIMEOUT_MS * 10 > LEASE_SECONDS * 1000) {
    throw new Error(`call timeout ${CALL_TIMEOUT_MS} ms is not far under the ${LEASE_SECONDS} s lease`);
  }
});

Deno.test("TO2b withTimeout honours the signal on a Request input", async () => {
  const ac = new AbortController();
  const p = withTimeout(hangingFetch([]), 60_000)(new Request("https://example.invalid/x", { signal: ac.signal }));
  ac.abort(new Error("caller abort"));
  const { err } = await settleWithin(p, 2000);
  if (err === "resolved") throw new Error("an aborted fetch resolved");
});

Deno.test("TO6 a worker RPC through rpcClientOptions fails when the fetch hangs, and never echoes the key", async () => {
  const seen: { signal: boolean }[] = [];
  const sb = createClient(URL_BASE, KEY, rpcClientOptions(hangingFetch(seen), 50));
  const { err } = await settleWithin(
    (async () => {
      const { error } = await sb.rpc("claim_jobs", {});
      if (error) throw new Error(error.message);
    })(),
    2000,
  );
  if (err === "resolved") throw new Error("a hung RPC resolved with no error");
  if (String(err instanceof Error ? err.message : err).includes(KEY)) throw new Error("the error carries the key");
  if (!seen[0]?.signal) throw new Error("supabase-js did not pass the bounded signal to fetch");
});

for (const [name, call] of [
  ["put", (s: ReturnType<typeof makeStorage>) => s.put("v1/x.json", new Uint8Array([1]), { contentType: "application/json", cacheControl: "no-cache", upsert: false })],
  ["list", (s: ReturnType<typeof makeStorage>) => s.list("v1")],
  ["remove", (s: ReturnType<typeof makeStorage>) => s.remove(["v1/x.json"])],
] as const) {
  Deno.test(`TO5 a hung Storage ${name} rejects after timeoutMs and never echoes the key`, async () => {
    const seen: { signal: boolean }[] = [];
    const s = makeStorage({ url: URL_BASE, key: KEY, bucket: "published", fetch: hangingFetch(seen), timeoutMs: 50 });
    const { err } = await settleWithin(call(s), 2000);
    if (err === "resolved") throw new Error(`a hung ${name} resolved`);
    if (String(err instanceof Error ? err.message : err).includes(KEY)) throw new Error("the error carries the key");
    if (!seen[0]?.signal) throw new Error("no AbortSignal was passed to fetch");
  });
}
