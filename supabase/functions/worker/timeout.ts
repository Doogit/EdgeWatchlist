// U7.11: a bound on each worker RPC and Storage call, so a hung call cannot hold the job lease and the publish lock
// until the 400 s Pro wall clock stops the run. 25 s is the per-call bound the ingest functions already use
// (RPC_TIMEOUT_MS); PostgREST's own 8 s statement_timeout (authenticator role) ends a slow RPC well before it.
// A timed-out call rejects like any failed call: the job fails and is retried, or its lease expires.
export const CALL_TIMEOUT_MS = 25_000;

/** Wraps fetch so each request aborts after ms; a caller's own signal (in init or on a Request) still aborts it too. */
export function withTimeout(f: typeof fetch, ms: number): typeof fetch {
  return ((input: string | URL | Request, init: RequestInit = {}) => {
    const own = init.signal ?? (input instanceof Request ? input.signal : undefined);
    const t = AbortSignal.timeout(ms);
    return f(input, { ...init, signal: own ? AbortSignal.any([own, t]) : t });
  }) as typeof fetch;
}

/** The supabase-js client options the worker uses: every request through a bounded fetch. */
export function rpcClientOptions(f: typeof fetch = fetch, ms: number = CALL_TIMEOUT_MS) {
  return {
    auth: { persistSession: false, autoRefreshToken: false },
    global: { fetch: withTimeout(f, ms) },
  };
}
