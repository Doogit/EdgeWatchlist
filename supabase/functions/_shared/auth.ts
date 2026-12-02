// U1.3: shared-secret check for Edge Functions (C20). pg_cron calls each
// function through ops.call_function, which sends the secret from Vault in
// SECRET_HEADER. Every function rejects a call without it.
// STUB: the test stage wrote this; the build stage implements it.

export const SECRET_HEADER = "x-edge-secret";
export const SECRET_ENV = "EDGE_FUNCTION_SECRET";

// Returns null if the request carries the expected secret (constant-time
// compare), else the Response to send: 401 for a missing or wrong header, 500
// if no secret is configured (fails closed). No Response echoes either value.
export function checkSecret(_req: Request, _expected: string | undefined): Response | null {
  throw new Error("not implemented");
}

export function requireSecret(_req: Request): Response | null {
  throw new Error("not implemented");
}
