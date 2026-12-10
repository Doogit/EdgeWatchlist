// U1.3: shared-secret check for Edge Functions (C20). pg_cron calls each
// function through ops.call_function, which sends the secret from Vault in
// SECRET_HEADER. Every function rejects a call without it.

export const SECRET_HEADER = "x-edge-secret";
export const SECRET_ENV = "EDGE_FUNCTION_SECRET";

const encoder = new TextEncoder();

// Compares every byte up to the longer length, with no early return, so the
// time taken does not show where the values first differ.
function sameBytes(a: string, b: string): boolean {
  const x = encoder.encode(a);
  const y = encoder.encode(b);
  const n = Math.max(x.length, y.length);
  let diff = x.length ^ y.length;
  for (let i = 0; i < n; i++) diff |= (x[i] ?? 0) ^ (y[i] ?? 0);
  return diff === 0;
}

function reject(status: number, message: string): Response {
  return new Response(JSON.stringify({ error: message }), {
    status,
    headers: { "Content-Type": "application/json" },
  });
}

// Returns null if the request carries the expected secret (constant-time
// compare), else the Response to send: 401 for a missing or wrong header, 500
// if no secret is configured (fails closed). No Response echoes either value.
export function checkSecret(req: Request, expected: string | undefined): Response | null {
  if (!expected || expected.trim() === "") return reject(500, "function secret is not configured");
  const supplied = req.headers.get(SECRET_HEADER) ?? "";
  if (!sameBytes(supplied, expected)) return reject(401, "unauthorized");
  return null;
}

export function requireSecret(req: Request): Response | null {
  return checkSecret(req, Deno.env.get(SECRET_ENV));
}
