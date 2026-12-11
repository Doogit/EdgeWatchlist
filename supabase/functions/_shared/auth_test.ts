// U1.3 tests for the shared-secret check. Run with:
//   deno test --allow-env=EDGE_FUNCTION_SECRET supabase/functions/_shared/
// The secret below is a fake test value, not a real secret.
import { checkSecret, requireSecret, SECRET_ENV, SECRET_HEADER } from "./auth.ts";

const SECRET = "test-only-not-a-secret-u13-deno";

function req(value?: string): Request {
  const headers = new Headers();
  if (value !== undefined) headers.set(SECRET_HEADER, value);
  return new Request("http://127.0.0.1:54321/functions/v1/ingest-cves", { method: "POST", headers });
}

function expectStatus(got: Response | null, status: number, what: string): Response {
  if (got === null) throw new Error(`${what}: expected a ${status} Response, got null (accepted)`);
  if (got.status !== status) throw new Error(`${what}: expected status ${status}, got ${got.status}`);
  return got;
}

Deno.test("P1 correct header and expected secret are accepted (null)", () => {
  const got = checkSecret(req(SECRET), SECRET);
  if (got !== null) throw new Error(`expected null, got status ${got.status}`);
});

Deno.test("N1 a request without the header is rejected with 401", () => {
  expectStatus(checkSecret(req(), SECRET), 401, "no header");
});

Deno.test("N2 a wrong header value is rejected with 401", () => {
  expectStatus(checkSecret(req("test-only-wrong-value"), SECRET), 401, "wrong value");
});

Deno.test("N3 an empty header value is rejected with 401 when a secret is configured", () => {
  expectStatus(checkSecret(req(""), SECRET), 401, "empty header");
});

Deno.test("N4 an unset expected secret fails closed with 500, whatever the header", () => {
  expectStatus(checkSecret(req(), undefined), 500, "unset, no header");
  expectStatus(checkSecret(req("anything"), undefined), 500, "unset, some header");
  expectStatus(checkSecret(req(""), undefined), 500, "unset, empty header");
});

Deno.test("N5 an empty expected secret fails closed with 500, even for an empty header", () => {
  expectStatus(checkSecret(req(), ""), 500, "empty secret, no header");
  expectStatus(checkSecret(req(""), ""), 500, "empty secret, empty header");
  expectStatus(checkSecret(req("anything"), ""), 500, "empty secret, some header");
});

Deno.test("N5b a whitespace-only expected secret fails closed with 500", () => {
  expectStatus(checkSecret(req(), "   "), 500, "blank secret, no header");
  expectStatus(checkSecret(req(""), " \t "), 500, "blank secret, empty header");
});

Deno.test("N6 no rejection echoes the expected secret or the supplied header value", async () => {
  const supplied = "test-only-supplied-value-u13";
  const cases: [Response | null, string][] = [
    [checkSecret(req(), SECRET), "no header"],
    [checkSecret(req(supplied), SECRET), "wrong value"],
    [checkSecret(req(SECRET.slice(0, -1)), SECRET), "prefix"],
    [checkSecret(req(supplied), undefined), "unset secret"],
    [checkSecret(req(supplied), ""), "empty secret"],
  ];
  for (const [res, what] of cases) {
    if (res === null) throw new Error(`${what}: expected a rejection, got null`);
    const body = await res.text();
    const headerText = [...res.headers].map(([k, v]) => `${k}: ${v}`).join("\n");
    for (const needle of [SECRET, supplied, SECRET.slice(0, -1)]) {
      if (body.includes(needle)) throw new Error(`${what}: body contains a secret or supplied value`);
      if (headerText.includes(needle)) throw new Error(`${what}: headers contain a secret or supplied value`);
    }
  }
});

Deno.test("N7 a prefix of the secret and the secret plus one char are rejected with 401", () => {
  expectStatus(checkSecret(req(SECRET.slice(0, -1)), SECRET), 401, "prefix");
  expectStatus(checkSecret(req(SECRET.slice(0, 1)), SECRET), 401, "one-char prefix");
  expectStatus(checkSecret(req(`${SECRET}x`), SECRET), 401, "secret plus one char");
});

Deno.test("P2 requireSecret reads EDGE_FUNCTION_SECRET from the environment", () => {
  if (SECRET_ENV !== "EDGE_FUNCTION_SECRET") throw new Error(`SECRET_ENV is ${SECRET_ENV}`);
  const before = Deno.env.get(SECRET_ENV);
  try {
    Deno.env.set(SECRET_ENV, SECRET);
    const ok = requireSecret(req(SECRET));
    if (ok !== null) throw new Error(`env secret set: expected null, got status ${ok.status}`);
    expectStatus(requireSecret(req("test-only-wrong-value")), 401, "env secret set, wrong value");
    Deno.env.delete(SECRET_ENV);
    expectStatus(requireSecret(req(SECRET)), 500, "env secret unset");
  } finally {
    if (before === undefined) Deno.env.delete(SECRET_ENV);
    else Deno.env.set(SECRET_ENV, before);
  }
});
