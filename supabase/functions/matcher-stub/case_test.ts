import { BOUNDARY_CASES, EXPECTED, run, verdictFor } from "./case.ts";

Deno.test("matcher stub returns the expected verdict", () => {
  const r = run();
  if (r.verdict !== EXPECTED || !r.match) throw new Error(`expected ${EXPECTED}, got ${r.verdict}`);
});

Deno.test("matcher stub honours the bounded range", () => {
  for (const c of BOUNDARY_CASES) {
    const got = verdictFor(c.version);
    if (got !== c.expected) throw new Error(`${c.version}: expected ${c.expected}, got ${got}`);
  }
});
