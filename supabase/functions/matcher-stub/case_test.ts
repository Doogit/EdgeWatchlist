import { EXPECTED, run } from "./case.ts";

Deno.test("matcher stub returns the expected verdict", () => {
  const r = run();
  if (r.verdict !== EXPECTED || !r.match) throw new Error(`expected ${EXPECTED}, got ${r.verdict}`);
});
