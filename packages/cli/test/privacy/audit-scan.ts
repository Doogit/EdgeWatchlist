// Review r5 M1: runs after the *.net.test.ts files, in its own deno test, with read access to the
// audit log only. Not a *.test.ts name, so the plain test step does not pick it up (README.md).
import { strict as assert } from "node:assert";
import { AUDIT_LOG, scanWholeLog } from "./recorder.ts";

Deno.test("the whole permission audit log has no attempt outside a checked recorder window", () => {
  assert.deepEqual(scanWholeLog(Deno.readTextFileSync(AUDIT_LOG)), []);
});
