import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { readdirSync } from "node:fs";
import { test } from "node:test";
import { fileURLToPath } from "node:url";
import { checkDir, checkFile } from "../check-workflows.ts";

const fx = fileURLToPath(new URL("./fixtures/", import.meta.url));
const script = fileURLToPath(new URL("../check-workflows.ts", import.meta.url));

const expectFail: Record<string, number> = {
  "fail-tag-pin.yml": 1,
  "fail-short-sha.yml": 1,
  "fail-docker-tag.yml": 1,
  "fail-service-role-no-env.yml": 2,
  "fail-service-role-bracket.yml": 2,
  "fail-service-role-workflow-level.yml": 2,
  "fail-wrong-db-url.yml": 3,
  "fail-unparseable.yml": 0,
};

for (const [name, rule] of Object.entries(expectFail)) {
  test(`${name} fails with rule ${rule}`, () => {
    const v = checkFile(fx + name);
    assert.ok(v.length > 0, "expected a violation");
    assert.ok(
      v.every((x) => x.rule === rule),
      JSON.stringify(v),
    );
    assert.equal(v[0].file, name);
  });
}

for (const name of readdirSync(fx).filter((n) => n.startsWith("pass-"))) {
  test(`${name} passes`, () => {
    assert.deepEqual(checkFile(fx + name), []);
  });
}

test("every fail fixture is covered by the table", () => {
  const onDisk = readdirSync(fx)
    .filter((n) => n.startsWith("fail-"))
    .sort();
  assert.deepEqual(onDisk, Object.keys(expectFail).sort());
});

test("checkDir counts files and aggregates violations", () => {
  const r = checkDir(fx);
  assert.equal(r.files, readdirSync(fx).length);
  assert.ok(r.violations.length >= Object.keys(expectFail).length);
});

test("missing dir checks 0 files and passes", () => {
  assert.deepEqual(checkDir(fx + "nope"), { files: 0, violations: [] });
});

test("CLI exits 1 with one line per violation, 0 when clean", () => {
  const bad = spawnSync(process.execPath, ["--import", "tsx", script, fx], { encoding: "utf8" });
  assert.equal(bad.status, 1);
  assert.match(bad.stderr, /fail-wrong-db-url\.yml: job ops: rule 3:/);
  const clean = spawnSync(process.execPath, ["--import", "tsx", script, fx + "nope"], { encoding: "utf8" });
  assert.equal(clean.status, 0);
  assert.match(clean.stdout, /checked 0 files/);
});
