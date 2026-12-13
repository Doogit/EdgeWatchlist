// U3.11 expected behaviour, train keys (F-08, D-67): every catalog lifecycle row's `train` must be a value U3.6's
// trainOf(product, version) returns for a version in that train, or the safe-versions table and the catalog would
// name the same train differently and the row's `eol` would never be attached. The product-level "*" row is exempt.
// scripts/check-train-keys.ts: trainKeyIssues(files) -> [] when every key is one trainOf produces.
import assert from "node:assert/strict";
import { readdirSync, readFileSync } from "node:fs";
import { test } from "node:test";
import { fileURLToPath } from "node:url";

const repoRoot = fileURLToPath(new URL("../../", import.meta.url));
const vendorDir = `${repoRoot}catalog/vendors/`;

interface Api {
  trainKeyIssues: (files: unknown[]) => { vendor: string; product: string; train: string; message: string }[];
}

async function api(): Promise<Partial<Api>> {
  try {
    // A URL, not a literal specifier, so the typecheck passes before the module exists.
    return (await import(new URL("../check-train-keys.ts", import.meta.url).href)) as Partial<Api>;
  } catch {
    return {};
  }
}

const realFiles = (): unknown[] =>
  readdirSync(vendorDir)
    .filter((f) => f.endsWith(".json"))
    .sort()
    .map((f) => JSON.parse(readFileSync(`${vendorDir}${f}`, "utf8")));

const fortinet = () => JSON.parse(readFileSync(`${vendorDir}fortinet.json`, "utf8")) as { vendor: unknown; products: { slug: string }[] };

function withTrains(slug: string, trains: string[], dropPattern = false): unknown[] {
  const f = fortinet();
  const p = f.products.find((x) => x.slug === slug) as Record<string, unknown>;
  assert.ok(p, `fortinet has ${slug}`);
  if (dropPattern) delete p.version_pattern;
  p.trains = trains.map((t) => ({
    train: t,
    eol_date: t === "*" ? null : "2027-01-01",
    status: t === "*" ? "unknown" : "supported",
    source_url: t === "*" ? null : "https://support.fortinet.com/x",
    as_of: "2026-12-01",
  }));
  return [{ vendor: f.vendor, products: [p] }];
}

test("U3.11 every train key in the real catalog is one trainOf produces (none fail; runs with no rows)", async () => {
  const { trainKeyIssues } = await api();
  assert.equal(typeof trainKeyIssues, "function", "scripts/check-train-keys.ts exports trainKeyIssues");
  assert.deepEqual(trainKeyIssues?.(realFiles()), []);
});

test("U3.11 a key trainOf produces passes; the product-level '*' row is exempt", async () => {
  const { trainKeyIssues } = await api();
  assert.equal(typeof trainKeyIssues, "function", "scripts/check-train-keys.ts exports trainKeyIssues");
  assert.deepEqual(trainKeyIssues?.(withTrains("fortios", ["7.4", "7.10", "6.0"])), []);
  assert.deepEqual(trainKeyIssues?.(withTrains("fortios", ["*"])), []);
});

test("U3.11 a key trainOf would not produce fails the train-key test (F-08)", async () => {
  const { trainKeyIssues } = await api();
  assert.equal(typeof trainKeyIssues, "function", "scripts/check-train-keys.ts exports trainKeyIssues");
  for (const bad of ["7", "7.4.1", "v7.4", "7.x", " 7.4", ""]) {
    const issues = trainKeyIssues?.(withTrains("fortios", ["7.4", bad])) ?? [];
    assert.deepEqual(
      issues.map((i) => `${i.product}:${i.train}`),
      [`fortios:${bad}`],
      `train key ${JSON.stringify(bad)} is refused, 7.4 is not`,
    );
  }
});

test("U3.11 a leading-zero key fails when the key without the zero also passes (one train, one spelling; F-08)", async () => {
  const { trainKeyIssues } = await api();
  assert.equal(typeof trainKeyIssues, "function", "scripts/check-train-keys.ts exports trainKeyIssues");
  for (const bad of ["7.04", "07.4"]) {
    const issues = trainKeyIssues?.(withTrains("fortios", ["7.4", bad])) ?? [];
    assert.deepEqual(
      issues.map((i) => `${i.product}:${i.train}`),
      [`fortios:${bad}`],
      `train key ${JSON.stringify(bad)} is refused: FortiOS writes the train 7.4`,
    );
  }
  // pfSense Plus versions are written 23.05: its pattern needs two digits, so 23.5 never passes and 23.05 is canonical.
  const pf = JSON.parse(readFileSync(`${vendorDir}pfsense.json`, "utf8")) as { vendor: unknown; products: Record<string, unknown>[] };
  const plus = pf.products.find((x) => x.slug === "pfsense-plus");
  assert.ok(plus, "pfsense has pfsense-plus");
  plus.trains = [{ train: "23.05", eol_date: "2027-01-01", status: "supported", source_url: "https://x", as_of: "2026-12-01" }];
  assert.deepEqual(trainKeyIssues?.([{ vendor: pf.vendor, products: [plus] }]), []);
});

test("U3.11 a non-'*' train row on a product with no version_pattern fails (trainOf gives no train)", async () => {
  const { trainKeyIssues } = await api();
  assert.equal(typeof trainKeyIssues, "function", "scripts/check-train-keys.ts exports trainKeyIssues");
  const issues = trainKeyIssues?.(withTrains("fortios", ["7.4"], true)) ?? [];
  assert.deepEqual(issues.map((i) => `${i.product}:${i.train}`), ["fortios:7.4"]);
  assert.deepEqual(trainKeyIssues?.(withTrains("fortios", ["*"], true)), [], "a '*' row needs no pattern");
});
