// U2.4: pins the K-CATALOG panel's reviewed version_pattern and version_hint values
// (docs/reviews/2026-12-05-k-catalog-panel.md sections 2 and 3, and
// docs/reviews/2026-12-07-bg-fullfill-cp5.md) into catalog/vendors/*.json.
// Written before the data change: the value tests are red until the catalog carries them.
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "node:test";
import { fileURLToPath } from "node:url";
import { checkCatalog, checkCatalogDir } from "../check-catalog.ts";

const repoRoot = fileURLToPath(new URL("../../", import.meta.url));
const vendorsDir = `${repoRoot}catalog/vendors`;

interface Product {
  slug: string;
  version_pattern?: string | null;
  version_hint?: string | null;
  aliases: { source: string; vendor: string; product: string }[];
}

const VENDORS = ["cisco", "fortinet", "pfsense", "qnap", "sonicwall", "ubiquiti", "watchguard"];
const products = new Map<string, Product>();
const vendorOf = new Map<string, string>();
for (const v of VENDORS) {
  const j = JSON.parse(readFileSync(`${vendorsDir}/${v}.json`, "utf8")) as { products: Product[] };
  for (const p of j.products) {
    products.set(p.slug, p);
    vendorOf.set(p.slug, v);
  }
}
const get = (slug: string): Product => {
  const p = products.get(slug);
  assert.ok(p, `product ${slug} missing from catalog`);
  return p;
};

// Real version strings (version, lessThan, lessThanOrEqual) per alias product name in pilot-cves.json.
const pilot = JSON.parse(readFileSync(`${repoRoot}packages/matcher/fixtures/pilot-cves.json`, "utf8")) as {
  affected?: { product: string; versions?: Record<string, unknown>[] }[];
}[];
function pilotVersions(slug: string): Set<string> {
  const names = new Set(get(slug).aliases.map((a) => a.product));
  const out = new Set<string>();
  for (const rec of pilot)
    for (const a of rec.affected ?? [])
      if (names.has(a.product))
        for (const x of a.versions ?? [])
          for (const f of ["version", "lessThan", "lessThanOrEqual"])
            if (typeof x[f] === "string") out.add(x[f] as string);
  return out;
}

const CISCO = String.raw`^\d{1,2}\.\d{1,2}\.\d{1,2}(\.\d{1,3})?$`;
const UNIFI = String.raw`^\d{1,2}\.\d{1,2}\.\d{1,3}$`;
const FORTI = String.raw`^[vV]?\d{1,2}\.\d{1,2}\.\d{1,2}$`;
const PLUS = String.raw`^\d{2}\.\d{2}(\.\d{1,2})?(-RELEASE)?$`;

interface PatternCase {
  slug: string;
  pattern: string;
  real: string[]; // present in pilot-cves.json under one of the product's aliases
  record: string[]; // accepted examples named in the panel or CP-5 record
  reject: string[]; // counterexamples from the record
  thin?: boolean; // fewer than 3 real strings exist in the fixture
}

const JUNK = ["", "latest", "7.x", "7.4.2 "];

const PATTERNS: PatternCase[] = [
  {
    slug: "cisco-secure-firewall-adaptive-security-appliance-asa-software",
    pattern: CISCO,
    real: ["9.16.1", "9.16.2.3", "9.18.1"],
    record: ["9.16.4.19"],
    reject: ["9.16(4)19", "9.16(4.19)", "9.16", "9.16.4.19.1"],
  },
  {
    slug: "cisco-secure-firewall-threat-defense-ftd-software",
    pattern: CISCO,
    real: ["7.0.0", "7.0.0.1", "7.2.1"],
    record: ["6.4.0.18"],
    reject: ["7.0", "7.0.0.1234"],
  },
  {
    slug: "cisco-secure-firewall-management-center-fmc",
    pattern: CISCO,
    real: ["7.0.0", "7.0.1.1", "7.3.0"],
    record: ["7.2.2"],
    reject: ["7.0", "7.0.0.1234"],
  },
  { slug: "dream-machines", pattern: UNIFI, real: ["5.1.19"], record: ["6.0.19"], reject: ["5.1", "5.1.19.1"], thin: true },
  { slug: "dream-routers", pattern: UNIFI, real: ["5.1.19"], record: ["5.1.19"], reject: ["5.1", "5.1.19.1"], thin: true },
  { slug: "cloud-gateways", pattern: UNIFI, real: ["5.1.19"], record: ["5.1.19"], reject: ["5.1", "5.1.19.1"], thin: true },
  {
    slug: "fortios",
    pattern: FORTI,
    real: ["7.4.3", "7.2.14", "6.4.16"],
    record: ["7.4.14", "v8.0.0", "V8.0.0", "v7.4.2"],
    reject: ["7.4", "7.4.2.1", "FortiOS 8.0.0", "8.0.0 build1234"],
  },
  {
    slug: "fortiproxy",
    pattern: FORTI,
    real: ["7.6.4", "7.4.14", "7.0.23"],
    record: ["v8.0.0"],
    reject: ["7.4", "7.4.2.1", "8.0.0 build1234"],
  },
  {
    slug: "fortimanager",
    pattern: FORTI,
    real: ["7.6.4", "7.4.7", "8.0.2"],
    record: ["v8.0.0"],
    reject: ["7.4", "7.4.2.1", "8.0.0 build1234"],
  },
  {
    slug: "fortianalyzer",
    pattern: FORTI,
    real: ["7.6.4", "7.2.11", "8.0.2"],
    record: ["v8.0.0"],
    reject: ["7.4", "7.4.2.1", "8.0.0 build1234"],
  },
  {
    slug: "pfsense-plus",
    pattern: PLUS,
    real: ["26.07.1"],
    record: ["25.11", "25.11.1", "26.07", "26.07.1", "25.11-RELEASE"],
    reject: ["21.02-p1", "25", "25.11.1.1"],
    thin: true,
  },
];

const PATTERN_SLUGS = new Set(PATTERNS.map((c) => c.slug));
const compiled = (c: PatternCase) => new RegExp(c.pattern);

// P1
for (const c of PATTERNS)
  test(`P1: ${c.slug} has exactly the recorded version_pattern`, () => {
    assert.equal(get(c.slug).version_pattern, c.pattern);
  });

// P2
for (const c of PATTERNS)
  test(`P2: ${c.slug} pattern compiles and fully matches record and real fixture versions`, () => {
    const vp = get(c.slug).version_pattern;
    assert.equal(typeof vp, "string", "version_pattern not set");
    const re = new RegExp(vp as string);
    const fixture = pilotVersions(c.slug);
    for (const v of c.real) assert.ok(fixture.has(v), `${v} is not in pilot-cves.json for ${c.slug}`);
    if (!c.thin) assert.ok(c.real.length >= 3, "need at least 3 real strings");
    for (const v of [...c.real, ...c.record]) assert.ok(re.test(v), `${c.slug} should accept ${JSON.stringify(v)}`);
  });

// P3
for (const slug of ["fortios", "fortiproxy", "fortimanager", "fortianalyzer"])
  test(`P3: ${slug} accepts a version after the leading "v" is stripped (v-strip step)`, () => {
    const vp = get(slug).version_pattern;
    assert.equal(typeof vp, "string", "version_pattern not set");
    const re = new RegExp(vp as string);
    for (const v of ["v8.0.0", "V8.0.0", "v7.4.14"]) {
      assert.ok(re.test(v), `accepts ${v}`);
      assert.ok(re.test(v.replace(/^[vV]/, "")), `accepts ${v} with the v stripped`);
    }
  });

// N1
for (const c of PATTERNS)
  test(`N1: ${c.slug} pattern rejects the record's counterexamples and junk`, () => {
    const vp = get(c.slug).version_pattern;
    assert.equal(typeof vp, "string", "version_pattern not set");
    const re = new RegExp(vp as string);
    for (const v of [...c.reject, ...JUNK]) assert.ok(!re.test(v), `${c.slug} should reject ${JSON.stringify(v)}`);
    // the pinned string itself is the recorded one, so the local copy used above is not drifting
    assert.ok(compiled(c) instanceof RegExp);
  });

// N2 and the Fireware hold
test("N2: pfSense CE has no version_pattern in this PR (CP-5 finding 1 awaits a panel ruling)", () => {
  assert.ok(get("pfsense-ce").version_pattern == null);
});

test("N2b: Fireware OS has no version_pattern: the D-22 precision guard is matcher code (U2.8) and the pattern may only go live with it", () => {
  assert.ok(get("fireware-os").version_pattern == null);
});

// P4
const HINTS: Record<string, string> = {
  "fireware-os": "For example 12.11.9 or 2026.2.1",
  fortios: "Three-part release number, for example 7.4.14 (a leading v is fine; leave off the build number)",
  "pfsense-ce":
    "2.x.y, for example 2.8.1 (2.8.1-RELEASE also accepted); a patch level such as 2.4.5-p1 shows as unverified",
  "pfsense-plus":
    "YY.MM or YY.MM.N, for example 25.11 or 25.11.1 (-RELEASE also accepted); a patch level such as 21.02-p1 shows as unverified",
  "cisco-secure-firewall-adaptive-security-appliance-asa-software":
    "Dotted form, for example 9.16.4.19. If the device shows 9.16(4)19 or 9.16(4.19), type 9.16.4.19 and keep the build number.",
  "unifi-os-server": "The UniFi OS Server version (for example 5.1.42), not your host's OS version",
};
const EMPTY_HINTS = [
  "fortiproxy",
  "fortimanager",
  "fortianalyzer",
  "cisco-secure-firewall-threat-defense-ftd-software",
  "cisco-secure-firewall-management-center-fmc",
  "cisco-meraki-mx-firmware",
  "cisco-meraki-mr-wireless-access-points-software",
  "sonicos",
  "unifi-network-application",
  "dream-machines",
  "dream-routers",
  "cloud-gateways",
];

for (const [slug, hint] of Object.entries(HINTS))
  test(`P4: ${slug} version_hint equals the recorded string`, () => {
    assert.equal(get(slug).version_hint, hint);
  });

test("P4: there are 12 empty-on-purpose hints, and each stays empty (null or absent; the lint rejects an empty string)", () => {
  assert.equal(new Set(EMPTY_HINTS).size, 12);
  for (const slug of EMPTY_HINTS) assert.ok(get(slug).version_hint == null, `${slug} hint should be empty`);
});

// N3: every product outside the pinned lists keeps today's state, which is "no version_pattern, no version_hint".
test("N3: products outside the pinned lists keep no version_pattern and no version_hint", () => {
  const hinted = new Set([...Object.keys(HINTS), ...EMPTY_HINTS]);
  for (const [slug, p] of products) {
    if (!PATTERN_SLUGS.has(slug)) assert.ok(p.version_pattern == null, `${slug} gained a version_pattern`);
    if (!hinted.has(slug)) assert.ok(p.version_hint == null, `${slug} gained a version_hint`);
  }
});

// N4
test("N4: check-catalog passes on the real catalog", () => {
  assert.deepEqual(checkCatalogDir(vendorsDir), []);
});

test("N4b: the catalog lint accepts version_pattern as a product key", () => {
  const files = VENDORS.map((v) => {
    const j = JSON.parse(readFileSync(`${vendorsDir}/${v}.json`, "utf8")) as { products: Product[] };
    for (const p of j.products) if (PATTERN_SLUGS.has(p.slug)) p.version_pattern = CISCO;
    return { path: `catalog/vendors/${v}.json`, text: JSON.stringify(j, null, 1) };
  });
  assert.deepEqual(checkCatalog(files), []);
});
