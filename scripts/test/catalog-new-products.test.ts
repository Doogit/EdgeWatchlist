// U2.4e new products: the product groups a catalog panel decided to add (CNA product strings with open
// "unmapped product" issues on hosted), the three the maintainer added (Cisco Nexus Dashboard, Cisco DCNM,
// airControl), and two Ubiquiti firmware strings that become aliases (UniFi UAP/USW Firmware).
// Every new product starts without a version_pattern: each version is "pattern not set", so unverified.
// Two groups are split because their record lists separate firmware lines under one name:
// CVE-2026-21638 gives UBB < 3.1.7, UBB-XG < 1.2.3 and UDB-Pro < 1.4.2; CVE-2026-21639 gives
// airFiber AF60 < 2.6.8 and AF60-XG < 1.2.3. One product over two lines would compare unrelated versions.
// Written before the data change: red until the catalog carries it.
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "node:test";

type Alias = { source: string; vendor: string; product: string };
type Product = {
  slug: string;
  name: string;
  kind: string | null;
  version_pattern?: string | null;
  version_hint?: string | null;
  aliases?: Alias[];
};
type VendorFile = { vendor: { vendor_strings: string[] }; products: Product[]; out_of_scope?: Alias[] };

const VENDORS = ["cisco", "fortinet", "pfsense", "qnap", "sonicwall", "ubiquiti", "watchguard"] as const;
const files = Object.fromEntries(
  VENDORS.map((v) => [
    v,
    JSON.parse(readFileSync(new URL(`../../catalog/vendors/${v}.json`, import.meta.url), "utf8")) as VendorFile,
  ]),
) as Record<(typeof VENDORS)[number], VendorFile>;

// The hosted key: vendor plus trim().toLowerCase() of the product string (migration 0011).
const key = (s: string) => s.trim().toLowerCase();

type New = { vendor: (typeof VENDORS)[number]; slug: string; name: string; kind: string; aliases: [string, string][] };
const Q = "QNAP Systems Inc.";
const C = "Cisco";
const F = "Fortinet";
const S = "SonicWall";
const W = "WatchGuard";
const U = "Ubiquiti Inc";
const UB = "Ubiquiti";
const q = (slug: string, name: string, kind: string, ...p: string[]): New => ({
  vendor: "qnap",
  slug,
  name,
  kind,
  aliases: (p.length ? p : [name]).map((x) => [Q, x]),
});
const c = (slug: string, name: string, kind: string, ...p: string[]): New => ({
  vendor: "cisco",
  slug,
  name,
  kind,
  aliases: (p.length ? p : [name]).map((x) => [C, x]),
});
const f = (slug: string, name: string, kind: string, ...p: string[]): New => ({
  vendor: "fortinet",
  slug,
  name,
  kind,
  aliases: (p.length ? p : [name]).map((x) => [F, x]),
});
const u = (slug: string, name: string, kind: string, aliases: [string, string][]): New => ({
  vendor: "ubiquiti",
  slug,
  name,
  kind,
  aliases,
});

const NEW: New[] = [
  // QNAP (17)
  q("qts", "QTS", "os"),
  q("quts-hero", "QuTS hero", "os"),
  q("qutscloud", "QuTScloud", "os", "QuTScloud", "QuTS cloud"),
  q("qes", "QES", "os"),
  // + the hand alias for the KEV records CVE-2019-7192/7194/7195 (D-13, D-48, 2026-12-14)
  q("photo-station", "Photo Station", "application", "Photo Station", "QNAP NAS devices running Photo Station"),
  q("qulog-center", "QuLog Center", "application"),
  q("license-center", "QNAP License Center", "application", "License Center"),
  q("media-streaming-add-on", "Media Streaming add-on", "application"),
  q("qunetswitch", "QuNetSwitch", "firmware"),
  q("qufirewall", "QuFirewall", "application"),
  q("qnap-helpdesk", "QNAP Helpdesk", "application", "Helpdesk"),
  q("notification-center", "QNAP Notification Center", "application", "Notification Center"),
  q("mars-multi-application-recovery-service", "MARS (Multi-Application Recovery Service)", "application"),
  q("myqnapcloud", "myQNAPcloud", "application"),
  q("qfiling", "Qfiling", "application"),
  q("malware-remover", "Malware Remover", "application"),
  q("music-station", "Music Station", "application"),
  // Cisco (17)
  // + the hand aliases for KEV records whose CNA vendor is "n/a" (D-13, D-48, 2026-12-14)
  c("cisco-ios-xe-software", "Cisco IOS XE Software", "os", "Cisco IOS XE Software", "Cisco IOS XE"),
  c("cisco-ios-software", "Cisco IOS Software", "os", "IOS", "Cisco IOS"),
  c("cisco-catalyst-sd-wan-manager", "Cisco Catalyst SD-WAN Manager", "application"),
  c("cisco-catalyst-sd-wan-controller", "Cisco Catalyst SD-WAN Controller", "application"),
  c(
    "cisco-small-business-rv-series-router-firmware",
    "Cisco Small Business RV Series Routers",
    "firmware",
    "Cisco Small Business RV Series Router Firmware",
    "Cisco RV132W and RV134W",
  ),
  c("cisco-nexus-dashboard", "Cisco Nexus Dashboard", "application"),
  c("cisco-prime-infrastructure", "Cisco Prime Infrastructure", "application"),
  c("cisco-data-center-network-manager", "Cisco Data Center Network Manager", "application"),
  c(
    "cisco-secure-email-and-web-manager",
    "Cisco Secure Email and Web Manager",
    "os",
    "Cisco Secure Email and Web Manager",
    "Cisco IronPort Security Management Appliance",
  ),
  c("cisco-secure-web-appliance", "Cisco Secure Web Appliance", "os"),
  c("cisco-sd-wan-vedge", "Cisco SD-WAN vEdge Routers", "os", "Cisco SD-WAN vEdge Router", "Cisco SD-WAN vEdge Cloud"),
  c("cisco-business-wireless-access-point-software", "Cisco Business Wireless Access Point Software", "firmware"),
  c("cisco-fxos", "Cisco Firepower Extensible Operating System (FXOS)", "os"),
  c("cisco-aironet-access-point-software", "Cisco Aironet Access Point Software", "firmware"),
  c("cisco-industrial-ethernet-switches", "Cisco Industrial Ethernet Switches", "firmware"),
  c("cisco-small-business-smart-and-managed-switches", "Cisco Small Business Smart and Managed Switches", "firmware"),
  c(
    "cisco-wireless-lan-controller",
    "Cisco Wireless LAN Controller (AireOS)",
    "os",
    "Cisco Wireless LAN Controller (WLC)",
  ),
  // Fortinet (11)
  f("fortiweb", "FortiWeb", "os"),
  f("fortiwebmanager", "FortiWeb Manager", "application", "FortiWebManager"),
  f("fortiportal", "FortiPortal", "application"),
  f("fortiadc", "FortiADC", "os"),
  f("fortiwlc", "FortiWLC", "os"),
  f("fortiwlm", "FortiWLM", "application"),
  f("fortiextender", "FortiExtender", "firmware"),
  f("fortiap", "FortiAP", "firmware"),
  f("fortinac", "FortiNAC", "application"),
  f("fortinac-f", "FortiNAC-F", "application"),
  f("fortiwan", "FortiWAN", "os"),
  // SonicWall (2)
  {
    vendor: "sonicwall",
    slug: "sma100",
    name: "SonicWall SMA 100 Series",
    kind: "firmware",
    aliases: [
      [S, "SMA100"],
      [S, "SMA 100 Series"],
      [S, "SonicWall SMA100"],
    ],
  },
  { vendor: "sonicwall", slug: "sonicwall-email-security", name: "SonicWall Email Security", kind: "os", aliases: [[S, "Email Security"]] },
  // WatchGuard (1)
  { vendor: "watchguard", slug: "watchguard-ap", name: "WatchGuard AP", kind: "firmware", aliases: [[W, "WatchGuard AP"]] },
  // Ubiquiti (14)
  u("unifi-express", "UniFi Express", "firmware", [
    [U, "Express"],
    [U, "UniFi Express"],
  ]),
  u("uisp-application", "UISP Application", "application", [[U, "UISP Application"]]),
  u("edgemax-edgeswitch", "EdgeMAX EdgeSwitch", "firmware", [[U, "EdgeMAX EdgeSwitch"]]),
  u("unifi-building-bridge", "UniFi Building Bridge", "firmware", [[U, "UBB"]]),
  u("unifi-building-bridge-xg", "UniFi Building Bridge XG", "firmware", [[U, "UBB-XG"]]),
  u("unifi-device-bridge", "UniFi Device Bridge", "firmware", [[U, "UDB-Pro/UDB-Pro-Sector"]]),
  u("unifi-access-points", "UniFi Access Points", "firmware", [
    [U, "UniFi Access Points"],
    [UB, "UniFi U6+ Access Point"],
    [UB, "UniFi UAP Firmware"],
  ]),
  u("unifi-switches", "UniFi Switches", "firmware", [
    [U, "UniFi Switches"],
    [UB, "UniFi USW Firmware"],
  ]),
  u("airfiber-af60", "airFiber 60", "firmware", [[U, "airFiber AF60"]]),
  u("airfiber-af60-xg", "airFiber 60 XG", "firmware", [[U, "airFiber AF60-XG"]]),
  u("unifi-usg-firmware", "UniFi Security Gateway (USG)", "firmware", [[UB, "UniFi USG Firmware"]]),
  u("airmax-ac", "airMAX AC", "firmware", [[U, "airMAX AC"]]),
  u("unifi-lte-backup", "UniFi LTE Backup", "firmware", [[U, "UniFi LTE Backup"]]),
  u("aircontrol", "airControl", "application", [["Ubiquiti, Inc.", "AirControl"]]),
];

// The hosted unmapped strings (vendor_raw, product_raw) each new alias must map, including the
// spellings that only differ by case or a trailing space (one alias row covers them).
const HOSTED_TWINS: [string, string, string][] = [
  [U, "UniFi Express ", "unifi-express"],
  [Q, "Media Streaming add-on ", "media-streaming-add-on"],
  [Q, "Media Streaming Add-on", "media-streaming-add-on"],
  [C, "Cisco SD-WAN vEdge router", "cisco-sd-wan-vedge"],
];

const owners = (vendor: string, product: string) => {
  const out: string[] = [];
  for (const v of VENDORS) {
    const vf = files[v];
    if (!vf.vendor.vendor_strings.some((s) => s.toLowerCase() === vendor.toLowerCase())) continue;
    for (const p of vf.products)
      if ((p.aliases ?? []).some((a) => a.source === "cna" && key(a.product) === key(product))) out.push(p.slug);
  }
  return out;
};

test("NP0: the 62 new slugs are unique and each appears in exactly one vendor file", () => {
  assert.equal(NEW.length, 62);
  assert.equal(new Set(NEW.map((n) => n.slug)).size, 62);
  const all = VENDORS.flatMap((v) => files[v].products.map((p) => p.slug));
  for (const n of NEW) assert.equal(all.filter((s) => s === n.slug).length, 1, n.slug);
});

// New products that later got a pattern; catalog-version-patterns.test.ts pins their pattern and hint.
const PATTERNED_LATER = new Set(["qts", "fortiportal", "sma100", "fortiweb", "fortiadc", "sonicwall-email-security", "unifi-express"]);
for (const n of NEW)
  test(`NP1: ${n.slug} is in ${n.vendor}.json with its name, kind and aliases${PATTERNED_LATER.has(n.slug) ? "" : ", and no pattern or hint"}`, () => {
    const p = files[n.vendor].products.find((x) => x.slug === n.slug);
    assert.ok(p, `${n.slug} missing`);
    assert.equal(p.name, n.name);
    assert.equal(p.kind, n.kind);
    assert.deepEqual(
      (p.aliases ?? []).map((a) => [a.source, a.vendor, a.product]),
      n.aliases.map(([v, s]) => ["cna", v, s]),
    );
    if (PATTERNED_LATER.has(n.slug)) {
      assert.equal(typeof p.version_pattern, "string", `${n.slug} should carry its pattern`);
      return;
    }
    assert.ok(p.version_pattern == null, `${n.slug} must start without a version_pattern`);
    assert.ok(p.version_hint == null, `${n.slug} must start without a version_hint`);
  });

for (const n of NEW)
  for (const [vendor, product] of n.aliases)
    test(`NP2: ${vendor} / ${product} maps to ${n.slug} only, and is not out of scope`, () => {
      assert.deepEqual(owners(vendor, product), [n.slug]);
      assert.ok(
        !(files[n.vendor].out_of_scope ?? []).some((a) => key(a.product) === key(product)),
        `${product} is out of scope`,
      );
    });

for (const [vendor, product, slug] of HOSTED_TWINS)
  test(`NP3: hosted spelling ${JSON.stringify(product)} maps to ${slug} by the trimmed, case-folded key`, () => {
    assert.deepEqual(owners(vendor, product), [slug]);
  });

// UniFi UAP-AC Firmware (CVE-2019-25651, < 3.8.17) is an older, separate series: it must not fold into
// unifi-access-points, whose later records use the 4.x to 6.x line. It stays unmapped (unverified, visible).
test("NP4: UniFi UAP Firmware maps to unifi-access-points while UniFi UAP-AC Firmware stays unmapped and not out of scope", () => {
  assert.deepEqual(owners(UB, "UniFi UAP Firmware"), ["unifi-access-points"]);
  assert.deepEqual(owners(UB, "UniFi UAP-AC Firmware"), []);
  assert.ok(!(files.ubiquiti.out_of_scope ?? []).some((a) => key(a.product) === key("UniFi UAP-AC Firmware")));
});

// Nexus Dashboard Insights and Orchestrator number their releases differently; they never fold into
// cisco-nexus-dashboard.
test("NP5: Cisco Nexus Dashboard maps to cisco-nexus-dashboard; Insights and Orchestrator do not", () => {
  assert.deepEqual(owners(C, "Cisco Nexus Dashboard"), ["cisco-nexus-dashboard"]);
  for (const s of ["Cisco Nexus Dashboard Insights", "Cisco Nexus Dashboard Orchestrator"])
    assert.ok(!owners(C, s).includes("cisco-nexus-dashboard"), s);
});

// FortiWeb and FortiWebManager, FortiNAC and FortiNAC-F, IOS and IOS XE stay separate products.
test("NP6: look-alike strings stay on separate products", () => {
  assert.deepEqual(owners(F, "FortiWeb"), ["fortiweb"]);
  assert.deepEqual(owners(F, "FortiWebManager"), ["fortiwebmanager"]);
  assert.deepEqual(owners(F, "FortiNAC"), ["fortinac"]);
  assert.deepEqual(owners(F, "FortiNAC-F"), ["fortinac-f"]);
  assert.deepEqual(owners(C, "IOS"), ["cisco-ios-software"]);
  assert.deepEqual(owners(C, "Cisco IOS XE Software"), ["cisco-ios-xe-software"]);
  assert.deepEqual(owners(S, "SMA100"), ["sma100"]);
});
