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
      // ACKS alias follow-up (panel 2026-12-20): SRA 8.x is the predecessor line (CVE-2021-20028)
      [S, "SonicWall SRA/SMA100"],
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
    // ACKS alias follow-up (panel 2026-12-20, 2-1): replaces NP4's earlier "stays unmapped"
    [UB, "UniFi UAP-AC Firmware"],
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
  // ACKS alias follow-up (panel 2026-12-20): 15 more, each on its own version line, so no pattern at first.
  // FortiDDoS, FortiDDoS-CM and Enterprise Network Attached Storage are held instead (NP9).
  c("cisco-nexus-dashboard-insights", "Cisco Nexus Dashboard Insights", "application"),
  f("fortiap-w2", "FortiAP-W2", "firmware"),
  f("fortiap-s", "FortiAP-S", "firmware"),
  f("fortiap-u", "FortiAP-U", "firmware"),
  f("fortios-6k7k", "FortiOS-6K7K", "os"),
  f("fortiswitch-ax-fixed", "FortiSwitchAXFixed", "firmware"),
  f("fortiddos-f", "FortiDDoS-F", "os"),
  q("hyper-data-protector", "Hyper Data Protector", "application"),
  q("myqnapcloud-link", "myQNAPcloud Link", "application"),
  q("ai-core", "QNAP AI Core", "application"),
  q("qvr-firmware", "QVR Firmware", "firmware", "VioStor", "VioStor NVR"),
  q("qvr-pro", "QVR Pro", "application"),
  q("qvp", "QVP", "os"),
  u("unifi-gateways", "UniFi Gateways", "firmware", [[U, "UniFi Gateways"]]),
  { vendor: "watchguard", slug: "watchguard-system-manager", name: "WatchGuard System Manager", kind: "application", aliases: [[W, "WatchGuard System Manager"]] },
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

test("NP0: the 77 new slugs are unique and each appears in exactly one vendor file", () => {
  assert.equal(NEW.length, 77);
  assert.equal(new Set(NEW.map((n) => n.slug)).size, 77);
  const all = VENDORS.flatMap((v) => files[v].products.map((p) => p.slug));
  for (const n of NEW) assert.equal(all.filter((s) => s === n.slug).length, 1, n.slug);
});

// New products that later got a pattern; catalog-version-patterns.test.ts pins their pattern and hint.
const PATTERNED_LATER = new Set([
  "qts",
  "fortiportal",
  "sma100",
  "fortiweb",
  "fortiadc",
  "sonicwall-email-security",
  "unifi-express",
  "uisp-application",
  "edgemax-edgeswitch",
  "unifi-building-bridge",
  "unifi-building-bridge-xg",
  "unifi-device-bridge",
  "unifi-switches",
  "airfiber-af60",
  "airfiber-af60-xg",
  "unifi-usg-firmware",
  "airmax-ac",
  "unifi-lte-backup",
  "fortiwebmanager",
  "fortiwlc",
  "fortiwlm",
  "fortiextender",
  "fortiap",
  "fortinac",
  "fortinac-f",
  "fortiwan",
  "fortiap-w2",
  "fortiap-s",
  "fortiap-u",
  "fortiswitch-ax-fixed",
  "fortiddos-f",
  "quts-hero",
  "qutscloud",
  "qes",
  "qulog-center",
  "media-streaming-add-on",
  "qunetswitch",
  "qufirewall",
  "qnap-helpdesk",
  "mars-multi-application-recovery-service",
  "myqnapcloud",
  "qfiling",
  "malware-remover",
  "music-station",
  "myqnapcloud-link",
  "ai-core",
  "qvr-firmware",
  "qvr-pro",
  "qvp",
  "unifi-gateways",
  "unifi-access-points",
  "aircontrol",
  "watchguard-ap",
  "watchguard-system-manager",
  "cisco-nexus-dashboard-insights",
  "cisco-industrial-ethernet-switches",
]);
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

// UniFi UAP-AC Firmware (CVE-2019-25651, < 3.8.17) was held unmapped here until the ACKS alias panel
// (2026-12-20, 2-1) bound it to unifi-access-points alongside "UniFi UAP Firmware". Both entries list only
// affected ranges (worst-case merge keeps < 4.0.6 affected), and unifi-access-points later took its pattern.
test("NP4: UniFi UAP Firmware and UniFi UAP-AC Firmware both map to unifi-access-points, which carries its pattern", () => {
  assert.deepEqual(owners(UB, "UniFi UAP Firmware"), ["unifi-access-points"]);
  assert.deepEqual(owners(UB, "UniFi UAP-AC Firmware"), ["unifi-access-points"]);
  assert.equal(typeof files.ubiquiti.products.find((p) => p.slug === "unifi-access-points")?.version_pattern, "string");
});

// ACKS alias follow-up (panel 2026-12-20): two strings leave the catalog as out_of_scope, each with its exact
// reason, and neither is also an alias. (Cisco SD-WAN vContainer, HBS 2 and HBS 1.3 are held instead, NP9.)
const OUT: [(typeof VENDORS)[number], string, string, string][] = [
  [
    "cisco",
    C,
    "Cisco Ultra-Reliable Wireless Backhaul",
    "industrial wireless backhaul (IEC6400 edge compute) for rail, ports and mining; OT, not small-org edge gear (ACKS alias panel 2026-12-20)",
  ],
  [
    "cisco",
    C,
    "Cisco Nexus 3550 System Software",
    "ultra-low-latency trading switch with its own OS (versions 3550-F_1.x), not NX-OS; data-centre, not small-org edge gear (ACKS alias panel 2026-12-20)",
  ],
];
for (const [v, vendor, product, reason] of OUT)
  test(`NP8: ${vendor} / ${product} is out_of_scope with its reason and maps to no product`, () => {
    const rows = (files[v].out_of_scope ?? []).filter((a) => a.vendor === vendor && key(a.product) === key(product));
    assert.equal(rows.length, 1, `${product} out_of_scope rows`);
    assert.equal((rows[0] as Alias & { reason?: string }).reason, reason);
    assert.deepEqual(owners(vendor, product), []);
  });

// Kept unmapped by the same panel: IOS XE Catalyst SD-WAN (CVE-2024-20373 names IOS and IOS XE but lists only
// this string, so resolving it would make both not_listed there), Ubiquiti Enterprise Firewalls (devices not
// named), and the six strings that name several products at once (wait for a multi-product mapping).
// Three more stay by the panel's condition: each is a record's only entry for its vendor while that record's
// description names more than the string, so resolving it would turn those products not_listed there:
// CVE-2025-20365 ("Cisco Access Point Software") and CVE-2025-20364 ("Cisco Wireless Access Point (AP)
// Software") for the IOS XE controller AP string; CVE-2024-20385 (names APIC and Nexus Dashboard) for
// Orchestrator; CVE-2024-50387 ("several QNAP operating system versions") for SMB Service.
// Seven more stay by the same reading on multi-entry records: resolving them would leave the record with no
// unmapped string for its vendor while its description names a catalog product with no entry there, or speaks
// of the vendor's software in general, so that product would turn not_listed:
// CVE-2021-24008 (names FortiRecorder and FortiMail; entries only FortiDDoS, FortiDDoS-CM, FortiNDR);
// CVE-2020-26071 ("Cisco SD-WAN Software") for vContainer; CVE-2021-28799 (HBS 3 on QTS, QuTS hero and
// QuTScloud) for HBS 2 and HBS 1.3; CVE-2023-34974 ("several QNAP operating system versions") for QVR;
// CVE-2026-77534, -77536, -77545, -77549, -77550 ("certain devices running UniFi OS"; UniFi Gateways and,
// on three of them, UniFi Express have no entry) for Enterprise Network Attached Storage.
// FortiGate stays too: the ACKS alias panel (2026-12-20) bound it to fortios, but catalog aliases also resolve
// CSV product strings, and the U7.9 set C-ID gate (panel 2026-12-18) requires a CSV row whose product is the
// hardware name "FortiGate" to stay unverified. It waits for a panel that settles both uses.
const STAY: [(typeof VENDORS)[number], string, string][] = [
  ["cisco", C, "Cisco Aironet Access Point Software (IOS XE Controller)"],
  ["cisco", C, "Cisco Nexus Dashboard Orchestrator"],
  ["qnap", Q, "SMB Service"],
  ["fortinet", F, "FortiDDoS"],
  ["fortinet", F, "FortiDDoS-CM"],
  ["cisco", C, "Cisco SD-WAN vContainer"],
  ["qnap", Q, "HBS 2"],
  ["qnap", Q, "HBS 1.3"],
  ["qnap", Q, "QVR"],
  ["ubiquiti", U, "Enterprise Network Attached Storage"],
  ["cisco", C, "Cisco IOS XE Catalyst SD-WAN"],
  ["ubiquiti", U, "Enterprise Firewalls"],
  ["cisco", C, "Cisco Unified Communications Manager / Cisco Unity Connection"],
  ["cisco", C, "Cisco Catalyst SD-WAN"],
  ["fortinet", F, "Fortinet FortiOS, FortiProxy"],
  ["fortinet", F, "Fortinet FortiOS, fortiADC"],
  ["fortinet", F, "Fortinet FortiOS and FortiProxy"],
  ["fortinet", F, "Fortinet FortiOS, FortiProxy, FortiSwitchManager"],
  ["fortinet", F, "FortiGate"],
];
// One test, so it fails before the catalog change (the two are not yet out of scope) and guards after it.
test("NP9: the follow-up resolves only what was decided: the two are out of scope, the 19 held strings stay unmapped", () => {
  for (const [v, vendor, product] of STAY) {
    assert.deepEqual(owners(vendor, product), [], `${product} is mapped`);
    assert.ok(!(files[v].out_of_scope ?? []).some((a) => key(a.product) === key(product)), `${product} is out of scope`);
  }
  for (const [v, vendor, product] of OUT)
    assert.ok((files[v].out_of_scope ?? []).some((a) => a.vendor === vendor && key(a.product) === key(product)), `${product} not out of scope`);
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
