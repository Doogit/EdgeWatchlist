// U2.4: pins the K-CATALOG panel's reviewed version_pattern and version_hint values
// (docs/reviews/2026-12-05-k-catalog-panel.md sections 2 and 3, and
// docs/reviews/2026-12-07-bg-fullfill-cp5.md) into catalog/vendors/*.json.
// Written before the data change: the value tests are red until the catalog carries them.
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "node:test";
import { fileURLToPath } from "node:url";
import { evaluate } from "../../packages/matcher/src/evaluate.ts";
import { normalizeEntry } from "../../packages/matcher/src/normalize.ts";
import type { CnaAffected } from "../../packages/matcher/src/types.ts";
import { checkCatalog, checkCatalogDir } from "../check-catalog.ts";

const repoRoot = fileURLToPath(new URL("../../", import.meta.url));
const vendorsDir = `${repoRoot}catalog/vendors`;

interface Product {
  slug: string;
  version_pattern?: string | null;
  version_hint?: string | null;
  partial_exact_lists?: boolean;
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
// ASA: only the 9.x train the published records list, so a ROM monitor version (1.1.15) or an ASDM version
// (7.18.1) typed in the version field stays unverified instead of not_listed.
const ASA = String.raw`^9\.\d{1,2}\.\d{1,2}(\.\d{1,3})?$`;
const UNIFI = String.raw`^\d{1,2}\.\d{1,2}\.\d{1,3}$`;
const AIRMAX_M = String.raw`^[1-6]\.\d{1,2}\.\d{1,3}$`;
const UNIFI_OS_HINT =
  "The UniFi OS firmware version (for example 4.1.13), not the version of an application such as UniFi Network or Protect";
const UNIFI_OS_SERVER_HINT =
  "The UniFi OS Server version (for example 5.1.42), not your host's OS version or the version of an application such as UniFi Network or Protect";
const FORTI = String.raw`^[vV]?\d{1,2}\.\d{1,2}\.\d{1,2}$`;
const PLUS = String.raw`^\d{2}\.\d{2}(\.\d{1,2})?(-RELEASE)?$`;
const CE = String.raw`^2\.\d{1,2}\.\d{1,2}(-RELEASE)?$`;
// SonicOS: Gen5/Gen6 a.b.c.d-build with an optional n or o suffix, Gen7/Gen8 a.b.c-build, with or without the
// "SonicOS " prefix the records use. The build is required. NSv builds ("6.5.4.4-44v-21-2340") and placeholder
// builds ("7.0.1-5xxx") are not accepted, so they stay unverified.
const SONICOS = String.raw`^(?:SonicOS )?(?:[56]\.\d{1,2}\.\d{1,2}\.\d{1,3}-\d{1,4}[no]?|[78]\.\d{1,2}\.\d{1,2}-\d{4})$`;

interface PatternCase {
  slug: string;
  pattern: string;
  real: string[]; // present in pilot-cves.json under one of the product's aliases
  record: string[]; // accepted examples named in the panel or CP-5 record
  reject: string[]; // counterexamples from the record
  thin?: boolean; // fewer than 3 real strings exist in the fixture
  hint?: string; // the recorded version_hint (U2.4e products)
  mentions?: string[]; // version-like tokens the hint names on purpose that are not accepted examples
}

const JUNK = ["", "latest", "7.x", "7.4.2 "];

const PATTERNS: PatternCase[] = [
  {
    slug: "cisco-secure-firewall-adaptive-security-appliance-asa-software",
    pattern: ASA,
    real: ["9.16.1", "9.16.2.3", "9.18.1"],
    record: ["9.16.4.19", "9.20.4.235"],
    reject: ["9.16(4)19", "9.16(4.19)", "9.16", "9.16.4.19.1", "1.1.15", "7.18.1", "8.4.7", "10.0.1"], // 10.x: unverified until a 10 train is published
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
  // pfSense CE: adopted by the pfSense CE panel (2026-12-08) once D-26 (2026-12-09 line) was built.
  // A patch level (-pN) stays unverified, as the hint says; old two-part releases are typed with a .0.
  {
    slug: "pfsense-ce",
    pattern: CE,
    real: ["2.7.0", "2.9.1", "2.4.5"],
    record: ["2.8.1", "2.8.1-RELEASE", "2.3.0"],
    reject: ["2.4.5-p1", "2.8.1-RELEASE-p1", "2.8", "2.3", "2.8.1.1", "v2.8.1", "25.11", "3.0.0"],
    hint: "2.x.y, for example 2.8.1 (2.8.1-RELEASE also accepted; write 2.3 as 2.3.0); a patch level such as 2.4.5-p1 shows as unverified",
    mentions: ["2.x.y"],
  },
  // SonicOS: pilot-cves.json holds only prose bounds ("7.3.3-7015 and older versions"), so no real string.
  {
    slug: "sonicos",
    pattern: SONICOS,
    real: [],
    record: ["7.1.1-7058", "SonicOS 7.1.1-7040", "7.3.3-7015", "8.0.0-8035", "8.2.2-8015", "6.5.4.15-117n", "6.5.5.2-28n", "6.5.4.15-117", "5.9.2.14-12o"],
    reject: [
      "7.0.1",
      "7.3.3",
      "6.5.4.15",
      "7.1",
      "7.0.1-5xxx",
      "7.0.1-5***",
      "7.0.1-5169a",
      "6.5.4.4-44v",
      "6.5.4.4-44v-21-2340",
      "SonicOSv 6.5.4.4-44v-21-794",
      "7.0.0.0-1",
      "10.2.1.15-81sv",
      "12.4.3-03526",
    ],
    thin: true,
    hint: "Version with its build, for example 7.1.1-7058 or 6.5.4.15-117n",
  },
];

// U2.4e: patterns for the existing products that had none. Accept lists come from the hint examples and
// real record strings in the derivation reports; reject lists are the spellings the reports show would
// give a silent not_listed (or a wrong train) if the pattern let them through.
// REAL holds strings that exist in pilot-cves.json under the product's aliases and that the pattern accepts
// (up to 4). A product with fewer than 3 is listed in THIN by hand, so a dropped REAL entry on any other
// product fails P2's "at least 3" check.
const REAL: Record<string, string[]> = {
  "fortimanager-cloud": ["7.0.1", "7.0.16", "7.2.1", "7.2.10"],
  "fortianalyzer-cloud": ["7.0.1", "7.0.16", "7.2.1", "7.2.12"],
  fortimail: ["7.0.0", "7.0.9", "7.2.0", "7.2.8"],
  fortiauthenticator: ["6.3.0", "6.3.5", "6.4.0", "6.4.11"],
  fortipam: ["1.0.0", "1.0.3", "1.1.0", "1.1.2"],
  fortisandbox: ["4.2.1", "4.2.8", "4.4.0", "4.4.10"],
  fortisiem: ["6.2.0", "6.2.1", "6.3.0", "6.3.3"],
  fortirecorder: ["7.0.0", "7.0.6", "7.2.0", "7.2.11"],
  "fortianalyzer-bigdata": ["7.2.0", "7.2.12", "7.4.0", "7.4.6"],
  fortiswitchmanager: ["7.0.0", "7.0.6", "7.2.0", "7.2.7"],
  fortiswitch: ["7.2.0", "7.2.10", "7.4.0", "7.4.10"],
  sma1000: ["12.4.3-03245", "12.4.3-03434", "12.5.0-02283", "12.5.0-02800"],
  dimension: ["2.0", "2.3.2"],
  "authpoint-authentication-gateway": ["1.0", "7.6.0"],
  "download-station": ["5.10.1.312", "5.10.2.313", "5.11.2.321", "5.11.3.322"],
  "file-station-5": ["5.5.6.5243"],
  "hybrid-backup-sync": ["26.4.0.521", "26.4.1.563"],
  "hybriddesk-station": ["4.2.22", "4.2.23", "4.3.4"],
  "network-virtual-switch": [
    "QTS 5.1.8.2823 build 20240712",
    "QTS 5.2.1.2930 build 20241025",
    "QuTS cloud c5.2.4.3041 build 20250211",
    "QuTS hero h5.1.8.2823 build 20240712",
  ],
  "notes-station-3": ["3.9.11", "3.9.12"],
  qcalagent: ["1.1.10"],
  qsirch: ["7.0.3.0"],
  "qsync-central": ["5.0.0.4", "5.0.0.6", "5.0.0.7", "5.1.0.2"],
  "quftp-service": ["1.4.6", "1.5.5", "1.6.5"],
  qumagie: ["2.9.1", "2.9.2"],
  qurouter: ["2.6.4.001", "2.7.2.113"],
  "smedio-dtcp-move": ["1.4.5"],
  "video-station": ["5.8.5", "5.8.8"],
  "virtualization-station": ["4.1.1.130"],
  "cisco-open-source-snort3": ["3.1.10.0", "3.1.12.0", "3.1.13.0", "3.1.14.0"],
  "cisco-nx-os-software": ["10.3(1)", "10.3(2)", "10.3(3)", "10.3(3o)"],
  "cisco-unified-communications-manager": ["14", "14SU1", "14SU2", "14SU3"],
  "cisco-emergency-responder": ["14", "14SU1", "14SU2", "14SU3"],
  "cisco-unified-communications-manager-im-and-presence-service": ["14", "14SU1", "14SU2", "14SU2a"],
  "cisco-unity-connection": ["14", "14SU1", "14SU2", "14SU3"],
  "cisco-nx-os-system-software-in-aci-mode": ["15.2(1g)", "15.2(2e)", "15.2(2f)", "15.2(2g)"],
  "cisco-unified-computing-system-managed": ["4.0(1a)", "4.0(1b)", "4.0(1c)", "4.0(1d)"],
  "cisco-roomos-software": ["RoomOS 10.11.2.2", "RoomOS 10.11.3.0", "RoomOS 10.11.4.1", "RoomOS 10.11.5.2"],
  "cisco-cyber-vision": ["3.0.0", "3.0.1", "3.0.2", "3.0.3"],
  "cisco-identity-services-engine-software": ["3.1.0", "3.1.0 p1", "3.1.0 p10", "3.1.0 p11"],
  "cisco-catalyst-center": ["3.1.3", "3.1.5", "3.1.6"],
  "cisco-unified-computing-system-central-software": ["2.0(1a)", "2.0(1b)", "2.0(1c)", "2.0(1d)"],
  "cisco-umbrella-insights-virtual-appliance": ["1.5.4", "1.5.5", "1.5.6", "2.0.0"],
  // Ubiquiti patterns (2026-12-12): pilot-cves.json holds at most two strings per product, so all are THIN.
  "dream-wall": ["5.1.19"],
  "enterprise-fortress-gateway": ["5.1.19"],
  "express-7": ["5.1.19"],
  "cloud-keys": ["5.1.19"],
  "network-video-recorders": ["5.1.19"],
  "enterprise-video-recorders": ["5.1.19"],
  "enterprise-firewall-core": ["5.1.19"],
  "network-attached-storage": ["5.1.19"],
  "unifi-os-server": ["5.1.19"],
  "unifi-protect-ai-key": ["2.2.8"],
  "unifi-talk-application": ["5.2.2"],
  "unifi-connect-application": ["3.4.20"],
  "unifi-protect-floodlight": ["1.13.6"],
  "airmax-m": ["6.3.26"],
  "ltu-ptmp": ["2.4.2"],
  "solarpoint-solarswitch": ["2.0.3"],
};
const THIN = new Set([
  "global-management-system-gms",
  "network-security-manager-nsm",
  "dimension",
  "authpoint-authentication-gateway",
  "file-station-5",
  "hybrid-backup-sync",
  "notes-station-3",
  "qcalagent",
  "qsirch",
  "qumagie",
  "qurouter",
  "qts",
  "fortiportal",
  "sma100",
  "fortiweb",
  "fortiadc",
  "sonicwall-email-security",
  "unifi-express",
  "smedio-dtcp-move",
  "video-station",
  "virtualization-station",
  "dream-wall",
  "enterprise-fortress-gateway",
  "express-7",
  "cloud-keys",
  "network-video-recorders",
  "enterprise-video-recorders",
  "enterprise-firewall-core",
  "network-attached-storage",
  "unifi-os-server",
  "unifi-protect-ai-key",
  "unifi-talk-application",
  "unifi-connect-application",
  "unifi-protect-floodlight",
  "airmax-m",
  "ltu-ptmp",
  "solarpoint-solarswitch",
  // 11 audited Ubiquiti products (2026-12-28): no entries in pilot-cves.json.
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
  // 13 audited Fortinet products (2026-12-28): no entries in pilot-cves.json.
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
  // 18 audited QNAP products (2026-12-28): no entries in pilot-cves.json.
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
  // 7 audited Ubiquiti, WatchGuard and pfSense products (2026-12-28): fewer than 3 distinct version strings in pilot-cves.json.
  "unifi-gateways",
  "unifi-access-points",
  "aircontrol",
  "unifi-network-application",
  "watchguard-ap",
  "watchguard-system-manager",
  "pfsense-pkg-frr",
  // 2 audited Cisco products (2026-12-28): no entries in pilot-cves.json.
  "cisco-nexus-dashboard-insights",
  "cisco-industrial-ethernet-switches",
]);
const X = (slug: string, pattern: string, hint: string, accept: string[], reject: string[], mentions: string[] = []): PatternCase => ({
  slug,
  pattern,
  hint,
  real: REAL[slug] ?? [],
  record: accept,
  reject,
  mentions,
  thin: THIN.has(slug),
});
PATTERNS.push(
  X("fortimanager-cloud", String.raw`^[vV]?\d{1,2}\.\d{1,2}\.\d{1,2}$`, "Three-part release number, for example 7.4.3 (a leading v is fine; leave off the build number)",
    ["7.4.3","v7.4.3"],
    ["7.4","7.4.2.1","7.4.1 build1234"]),
  X("fortianalyzer-cloud", String.raw`^[vV]?\d{1,2}\.\d{1,2}\.\d{1,2}$`, "Three-part release number, for example 7.4.7 (a leading v is fine; leave off the build number)",
    ["7.4.7","v7.4.7"],
    ["7.4","7.4.2.1","7.4.1 build1234"]),
  X("fortimail", String.raw`^[vV]?\d{1,2}\.\d{1,2}\.\d{1,2}$`, "Three-part release number, for example 7.6.3 (a leading v is fine; leave off the build number)",
    ["7.6.3","v7.6.3"],
    ["7.4","7.4.2.1","7.4.1 build1234"]),
  X("fortiauthenticator", String.raw`^[vV]?\d{1,2}\.\d{1,2}\.\d{1,2}$`, "Three-part release number, for example 6.5.3 (a leading v is fine; leave off the build number)",
    ["6.5.3","v6.5.3"],
    ["7.4","7.4.2.1","7.4.1 build1234"]),
  X("fortipam", String.raw`^[vV]?\d{1,2}\.\d{1,2}\.\d{1,2}$`, "Three-part release number, for example 1.6.2 (a leading v is fine; leave off the build number)",
    ["1.6.2","v1.6.2"],
    ["7.4","7.4.2.1","7.4.1 build1234"]),
  X("fortisandbox", String.raw`^[vV]?\d{1,2}\.\d{1,2}\.\d{1,2}$`, "Three-part release number, for example 4.4.8 (a leading v is fine; leave off the build number)",
    ["4.4.8","v4.4.8"],
    ["7.4","7.4.2.1","7.4.1 build1234"]),
  X("fortisiem", String.raw`^[vV]?\d{1,2}\.\d{1,2}\.\d{1,2}$`, "Three-part release number, for example 7.4.2 (a leading v is fine; leave off the build number)",
    ["7.4.2","v7.4.2"],
    ["7.4","7.4.2.1","7.4.1 build1234"]),
  X("fortirecorder", String.raw`^[vV]?\d{1,2}\.\d{1,2}\.\d{1,2}$`, "Three-part release number, for example 7.0.4 (a leading v is fine; leave off the build number)",
    ["7.0.4","v7.0.4"],
    ["7.4","7.4.2.1","7.4.1 build1234"]),
  X("fortianalyzer-bigdata", String.raw`^[vV]?\d{1,2}\.\d{1,2}\.\d{1,2}$`, "Three-part release number, for example 7.4.6 (a leading v is fine; leave off the build number)",
    ["7.4.6","v7.4.6"],
    ["7.4","7.4.2.1","7.4.1 build1234"]),
  X("fortiswitchmanager", String.raw`^[vV]?\d{1,2}\.\d{1,2}\.\d{1,2}$`, "Three-part release number, for example 7.2.4 (a leading v is fine; leave off the build number)",
    ["7.2.4","v7.2.4"],
    ["7.4","7.4.2.1","7.4.1 build1234"]),
  X("fortiswitch", String.raw`^[vV]?\d{1,2}\.\d{1,2}\.\d{1,2}$`, "Three-part release number, for example 7.4.4 (a leading v is fine; leave off the build number)",
    ["7.4.4","v7.4.4"],
    ["7.4","7.4.2.1","7.4.1 build1234"]),
  X("sma1000", String.raw`^\d{2}\.\d\.\d-\d{5}$`, "Version and build, for example 12.4.3-03453; leave off \"(platform-hotfix)\"",
    ["12.4.3-03453","12.5.0-02000"],
    ["12.4.3-03453 (platform-hotfix)","12.4.3","12.4.3-3453"]),
  X("global-management-system-gms", String.raw`^\d\.\d\.\d$`, "Three-part version, for example 9.5.2; leave off a suffix such as -SP1",
    ["9.5.2","9.3.2"],
    ["9.3.2-SP1","9.5","10.1.1"],
    ["SP1"]),
  X("network-security-manager-nsm", String.raw`^\d\.\d\.\d$`, "Three-part version, for example 4.3.1; leave off a suffix such as -R11",
    ["4.3.1","2.3.5"],
    ["2.3.5-R11","4.3","10.1.1"],
    ["R11"]),
  X("dimension", String.raw`^\d\.\d{1,2}(\.\d{1,2})?$`, "For example 2.3.2; leave off an update such as Update 3",
    ["2.3.2","2.3"],
    ["2.2.1 Update 3","2","2.3.2.1"]),
  X("authpoint-authentication-gateway", String.raw`^\d\.\d{1,2}(\.\d{1,2})?$`, "For example 7.6.0",
    ["7.6.0","7.6"],
    ["7.6.0.123","7","7.6.0 Update 1"]),
  X("download-station", String.raw`^\d{1,2}\.\d{1,2}\.\d{1,2}\.\d{1,4}$`, "Four-part version from App Center, for example 5.11.3.322",
    ["5.11.3.322"],
    ["5.11.x","5.11.3","5.10.0.305 ( 2025/09/16 )","5.11.3.322.1","v5.11.3.322","5.11.322"]),
  X("file-station-5", String.raw`^\d{1,2}\.\d{1,2}\.\d{1,2}\.\d{1,4}$`, "Four-part version, for example 5.5.6.5243",
    ["5.5.6.5243"],
    ["5.5.x","5.5.6","5.5.6.5243 ( 2025/09/16 )","5.5.6.5243.1","v5.5.6.5243","5.5.65243"]),
  X("hybrid-backup-sync", String.raw`^[vV]?(?:(?:3|16)\.0\.\d{4,6}|\d{2}\.\d{1,2}\.\d{1,2}\.\d{1,4})$`, "Version from App Center, for example 26.4.1.563; older HBS 3 builds such as 16.0.0415 are accepted (a leading v is fine)",
    ["26.4.1.563","16.0.0415","3.0.210412","v3.0.210412","v26.4.1.563"],
    ["26.1.x","unspecified","26.4","25.1.3900","26.4.0521","25.1.0600"],
    ["3"]),
  X("hybriddesk-station", String.raw`^\d{1,2}\.\d{1,2}\.\d{1,2}$`, "Three-part version from App Center, for example 4.3.4",
    ["4.3.4"],
    ["4.3.x","4.3","4.3.4.1","v4.3.4","4.3.4 ( 2024/02/26 )","4.34"]),
  // Released from the U2.4e hold: NV5 is live, so CVE-2025-52425's equal-bound "2.7.x < 2.7.0" is unparsed (unverified).
  X("qumagie", String.raw`^\d{1,2}\.\d{1,2}\.\d{1,2}$`, "Three-part version from App Center, for example 2.9.2",
    ["2.9.2","2.9.1","2.2.1"],
    ["2.9.x","2.9","2.x","2.9.2.1","v2.9.2","2.9.2 build 20260101","29.2"]),
  X("network-virtual-switch", String.raw`^(?:QTS |QuTS hero h|QuTS cloud c)\d\.\d\.\d{1,2}\.\d{4}(?: build \d{8})?$`, "NAS firmware version with its OS name, for example QTS 5.2.1.2930 build 20241025, QuTS hero h5.2.1.2929 or QuTS cloud c5.2.3.3006 (build optional). Write QuTS cloud as two words. Not the app version.",
    ["QTS 5.2.1.2930 build 20241025","QuTS hero h5.2.1.2929","QuTS cloud c5.2.3.3006","QTS 5.1.7.2770"],
    // "QuTScloud" (one word) is a different qualifier in the qnap profile, so it must stay unverified (r4 N3)
    ["5.1.7.2770","QuTS hero 5.1.7.2770","QTS 5.1.x","qts 5.2.1.2930","QuTScloud c5.2.0.2851"]),
  // QTS, narrowed to 5.2 from 5.2.0.2850 on (2026-12-14). 196 of 212 QTS entries have defaultStatus unaffected and list
  // only the trains QNAP still patches; from 2024-09 QNAP names only 5.2 fixes. A 5.1, 5.0 or 4.x user (and 5.2.0 builds
  // 2737, 2782 and 2802, older than the 5.1-only fixes 5.1.7.2770 and 5.1.8.2823) would read not_affected on records that
  // never considered their train, so those versions are rejected and stay unverified. The floor relies on QNAP's build
  // counter being shared across 5.1 and 5.2 (CVE-2024-53691 pairs fix 5.1.8.2823 with 5.2.0.2802); re-check it if a
  // 5.1-only fix newer than 5.2.0.2850 appears. A future 5.3 or 6.0 is rejected
  // until the catalog adds it. The "QTS " prefix is required: qualified rules (CVE-2024-13086) match only with it.
  // pilot-cves.json has no QTS entry, so real is empty (THIN); the pins below use qts-cves.json.
  X("qts", String.raw`^QTS 5\.2\.(?:0\.(?:28[5-9]|29\d)\d|[1-9]\d?\.\d{4})(?: build \d{8})?$`, "QTS version with the \"QTS \" prefix, e.g. QTS 5.2.6.3195 build 20250715 (build optional). Only QTS 5.2 from 5.2.0.2850 on is accepted; 5.1, 5.0, 4.5 and early 5.2.0 builds show as unverified.",
    ["QTS 5.2.6.3195 build 20250715","QTS 5.2.0.2851 build 20240808","QTS 5.2.0.2850","QTS 5.2.9.3492 build 20260507","QTS 5.2.3.3006","QTS 5.2.10.3600"],
    ["QTS 5.1.9.2954","QTS 5.0.1.2514","QTS 4.5.4.2627 build 20231225","QTS 4.3.6.2805 build 20240619","QTS 5.2.0.2802 build 20240620","QTS 5.2.0.2849",
     "QTS 5.2.0.2737 build 20240417","QTS 5.3.0.3300","5.2.6.3195","QuTS hero h5.2.6.3195","QTS 5.2.6.3195 Build 20250715","QTS 5.2.x",
     "qts 5.2.6.3195","QTS 4.2.6 build 20240618","QTS  5.2.6.3195","QTS 5.2.6.31950","QTS 5.2.6.3195 build 2025071",
     "QTS 5.1.3.2578 build 20231110","QTS 4.5.4.2280 build 20230112","QTS 4.4.1.1260","QTS 4.3.6.2804","QTS 5.1.8.2823 build 20240712"],
    ["5.2","5.1","5.0","4.5","5.2.0"]),
  // FortiPortal, narrowed to the 7.0, 7.2 and 7.4 trains (2026-12-15). Every FortiPortal entry has defaultStatus
  // unaffected, and Fortinet lists the older trains inconsistently: 5.3 last appears in CVE-2024-26011; in 2025,
  // CVE-2025-24470 (February) and CVE-2025-46777 (May) list no 6.0 range while CVE-2024-40590 (March) and CVE-2024-40593
  // (December), also published in 2025, list 6.0; and CVE-2024-21761 ("7.0.6 and below") lists no 6.0 or 5.3 range. A
  // 6.0, 5.3 or older version would read not_affected on records that never considered its train (pinned below), so
  // those versions are rejected and stay unverified. A future 7.6 or 8.0 is rejected until the catalog adds it.
  // The 7.0 train is capped at 7.0.14, the highest 7.0 release any record names: CVE-2026-49938 says "FortiPortal 7.0 all
  // versions" but its data stops at 7.0.14, so a later 7.0 build would read not_affected there; it stays unverified.
  // A padded last part (7.0.01, 7.2.04) is rejected, like 07.2.4. pilot-cves.json has no FortiPortal entry (THIN); the
  // pins below use fortiportal-cves.json.
  X("fortiportal", String.raw`^[vV]?(?:7\.0\.(?:\d|1[0-4])|7\.[24]\.(?:\d|[1-9]\d))$`, "Three-part release number on the 7.0, 7.2 or 7.4 line, for example 7.2.4 (a leading v is fine; leave off the build number). Older lines, and 7.0 after 7.0.14, stay unverified.",
    ["7.2.4","7.0.14","7.2.8","7.4.7","7.0.0","v7.2.4","V7.0.8","7.2.10"],
    ["6.0.15","5.3.8","4.2.1","7.6.0","8.0.0","7.2.4 build 1234","7.2","07.2.4","7.2.4.1","FortiPortal 7.2.4","7.2.100","7.0.010","7.x",
     "7.0.15","7.0.20","7.0.01","7.2.04","7.4.00"],
    ["7.0","7.2","7.4"]),
  // SMA 100, narrowed to the trains the records' bounds name: 9.0.0, 10.2.0, 10.2.1 and 10.2.2 from 10.2.2.2 (2026-12-15).
  // Most records write "X-Nsv and earlier"; the build after the dash is an ordered part, so a version without it is less
  // precise than those bounds and is rejected. Some bounds have no build: CVE-2019-7481 and CVE-2019-7483 say "9.0.0.3 and
  // earlier", and the matcher orders every 9.0.0.3-N above 9.0.0.3, so a 9.0.0.3 build would read not_listed although it
  // is release 9.0.0.3; 9.0.0.3 is rejected (any build) and stays unverified. No other parseable bound lacks a build
  // (CVE-2021-20016 "SMA100 build version 10.x" is unparsed). On 10.2.1 the bounds rise one release at a time (10.2.1.9-57sv
  // in CVE-2023-44221, then 10.2.1.10-62sv, 10.2.1.13-72sv, 10.2.1.14-75sv, 10.2.1.15-81sv), each newer record naming the
  // next release, so a later 10.2.1 build reading not_listed is the vendor's "and earlier" convention. 10.2.2 is a new
  // train: no July 2025 record (CVE-2025-40596 to 40599, "10.2.1.15-81sv and earlier versions") names it, and the first
  // 10.2.2 release any record names is 10.2.2.2-92sv (CVE-2025-40603). Nothing in the records says whether 10.2.2.0 or
  // 10.2.2.1 carry the July fixes, so they are rejected and stay unverified; 10.2.2 is accepted from 10.2.2.2. 8.x, 10.0
  // and 10.1 are named by no bound. Known limit: a second build of a bound release (10.2.1.15-82sv against "10.2.1.15-81sv
  // and earlier") would read not_listed; no record shows two builds of one SMA 100 release. pilot-cves.json has no SMA 100
  // entry (THIN); the pins below use sma100-cves.json.
  X("sma100", String.raw`^(?:9\.0\.0\.(?:[0-24-9]|[1-9]\d)|10\.2\.[01]\.(?:0|[1-9]\d?)|10\.2\.2\.(?:[2-9]|[1-9]\d))-\d{1,3}(?:sv)?$`, "Firmware version and build as the appliance shows it, for example 10.2.1.15-81sv (leave off \"SMA\"). Most 9.0 and 10.2 releases work; 9.0.0.3, 10.2.2.0, 10.2.2.1, 8.x, 10.0 and 10.1 stay unverified.",
    ["10.2.1.15-81sv","10.2.1.15-81","9.0.0.10-28sv","10.2.0.7-34sv","10.2.2.2-92sv","9.0.0.2-5sv","9.0.0.4-1sv","10.2.2.10-1sv"],
    ["10.2.1.15","9.0.0.10","10.2.2.0-88sv","10.2.2.1-90sv","9.0.0.3-17sv","9.0.0.3-1","9.0.0.03-1sv","10.2.3.0-1sv","8.6.0.1-1sv","10.0.0.1-1sv","10.1.0.1-1sv","SMA 10.2.1.15-81sv",
     "v10.2.1.15-81sv","10.2.01.15-81sv","10.2.1.015-81sv","10.2.1.15-81SV","10.2.1.x","10.2.1.15-xxsv","10.2.1.15-81n",
     "10.2.1","10.2","10.2.1.15-81-sv","10.2.1.15_81sv","10.2.1.15 81sv"],
    ["9.0","10.2","8.x","10.0","10.1","9.0.0.3","10.2.2.0","10.2.2.1"]),
  // FortiWeb, narrowed to the 7.0, 7.2, 7.4, 7.6 and 8.0 trains (2026-12-19), with hand-reviewed override rows for the
  // records whose CNA data clears versions their text calls affected (catalog unverified_overrides; pinned below).
  // Every FortiWeb entry has defaultStatus unaffected. The 6.x trains are listed inconsistently: CVE-2024-47569
  // (October 2025) still lists 6.4 while CVE-2024-46671 and CVE-2025-25254 (April 2025) list no 6.x range, so a 6.x
  // version would read not_affected on records that never considered its train; 6.x is rejected and stays unverified.
  // Several records say "7.0 all versions", "7.2 all versions" or "7.4 all versions", so each of those trains is capped at
  // the highest release any record names (7.0.12, 7.2.13, 7.4.13): a later build would read not_affected on them. 7.6 and
  // 8.0 have no "all versions" record and stay open. A padded last part (7.4.04) is rejected, like 07.4.4.
  // pilot-cves.json has no FortiWeb entry (THIN); the pins below build the entries from the records' CNA data.
  X("fortiweb", String.raw`^[vV]?(?:7\.0\.(?:\d|1[0-2])|7\.[24]\.(?:\d|1[0-3])|7\.6\.(?:\d|[1-9]\d)|8\.0\.(?:\d|[1-9]\d))$`, "Three-part release on the 7.0, 7.2, 7.4, 7.6 or 8.0 line, for example 7.4.8 (no build number). Older lines, and 7.0 after 7.0.12, 7.2 after 7.2.13 or 7.4 after 7.4.13, stay unverified.",
    ["7.4.8","7.0.12","7.2.13","7.4.13","7.0.0","7.6.9","8.0.5","v7.6.4","V8.0.1","7.6.10","8.0.12"],
    ["6.4.3","6.3.23","6.2.7","5.9.1","7.0.13","7.2.14","7.4.14","7.0.20","8.2.0","7.8.0","7.4.04","07.4.4","7.0.010","7.4","7.4.8.1",
     "7.4.8 build 1234","FortiWeb 7.4.8","7.6.100","7.x"],
    ["7.0","7.2","7.4","7.6","8.0"]),
  // FortiADC, the 6.2 to 8.0 trains (2026-12-19), with hand-reviewed override rows (pinned below). Every FortiADC entry
  // has defaultStatus unaffected. Trains below 6.2 are listed inconsistently: CVE-2025-31104 lists 6.1 to 3.x while
  // CVE-2025-48839 (same period) stops at 6.2, so they are rejected. 6.2, 7.0, 7.1, 7.2 and 7.4 are capped at the
  // highest release any "all versions" record names (6.2.6, 7.0.6, 7.1.5, 7.2.8, 7.4.9); 7.6 and 8.0 stay open.
  // pilot-cves.json has no FortiADC entry (THIN); the pins below build the entries from the records' CNA data.
  X("fortiadc", String.raw`^[vV]?(?:6\.2\.[0-6]|7\.0\.[0-6]|7\.1\.[0-5]|7\.2\.[0-8]|7\.4\.\d|7\.6\.(?:\d|[1-9]\d)|8\.0\.(?:\d|[1-9]\d))$`, "Three-part release on the 6.2, 7.0, 7.1, 7.2, 7.4, 7.6 or 8.0 line, for example 7.4.3 or v7.4.3 (no build number). Older lines, and releases after 6.2.6, 7.0.6, 7.1.5, 7.2.8 or 7.4.9, stay unverified.",
    ["7.4.3","v7.4.3","V8.0.1","6.2.0","6.2.6","7.0.6","7.1.5","7.2.8","7.4.9","7.6.4","7.6.10","8.0.0","8.0.12"],
    ["7.4","7.4.10","7.2.9","7.1.6","7.0.7","6.2.7","6.1.6","6.0.4","5.4.5","7.8.0","8.2.0","7.4.04","07.4.3","7.4.2.1",
     "7.4.1 build1234","FortiADC 7.4.3","7.6.100","7.x"],
    ["6.2","7.0","7.1","7.2","7.6","8.0"]),
  X("notes-station-3", String.raw`^\d{1,2}\.\d{1,2}\.\d{1,2}$`, "Three-part version from App Center, for example 3.9.12",
    ["3.9.12"],
    ["3.9.x","3.9","3.9.12.1","v3.9.12","3.9.12 ( 2024/02/26 )","3.912"]),
  X("qcalagent", String.raw`^\d{1,2}\.\d{1,2}\.\d{1,2}$`, "Three-part version from App Center, for example 1.1.10",
    ["1.1.10"],
    ["1.1.x","1.1","1.1.10.1","v1.1.10","1.1.10 ( 2024/02/26 )","1.110"]),
  X("qsirch", String.raw`^\d{1,2}\.\d{1,2}\.\d{1,2}(\.\d{1,3})?$`, "Version from App Center, for example 7.0.3.0",
    ["7.0.3.0","7.0.3"],
    ["7.0.x","7.0","7.0.3.0.1","v7.0.3.0","7.0.3.0 ( 2024/02/26 )","7.0.3.1234","7.03"]),
  X("qsync-central", String.raw`^\d{1,2}\.\d{1,2}\.\d{1,2}\.\d{1,3}(_\d{8})?$`, "Four-part version from App Center, for example 5.0.0.4; keep a _YYYYMMDD suffix if App Center shows one",
    ["5.0.0.4","4.4.0.16_20240819"],
    ["5.0.0.4 ( 2026/01/20 )","5.0.0","4.3.x.x","v5.0.0.4","5.0.0.4_2026","5.0.04"]),
  X("quftp-service", String.raw`^\d{1,2}\.\d{1,2}\.\d{1,2}$`, "Three-part version from App Center, for example 1.6.5",
    ["1.6.5"],
    ["1.6.x","1.6","1.6.5.1","v1.6.5","1.6.5 ( 2024/02/26 )","1.65"]),
  X("qurouter", String.raw`^\d{1,2}\.\d{1,2}\.\d{1,2}\.\d{1,3}$`, "Four-part firmware version, for example 2.7.2.113 (keep leading zeros such as 2.6.4.001 or drop them, both work)",
    ["2.7.2.113","2.6.4.001","2.6.4.1"],
    ["2.7.x","2.7.2","2.7.2.1134","v2.7.2.113","2.7.2.113 ( 2024/02/26 )","2.72.113"]),
  X("smedio-dtcp-move", String.raw`^\d{1,2}\.\d{1,2}\.\d{1,2}$`, "Three-part version from App Center, for example 1.4.5",
    ["1.4.5"],
    ["1.4.x","1.4","1.4.5.1","v1.4.5","1.4.5 ( 2024/02/26 )","1.45"]),
  X("video-station", String.raw`^\d{1,2}\.\d{1,2}\.\d{1,2}$`, "Three-part version from App Center, for example 5.8.8",
    ["5.8.8"],
    ["5.8.x","5.8","5.8.8.1","v5.8.8","5.8.1 ( 2024/02/26 )","5.88"]),
  X("virtualization-station", String.raw`^\d{1,2}\.\d{1,2}\.\d{1,2}\.\d{1,4}$`, "Four-part version from App Center, for example 4.1.1.130",
    ["4.1.1.130"],
    ["4.1.x","4.1.1","4.1.1.130.1","v4.1.1.130","4.1.1.130 ( 2025/09/16 )","4.1.1.13000"]),
  X("cisco-open-source-snort3", String.raw`^3\.\d{1,2}\.\d{1,3}\.\d{1,2}$`, "Four-part Snort 3 version, for example 3.1.2.0.",
    ["3.1.2.0","3.1.74.0"],
    ["3.1.2","2.9.20.0","3.1.2.0-1"],
    ["3"]),
  X("cisco-nx-os-software", String.raw`^[1-9]\d?\.(?:0|[1-9]\d?)\((?:0|[1-9]\d?)[a-z]?\)(?:[A-Z]{1,2}(?:[1-9]\d?)?\((?:0|[1-9]\d?)(?:\.[1-9]\d?)?[a-z]?\))?$`, "As show version prints it, with brackets and train letters, for example 9.3(7a) or 7.0(3)I7(5a). Leave off a trailing F or M, as in 10.3(3)F.",
    ["9.3(7a)","9.3(5)","7.0(3)I7(5a)","5.2(1)SV5(1.3a)","10.3(99w)"],
    ["10.3(3)F","9.3.5","9.3","7.0(3)i7(5a)","9.3(7A)","6.00(2)A3(1)","9.03(7a)","6.0(2)A3(1.0)","6.0(2)A03(1)","7.0(3)I07(5a)","09.3(7a)"]),
  X("cisco-unified-communications-manager", String.raw`^(?:1[4-9](?:SU[1-9]\d?[a-z]?)?|1[0-2]\.[05]\(\d[a-z]?\)(?:SU[1-9]\d?[a-z]?)?)$`, "Release name, no spaces, for example 15SU2, 14SU4a or 12.5(1)SU7a. Not a build number such as 15.0.1.13010-1: find the name in the release notes or download page. On an ES build, check the advisory.",
    ["15SU2","14SU4a","12.5(1)SU7a","11.5(1)SU3a"],
    ["14 SU1","15.0.1.13010-1","N/A","12.5(1) SU7","15SU02"],
    ["15.0.1.13010-1"]),
  X("cisco-emergency-responder", String.raw`^(?:1[4-9](?:SU[1-9]\d?[a-z]?)?|1[0-2]\.5\(\d[a-z]?\)(?:SU[1-9]\d?[a-z]?)?|11\.0\(\d[a-z]?\)|1[0-2]\.0\(1\))$`, "Release name as Cisco lists it, no spaces, for example 15SU2, 14SU3a or 12.5(1)SU8. A build number is not accepted. 12.0(1) SU releases cannot be checked yet.",
    ["15SU2","14SU3a","12.5(1)SU8","11.0(1)","12.0(1)"],
    ["12.0(1)SU2","10.0(2)","12.0(1) SU1","10.0.2","15SU02"],
    ["12.0(1)"]),
  X("cisco-unified-communications-manager-im-and-presence-service", String.raw`^(?:1[4-9](?:SU[1-9]\d?[a-z]?)?|1[0-2]\.[05]\(\d[a-z]?\)(?:SU[1-9]\d?[a-z]?)?)$`, "Release name, no spaces, for example 15SU1, 14SU2a or 11.5(1)SU3a. Not a build number: find the name in the release notes or download page for that build.",
    ["15SU1","14SU2a","11.5(1)SU3a"],
    ["14 SU1","15.0.1.13010-1","N/A","12.5(1) SU7","15SU01"]),
  X("cisco-unity-connection", String.raw`^(?:1[4-9](?:SU[1-9]\d?[a-z]?)?|1[0-2]\.[05]\(\d[a-z]?\)(?:SU[1-9]\d?[a-z]?)?)$`, "Release name, no spaces, for example 15SU3, 14SU3a or 12.5(1)SU8a. Not a build number: find the name in the release notes or download page for that build.",
    ["15SU3","14SU3a","12.5(1)SU8a"],
    ["14 SU1","15.0.1.13010-1","N/A","12.5(1) SU7","15SU03"]),
  X("cisco-nx-os-system-software-in-aci-mode", String.raw`^\d{2}\.\d\((?:0|[1-9]\d?)[a-z]\)$`, "Switch release with its letter, for example 15.2(1g) or 16.0(5h); not the APIC release (5.2(1g)).",
    ["15.2(1g)","16.0(5h)"],
    ["15.2(1)","15.2.1g","15.2(1G)","15.2(01g)"],
    ["5.2(1g)"]),
  X("cisco-unified-computing-system-managed", String.raw`^\d\.\d\((?:0|[1-9]\d?)[a-z]\)$`, "UCS Manager release with its letter, for example 4.2(3d). Leave off a bundle letter after the bracket.",
    ["4.2(3d)","3.1(2b)"],
    ["4.2(3)","4.2.3d","4.2(3D)","4.2(03d)"]),
  X("cisco-roomos-software", String.raw`^RoomOS \d{1,2}\.(?:0|[1-9]\d?)\.(?:0|[1-9]\d?)\.(?:0|[1-9]\d?)$`, "With the RoomOS prefix and four numbers, for example RoomOS 11.5.2.4. Leave off the build hash. On a 10.19 step-upgrade image, check the advisory.",
    ["RoomOS 11.5.2.4"],
    ["10.11.2.2","RoomOS 10.19 StepUpg","RoomOS 11.5.2","RoomOS 10.11.02.02"],
    ["10.19"]),
  X("cisco-cyber-vision", String.raw`^[3-9]\.\d{1,2}\.\d{1,2}$`, "Three-part release, for example 4.2.6 or 5.0.0.",
    ["4.2.6","5.0.0"],
    ["3.0","4.2.X","4.2.5.1","2.4.0"]),
  X("cisco-identity-services-engine-software", String.raw`^(?:(?:2\.7|3\.[01])\.0(?: [pP][1-9]\d?)?|3\.2\.0(?: [pP][1-7])?|3\.2 [Pp]atch (?:[89]|1\d)|(?:3\.[3-9]|[4-9]\.\d)\.0|(?:3\.[3-9]|[4-9]\.\d) [Pp]atch [1-9]\d?)$`, "Release 3.3 and later, and 3.2 Patch 8 and later, as Cisco writes them: 3.3.0, 3.3 Patch 2, 3.2 Patch 8. Earlier releases: type 3.1.0 p4 or 3.2.0 p7. Not the build number.",
    ["3.3.0","3.3 Patch 2","3.2 Patch 8","3.1.0 p4","3.2.0 p7","3.4 Patch 3","3.3 Patch 11"],
    ["3.3.0 p2","3.2.0 p8","3.2 Patch 4","3.1.0.518","3.4 Patch 03","3.1.0 p04","2.6.0 p5","2.4.0 p13"]),
  X("cisco-catalyst-center", String.raw`^(?:2\.\d\.\d{1,2}\.\d{1,2}|3\.\d\.\d{1,2}(?:\.\d{1,2})?)$`, "Release as the About page shows it, for example 2.3.7.6 or 3.1.5. Leave off -VA, -AIRGAP or hotfix suffixes; a record that lists only -VA builds shows as unverified.",
    ["2.3.7.6","3.1.5","3.1.5.1"],
    ["2.3.7.6-VA","3.1.5-VA","VA Launchpad 1.2","1.16.54","0.0.0.0","1.3.3.9"]),
  X("cisco-unified-computing-system-central-software", String.raw`^\d\.\d\(\d[a-z]\)$`, "UCS Central release with its letter, for example 2.0(1e).",
    ["2.0(1e)"],
    ["2.0(1)","2.0.1e"]),
  X("cisco-umbrella-insights-virtual-appliance", String.raw`^\d\.\d{1,2}(?:\.\d{1,2})?$`, "Release as the Umbrella dashboard shows it, for example 2.5.6 or 2.7.",
    ["2.5.6","2.7"],
    ["2","2.5.6.1","v2.5.6"]),
  // 2 audited Cisco products (2026-12-28): non-contradictory exact lists verified against live Cisco vendor-parts.
  X(
    "cisco-nexus-dashboard-insights",
    String.raw`^(?:(?:2\.2\.2|5\.(?:0\.1|1\.0))\.\d{1,3}|6\.\d\.\d{1,2})$`,
    "NDI release number (for example 6.4.1, or 5.1.0.135 on 5.x and 2.2.2.126 on 2.2), not the Nexus Dashboard OS version",
    ["6.4.1", "6.4.2", "6.3.1", "6.0.1", "5.1.0.135", "5.0.1.150", "2.2.2.126"],
    ["6.3.1.15", "6.3", "3.0(1f)", "3.1.1", "v6.4.1", "5.2.0.1"],
    ["5.x", "2.2"],
  ),
  X(
    "cisco-industrial-ethernet-switches",
    String.raw`^1\.(?:[1-36]|[78]\.\d{1,2}[a-z]?|9\.[1-9]\d?[a-z]?)$`,
    "Cisco IE 1000 firmware version (for example 1.9.5, 1.9.2a or 1.6); IE 2000/3000/4000 IOS/IOS XE switches stay unverified",
    ["1.9.5", "1.9.6", "1.9.2a", "1.9.1", "1.8.2", "1.7.0", "1.6", "1.1"],
    ["1.4", "1.5", "1.6.0", "1.7", "1.9.0", "15.2(7)E", "17.9.1", "v1.9.5"],
    ["1000", "2000", "3000", "4000"],
  ),
);

// Ubiquiti (2026-12-12): the hosted CNA records for these products write plain three-part semver with no suffix,
// zero padding or fourth part; the widest parts seen are a two-digit minor (3.24.22) and a three-digit patch (7.2.105).
// Every mapped entry has defaultStatus unaffected, and nearly every range starts at 0. An application version
// (Network 10.x, Protect 7.x) typed for a UniFi OS device, or a UniFi OS version typed for an application, would be
// cleared by the other product's ranges, so every hint names which version to type and which not to (r1 S1).
const UNIFI_OS_REJECT = ["5.1", "5.1.19.1", "v5.1.19"];
PATTERNS.push(
  X("dream-wall", UNIFI, UNIFI_OS_HINT, ["4.1.13", "5.1.12", "5.1.31"], UNIFI_OS_REJECT),
  X("enterprise-fortress-gateway", UNIFI, UNIFI_OS_HINT, ["4.1.13", "5.1.15", "5.1.31"], UNIFI_OS_REJECT),
  X("express-7", UNIFI, UNIFI_OS_HINT, ["4.1.13", "5.1.12", "5.1.31"], UNIFI_OS_REJECT),
  X("cloud-keys", UNIFI, UNIFI_OS_HINT, ["4.1.11", "4.1.13", "5.1.15", "5.1.31"], UNIFI_OS_REJECT),
  X("network-video-recorders", UNIFI, UNIFI_OS_HINT, ["4.1.11", "4.1.13", "5.1.12", "5.1.31"], UNIFI_OS_REJECT),
  X("enterprise-video-recorders", UNIFI, UNIFI_OS_HINT, ["4.1.13", "5.1.12", "5.1.31"], UNIFI_OS_REJECT),
  X("enterprise-firewall-core", UNIFI, UNIFI_OS_HINT, ["4.1.13", "5.1.31"], UNIFI_OS_REJECT),
  X("network-attached-storage", UNIFI, UNIFI_OS_HINT, ["4.1.13", "5.1.10", "5.1.32"], UNIFI_OS_REJECT),
  X("unifi-os-server", UNIFI, UNIFI_OS_SERVER_HINT, ["5.0.8", "5.1.37", "5.1.42"], UNIFI_OS_REJECT),
  X("unifi-protect-ai-key", UNIFI, "The AI Key firmware version (for example 2.2.8)", ["2.2.6", "2.2.8"], ["2.2", "2.2.8.1"]),
  X("unifi-talk-application", UNIFI, "The UniFi Talk application version (for example 5.3.2), not the UniFi OS firmware version",
    ["5.2.2", "5.3.2"], ["5.3", "5.3.2-1"]),
  X("unifi-connect-application", UNIFI, "The UniFi Connect application version (for example 3.24.22), not the UniFi OS firmware version",
    ["3.10.7", "3.24.22"], ["3.24", "v3.24.22"]),
  X("unifi-protect-floodlight", UNIFI, "The Floodlight firmware version (for example 1.13.6)", ["1.13.6"], ["1.13", "1.13.6.1"]),
  // Devices show XM.v6.3.24 or v6.3.24; the pattern rejects those spellings, so they stay unverified. airMAX AC
  // firmware (8.x, CVE-2026-21639 lists it beside airMAX M) is a separate product: the pattern caps the major at 6 so an
  // AC version typed here is unverified, not cleared by the airMAX M ranges (r2 S1).
  X("airmax-m", AIRMAX_M,
    "The airMAX M firmware version without the XM. or XW. prefix or the leading v (for example 6.3.26). airMAX AC (7.x or 8.x) and airFiber 60 are separate products.",
    ["6.3.24", "6.3.26", "5.6.15"], ["XM.v6.3.24", "v6.3.26", "6.3", "8.7.20", "7.0.0"], ["7.x", "8.x", "60"]),
  X("ltu-ptmp", UNIFI, "The LTU firmware version (for example 2.4.2)", ["2.4.2"], ["v2.4.2", "2.4"]),
  X("solarpoint-solarswitch", UNIFI, "The SolarPoint or SolarSwitch firmware version (for example 2.0.3)", ["2.0.3"], ["2.0", "v2.0.3"]),
  // UniFi Express (2026-12-19): records name 3.2.5 and 4.0.14 to 4.0.21. The major is capped at 4 (as airMAX M caps at 6)
  // so a UniFi OS version of another console (the Express 7 line, 5.1.x) or a Network application version (9.x) typed
  // here is unverified, not cleared by the "0 to < 4.0.21" ranges (pinned below).
  X("unifi-express", String.raw`^[34]\.\d{1,2}\.\d{1,3}$`,
    "The UniFi Express firmware version (for example 4.0.21), not the version of an application such as UniFi Network. UniFi Express 7 is a separate product.",
    ["4.0.21", "4.0.14", "3.2.5", "4.1.0"], ["4.0", "4.0.21.1", "v4.0.21", "5.1.12", "9.0.114", "2.9.1"], ["Express 7"]),
);

// SonicWall Email Security (2026-12-19): every record is "X and earlier" on the 10.0 line with a four-part build, under
// defaultStatus unknown. The build decides the verdict (CVE-2026-3468 names 10.0.34.8215 and 10.0.34.8223), so a
// three-part version is rejected; 9.x and 10.1 are rejected because no record lists them (the 2021 records' NVD range
// covers 9.x while their CNA data names only 10.0.9). Override rows are pinned below.
PATTERNS.push(
  X("sonicwall-email-security", String.raw`^10\.0\.\d{1,2}\.\d{1,5}$`,
    "The four-part firmware version with its build number, for example 10.0.35.8405. A version without the build, or a 9.x version, stays unverified.",
    ["10.0.35.8405", "10.0.34.8215", "10.0.9.6103", "10.0.36.8557", "10.0.8.1000"],
    ["10.0.35", "9.2.1.1000", "10.1.0.1000", "v10.0.35.8405", "10.0.35.8405-1", "10.0.100.1", "10.0.35.123456"], ["9.x"]),
);

// Cisco Meraki MX (2026-12-22): the records write two-part releases bare (16.2) and three-part ones with the prefix
// (MX 18.211.2), under defaultStatus unknown, and list only some releases. The pattern is safe only together with the
// partial_exact_lists flag, which makes every unlisted version unverified: "MX1" below pins the two together.
PATTERNS.push({
  slug: "cisco-meraki-mx-firmware",
  pattern: String.raw`^(MX )?\d{2}\.\d{1,3}(\.\d{1,3})?$`,
  hint: "Type MX and a space before a three-part version, for example MX 18.211.2. Type a two-part version without the MX, for example 16.2. Any release the records do not list shows as unverified.",
  real: ["16.2", "17.6", "19.1"],
  record: ["16.2", "17.10", "MX 18.211.2", "18.211.2", "MX 26.1.6", "18.107.12"],
  reject: ["MX18.211.2", "MX", "MX 18", "18", "18.211.2.1", "MR 33.1.2", "-16-2", ".16.6", "-3", "wired-18-211-2"],
});

// 11 audited Ubiquiti products (2026-12-28): every hosted CVE record and description verified against the published
// vendor file and texts file. Each pattern caps its major version to the verified firmware line so cross-product or
// out-of-line versions (such as UniFi Network 9.x/10.x or airMAX M 6.x) stay unverified instead of not_affected.
PATTERNS.push(
  X(
    "uisp-application",
    String.raw`^[12]\.\d{1,2}\.\d{1,3}$`,
    "The UISP Application version (for example 2.4.220)",
    ["2.4.220", "2.4.211", "1.7.5"],
    ["2.4", "v2.4.220", "2.4.220.1", "3.0.0", "9.0.114"],
  ),
  X(
    "edgemax-edgeswitch",
    String.raw`^1\.\d{1,2}\.\d{1,3}$`,
    "The EdgeSwitch firmware version without a leading v (for example 1.12.2)",
    ["1.12.2", "1.11.1", "1.10.4"],
    ["1.12", "v1.12.2", "1.12.2.1", "2.0.0", "9.0.114"],
  ),
  X(
    "unifi-building-bridge",
    String.raw`^[1-3]\.\d{1,2}\.\d{1,3}$`,
    "The UniFi Building Bridge firmware version (for example 3.1.7)",
    ["3.1.7", "3.1.5", "2.1.4"],
    ["3.1", "v3.1.7", "3.1.7.1", "4.0.0", "9.0.114"],
  ),
  X(
    "unifi-building-bridge-xg",
    String.raw`^1\.\d{1,2}\.\d{1,3}$`,
    "The UniFi Building Bridge XG firmware version (for example 1.2.3)",
    ["1.2.3", "1.2.2"],
    ["1.2", "v1.2.3", "1.2.3.1", "2.0.0", "9.0.114"],
  ),
  X(
    "unifi-device-bridge",
    String.raw`^1\.\d{1,2}\.\d{1,3}$`,
    "The UniFi Device Bridge firmware version (for example 1.4.2)",
    ["1.4.2", "1.4.1"],
    ["1.4", "v1.4.2", "1.4.2.1", "2.0.0", "9.0.114"],
  ),
  X(
    "unifi-switches",
    String.raw`^[1-7]\.\d{1,2}\.\d{1,3}$`,
    "The UniFi Switch firmware version (for example 6.6.61), not the UniFi Network application version",
    ["6.6.61", "4.0.6", "7.0.50"],
    ["6.6", "v6.6.61", "6.6.61.1", "8.0.0", "9.0.114"],
  ),
  X(
    "airfiber-af60",
    String.raw`^[12]\.\d{1,2}\.\d{1,3}$`,
    "The airFiber 60 firmware version (for example 2.6.8)",
    ["2.6.8", "2.6.7"],
    ["2.6", "v2.6.8", "2.6.8.1", "3.0.0", "9.0.114"],
    ["60"],
  ),
  X(
    "airfiber-af60-xg",
    String.raw`^1\.\d{1,2}\.\d{1,3}$`,
    "The airFiber 60 XG firmware version (for example 1.2.3)",
    ["1.2.3", "1.2.2"],
    ["1.2", "v1.2.3", "1.2.3.1", "2.0.0", "9.0.114"],
    ["60"],
  ),
  X(
    "unifi-usg-firmware",
    String.raw`^4\.\d{1,2}\.\d{1,3}$`,
    "The UniFi Security Gateway (USG) firmware version (for example 4.4.34)",
    ["4.4.34", "4.4.33", "4.4.57"],
    ["4.4", "v4.4.34", "4.4.34.1", "3.9.0", "5.1.26", "9.0.114"],
  ),
  X(
    "airmax-ac",
    String.raw`^[78]\.\d{1,2}\.\d{1,3}$`,
    "The airMAX AC firmware version without the WA. or XC. prefix or the leading v (for example 8.7.21). airMAX M (6.x) is a separate product.",
    ["8.7.21", "8.7.20", "7.2.4"],
    ["WA.v8.7.21", "v8.7.21", "8.7", "6.3.26", "9.0.0"],
    ["6.x"],
  ),
  X(
    "unifi-lte-backup",
    String.raw`^[1-6]\.\d{1,2}\.\d{1,3}$`,
    "The UniFi LTE Backup firmware version (for example 6.6.57)",
    ["6.6.57", "6.6.56"],
    ["6.6", "v6.6.57", "6.6.57.1", "7.0.0", "9.0.114"],
  ),
  // 4 more audited Ubiquiti products (2026-12-28), including released hold unifi-network-application.
  X(
    "unifi-gateways",
    String.raw`^[1-5]\.\d{1,2}\.\d{1,3}$`,
    "The UniFi Gateway firmware version (for example 5.1.26), not the UniFi Network application version",
    ["5.1.26", "5.1.25", "4.1.13", "3.2.17"],
    ["5.1", "v5.1.26", "5.1.26.1", "6.0.0", "9.0.114", "10.5.67"],
  ),
  X(
    "unifi-access-points",
    String.raw`^[1-7]\.\d{1,2}\.\d{1,3}$`,
    "The UniFi Access Point firmware version (for example 6.6.74), not the UniFi Network application version",
    ["6.6.74", "6.6.55", "4.0.6", "3.8.17", "7.0.66"],
    ["6.6", "v6.6.74", "6.6.74.1", "8.4.62", "10.5.67"],
  ),
  X(
    "aircontrol",
    String.raw`^1\.\d{1,2}\.\d{1,3}$`,
    "The airControl 1.x version (for example 1.4.2)",
    ["1.4.2", "1.4.1"],
    ["1.4", "v1.4.2", "1.4.2.1", "2.1.1"],
    ["1.x"],
  ),
  X(
    "unifi-network-application",
    String.raw`^(?:[6-9]|10)\.\d{1,2}\.\d{1,3}$`,
    "The UniFi Network application version 6.x to 10.x (for example 10.5.67), not the UniFi OS firmware version",
    ["10.5.67", "10.4.57", "10.3.58", "9.2.87", "8.4.62", "6.5.55"],
    ["5.6.42", "5.1.19", "4.1.13", "11.0.0", "10.5", "v10.5.67", "10.5.67.1"],
    ["6.x", "10.x"],
  ),
  // 2 audited WatchGuard products (2026-12-28).
  X(
    "watchguard-ap",
    String.raw`^[1-3]\.\d{1,2}(\.\d{1,3})?$`,
    "WatchGuard AP firmware 1.x to 3.x (for example 3.4.8 or 1.0)",
    ["3.4.8", "3.4.7", "1.0", "2.5.1"],
    ["0.9.9", "4.0.0", "8.8.4", "12.11.9", "2026.2.1", "v3.4.8", "3.4.8.1"],
    ["1.x", "3.x"],
  ),
  X(
    "watchguard-system-manager",
    String.raw`^(?:12|202[56])\.\d{1,2}(\.\d{1,2})?$`,
    "WSM 12.x, 2025.x, or 2026.x release number (for example 2026.5 or 12.11.3); leave off an update such as Update 1",
    ["2026.5", "2026.4", "2025.1", "12.11.3", "12.0"],
    ["11.12.4", "2027.1", "12.11.3 Update 1", "v2026.5", "2026.5.1.1"],
    ["12.x", "2025.x", "2026.x"],
  ),
  // 1 audited pfSense package product (2026-12-28).
  X(
    "pfsense-pkg-frr",
    String.raw`^2\.\d{1,2}\.\d{1,2}(_\d{1,2})?$`,
    "The pfSense FRR package version 2.x (for example 2.0.2_1 or 2.1.2_1)",
    ["2.0.2_1", "2.1.2_1", "2.0.2"],
    ["1.1.0_1", "3.0.0_1", "2.0", "v2.0.2_1", "2.0.2_1_2"],
    ["2.x"],
  ),
);

// 13 audited Fortinet products (2026-12-28): every hosted CVE record and description verified against the published
// fortinet vendor file and texts file. Every entry has defaultStatus unaffected, so each pattern restricts to verified
// trains and caps any train covered by an "all versions" or EOL-without-fix record at the highest release its data
// names. Five unverified_overrides rows cover solutions-vs-data gaps (FortiWLC CVE-2021-26093; FortiNAC CVE-2023-26206,
// CVE-2024-31488; FortiExtender CVE-2025-46775, CVE-2025-46776). FortiOS-6K7K is explicitly held in HELD_NO_PATTERN.
PATTERNS.push(
  X(
    "fortiwebmanager",
    String.raw`^[vV]?(?:6\.3|7\.[024])\.(?:\d|[1-9]\d)$`,
    "Three-part release on the 6.3, 7.0, 7.2 or 7.4 line, for example 7.2.1 (a leading v is fine; leave off the build number). Older or newer lines stay unverified.",
    ["7.2.1", "7.2.0", "7.0.4", "6.3.0", "7.4.0", "v7.2.1", "V7.0.5"],
    ["6.2.4", "6.2.0", "6.0.2", "6.1.0", "7.6.0", "7.2", "7.2.0.1", "07.2.0", "7.2.01", "7.2.100", "7.2.0 build 1234", "FortiWebManager 7.2.0"],
    ["6.3", "7.0", "7.2", "7.4"],
  ),
  X(
    "fortiwlc",
    String.raw`^[vV]?(?:8\.5\.[0-5]|8\.6\.(?:\d|[1-9]\d))$`,
    "Three-part release on the 8.5 or 8.6 line, for example 8.6.8 (a leading v is fine; leave off the build number). Older lines, and 8.5 after 8.5.5, stay unverified.",
    ["8.6.8", "8.6.0", "8.5.0", "8.5.5", "v8.6.8", "V8.5.3", "8.6.10"],
    ["8.4.8", "8.4.3", "8.3.3", "8.2.7", "8.5.6", "8.7.0", "9.0.0", "8.6", "8.6.0.1", "08.6.0", "8.6.01", "8.6.100", "8.6.0 build 1234"],
    ["8.5", "8.6"],
  ),
  X(
    "fortiwlm",
    String.raw`^[vV]?8\.[56]\.(?:\d|[1-9]\d)$`,
    "Three-part release on the 8.5 or 8.6 line, for example 8.6.6 (a leading v is fine; leave off the build number). Older or newer lines stay unverified.",
    ["8.6.6", "8.6.0", "8.5.4", "8.5.5", "v8.6.6", "V8.5.0", "8.6.10"],
    ["8.4.0", "8.7.0", "9.0.0", "8.6", "8.6.0.1", "08.6.0", "8.6.01", "8.6.100", "8.6.0 build 1234"],
    ["8.5", "8.6"],
  ),
  X(
    "fortiextender",
    String.raw`^[vV]?(?:7\.[02]\.[0-5]|7\.[46]\.(?:\d|[1-9]\d))$`,
    "Three-part release on the 7.0, 7.2, 7.4 or 7.6 line, for example 7.4.8 (a leading v is fine; leave off the build number). Older lines, and 7.0 or 7.2 after 7.0.5 or 7.2.5, stay unverified.",
    ["7.4.8", "7.6.4", "7.0.5", "7.2.5", "7.0.0", "v7.4.8", "V7.6.1", "7.4.10"],
    ["5.3.2", "4.2.6", "6.0.0", "7.0.6", "7.2.6", "7.8.0", "8.0.0", "7.4", "7.4.0.1", "07.4.0", "7.4.01", "7.4.100", "7.4.0 build 1234"],
    ["7.0", "7.2", "7.4", "7.6"],
  ),
  X(
    "fortiap",
    String.raw`^[vV]?(?:7\.0\.[0-7]|7\.2\.[0-6]|7\.[46]\.(?:\d|[1-9]\d))$`,
    "Three-part release on the 7.0, 7.2, 7.4 or 7.6 line, for example 7.4.6 (a leading v is fine; leave off the build number). Older lines, and 7.0 after 7.0.7 or 7.2 after 7.2.6, stay unverified.",
    ["7.4.6", "7.6.3", "7.0.7", "7.2.6", "7.0.0", "v7.4.6", "V7.6.0", "7.4.10"],
    ["6.4.9", "6.4.0", "6.2.6", "7.0.8", "7.2.7", "7.8.0", "8.0.0", "7.4", "7.4.0.1", "07.4.0", "7.4.01", "7.4.100", "7.4.0 build 1234"],
    ["7.0", "7.2", "7.4", "7.6"],
  ),
  X(
    "fortinac",
    String.raw`^[vV]?(?:7\.2|9\.4)\.(?:\d|[1-9]\d)$`,
    "Three-part release on the 7.2 or 9.4 line, for example 9.4.5 (a leading v is fine; leave off the build number). Other lines stay unverified.",
    ["9.4.5", "9.4.0", "7.2.4", "7.2.0", "v9.4.5", "V7.2.1", "9.4.10"],
    ["9.2.8", "9.1.10", "8.8.11", "8.7.6", "7.4.0", "7.6.0", "9.4", "9.4.0.1", "09.4.0", "9.4.01", "9.4.100", "9.4.0 build 1234"],
    ["7.2", "9.4"],
  ),
  X(
    "fortinac-f",
    String.raw`^[vV]?(?:7\.2\.\d|7\.4\.[0-4]|7\.6\.(?:\d|[1-9]\d))$`,
    "Three-part release on the 7.2, 7.4 or 7.6 line, for example 7.6.6 (a leading v is fine; leave off the build number). Older lines, and 7.2 after 7.2.9 or 7.4 after 7.4.4, stay unverified.",
    ["7.6.6", "7.6.3", "7.4.4", "7.2.9", "7.2.0", "v7.6.6", "V7.4.0", "7.6.10"],
    ["7.0.0", "7.2.10", "7.4.5", "7.8.0", "8.0.0", "9.4.5", "7.6", "7.6.0.1", "07.6.0", "7.6.01", "7.6.100", "7.6.0 build 1234"],
    ["7.2", "7.4", "7.6"],
  ),
  X(
    "fortiwan",
    String.raw`^[vV]?(?:4\.4\.[01]|4\.5\.(?:\d|[1-9]\d))$`,
    "Three-part release on the 4.4 or 4.5 line, for example 4.5.8 (a leading v is fine; leave off the build number). Older lines, and 4.4 after 4.4.1, stay unverified.",
    ["4.5.8", "4.5.0", "4.4.1", "4.4.0", "v4.5.8", "V4.4.1", "4.5.10"],
    ["4.3.1", "4.2.7", "4.1.3", "4.0.6", "4.4.2", "4.6.0", "5.0.0", "4.5", "4.5.0.1", "04.5.0", "4.5.01", "4.5.100", "4.5.0 build 1234"],
    ["4.4", "4.5"],
  ),
  X(
    "fortiap-w2",
    String.raw`^[vV]?(?:7\.0\.[0-8]|7\.2\.[0-5]|7\.4\.(?:\d|[1-9]\d))$`,
    "Three-part release on the 7.0, 7.2 or 7.4 line, for example 7.4.5 (a leading v is fine; leave off the build number). Older lines, and 7.0 after 7.0.8 or 7.2 after 7.2.5, stay unverified.",
    ["7.4.5", "7.4.0", "7.2.5", "7.0.8", "7.0.0", "v7.4.5", "V7.2.3", "7.4.10"],
    ["6.4.10", "6.2.6", "7.0.9", "7.2.6", "7.6.0", "8.0.0", "7.4", "7.4.0.1", "07.4.0", "7.4.01", "7.4.100", "7.4.0 build 1234"],
    ["7.0", "7.2", "7.4"],
  ),
  X(
    "fortiap-s",
    String.raw`^[vV]?(?:6\.2\.[0-6]|6\.4\.(?:\d|[1-9]\d))$`,
    "Three-part release on the 6.2 or 6.4 line, for example 6.4.10 (a leading v is fine; leave off the build number). Older lines, and 6.2 after 6.2.6, stay unverified.",
    ["6.4.10", "6.4.0", "6.2.6", "6.2.0", "v6.4.10", "V6.2.6"],
    ["6.0.0", "6.2.7", "7.0.0", "6.4", "6.4.0.1", "06.4.0", "6.4.01", "6.4.100", "6.4.0 build 1234"],
    ["6.2", "6.4"],
  ),
  X(
    "fortiap-u",
    String.raw`^[vV]?(?:6\.2\.[0-6]|7\.0\.(?:\d|[1-9]\d))$`,
    "Three-part release on the 6.2 or 7.0 line, for example 7.0.6 (a leading v is fine; leave off the build number). Other lines, and 6.2 after 6.2.6, stay unverified.",
    ["7.0.6", "7.0.0", "6.2.6", "6.2.0", "v7.0.6", "V6.2.6", "7.0.10"],
    ["6.0.0", "6.2.7", "6.4.0", "7.2.0", "7.0", "7.0.0.1", "07.0.0", "7.0.01", "7.0.100", "7.0.0 build 1234"],
    ["6.2", "7.0"],
  ),
  X(
    "fortiswitch-ax-fixed",
    String.raw`^[vV]?1\.0\.(?:\d|[1-9]\d)$`,
    "Three-part release on the 1.0 line, for example 1.0.2 (a leading v is fine; leave off the build number). Other lines stay unverified.",
    ["1.0.2", "1.0.1", "1.0.0", "v1.0.2", "V1.0.1", "1.0.10"],
    ["1.1.0", "2.0.0", "7.4.4", "1.0", "1.0.0.1", "01.0.0", "1.0.01", "1.0.100", "1.0.0 build 1234"],
    ["1.0"],
  ),
  X(
    "fortiddos-f",
    String.raw`^[vV]?(?:6\.4\.[0-2]|6\.5\.[01]|6\.6\.[0-3]|7\.[02]\.(?:\d|[1-9]\d))$`,
    "Three-part release on the 6.4, 6.5, 6.6, 7.0 or 7.2 line, for example 7.2.3 (a leading v is fine; leave off the build number). Older lines, and releases after 6.4.2, 6.5.1 or 6.6.3, stay unverified.",
    ["7.2.3", "7.2.0", "7.0.3", "6.6.3", "6.5.1", "6.4.2", "v7.2.3", "V7.0.2", "7.2.10"],
    ["6.3.5", "6.2.3", "6.1.5", "5.5.1", "6.4.3", "6.5.2", "6.6.4", "7.4.0", "7.2", "7.2.0.1", "07.2.0", "7.2.01", "7.2.100", "7.2.0 build 1234"],
    ["6.4", "6.5", "6.6", "7.0", "7.2"],
  ),
  // 18 audited QNAP products (2026-12-28): every hosted CVE entry, description and solution audited against
  // live v1/vendors/qnap + v1/texts. QuTS hero narrows to h5.2 from h5.2.0.2850 on (same build floor as QTS:
  // h5.1-only fixes reach h5.1.8.2823; CVE-2024-38638 explicitly exempts h5.2.x; h5.3 stays unverified because
  // 25+ h5.2-only records omit h5.3 and CVE-2025-52432 inverts h5.3.x to unaffected; h6.0 stays unverified while
  // 10 of 11 h6.0 entries have unparsed "?" bounds; the 2 h5.3-only records CVE-2025-48725 and CVE-2025-59386
  // carry unverified_overrides on quts-hero). The "QuTS hero h" prefix is required because CVE-2024-13086 and
  // CVE-2025-33032 carry qualifier "QuTS hero".
  X(
    "quts-hero",
    String.raw`^QuTS hero h5\.2\.(?:0\.(?:28[5-9]|29\d)\d|[1-9]\d?\.\d{4})(?: build \d{8})?$`,
    'QuTS hero with "QuTS hero h", e.g. QuTS hero h5.2.6.3195 build 20250715 (build optional). Only h5.2 from h5.2.0.2850 on is accepted; h5.3, h6.0, h5.1, h5.0, h4.5 and early h5.2.0 stay unverified.',
    [
      "QuTS hero h5.2.6.3195 build 20250715",
      "QuTS hero h5.2.0.2851 build 20240808",
      "QuTS hero h5.2.0.2850",
      "QuTS hero h5.2.9.3499 build 20260514",
      "QuTS hero h5.2.3.3006",
    ],
    [
      "QuTS hero h5.1.9.2954 build 20241120",
      "QuTS hero h5.0.1.2277 build 20230112",
      "QuTS hero h4.5.4.2626 build 20231225",
      "QuTS hero h5.2.0.2802 build 20240620",
      "QuTS hero h5.2.0.2849",
      "QuTS hero h5.3.0.3192 build 20250716",
      "QuTS hero h5.3.2.3354 build 20251225",
      "QuTS hero h5.3.0",
      "QuTS hero h6.0.0.3459 build 20260409",
      "h5.2.6.3195 build 20250715",
      "QTS 5.2.6.3195 build 20250715",
      "QuTS hero 5.2.6.3195",
      "QuTS hero h5.2.x",
      "QuTS hero h5.2.6.3195 Build 20250715",
    ],
    ["h5.2", "h5.3", "h5.1", "h5.0", "h4.5", "h6.0", "h5.2.0", "h5.2.0.2850"],
  ),
  X(
    "qutscloud",
    String.raw`^QuTS cloud c5\.2\.\d{1,2}\.\d{4}(?: build \d{8})?$`,
    'QuTScloud version with the "QuTS cloud c" prefix (two words), for example QuTS cloud c5.2.9.3468 build 20260413 (build optional). Only c5.2 is accepted; c5.1 and c5.0 stay unverified.',
    ["QuTS cloud c5.2.9.3468 build 20260413", "QuTS cloud c5.2.3.3006", "QuTS cloud c5.2.0.2851"],
    ["QuTScloud c5.2.9.3468 build 20260413", "c5.2.9.3468 build 20260413", "QuTS cloud c5.1.5.2651", "QuTS cloud c5.0.1.2374", "QuTS cloud c5.3.0.3500", "QuTS cloud 5.2.9.3468", "QuTS cloud c5.2.x"],
    ["c5.2", "c5.1", "c5.0"],
  ),
  X(
    "qes",
    String.raw`^2\.2\.\d{1,2}$`,
    "Three-part QES version on the 2.2 line, for example 2.2.0. Other lines stay unverified.",
    ["2.2.0", "2.2.1", "2.2.10"],
    ["2.1.0", "2.3.0", "3.0.0", "2.2", "2.2.0.1", "QES 2.2.0", "v2.2.0"],
    ["2.2"],
  ),
  X(
    "qulog-center",
    String.raw`^1\.8\.\d{1,2}\.\d{1,4}$`,
    "Four-part version on the 1.8 line from App Center, for example 1.8.2.927 (leave off any date in parentheses). Other lines stay unverified.",
    ["1.8.2.927", "1.8.0.888", "1.8.2.923"],
    ["1.7.0.831", "1.5.0.738", "1.9.0.1000", "2.0.0.1", "1.8.2", "1.8.x.x", "1.8.2.927 ( 2025/09/17 )", "v1.8.2.927"],
    ["1.8"],
  ),
  X(
    "media-streaming-add-on",
    String.raw`^500\.1\.\d{1,2}(?:\.\d{1,3})?$`,
    "Version on the 500.1 line from App Center, for example 500.1.1.6 or 500.1.1 (leave off any date in parentheses). Other lines stay unverified.",
    ["500.1.1.6", "500.1.1.5", "500.1.1"],
    ["500.0.1.0", "500.2.0.1", "500.1", "500.1.x", "500.1.1.6 ( 2024/08/02 )", "v500.1.1.6"],
    ["500.1"],
  ),
  X(
    "qunetswitch",
    String.raw`^2\.0\.\d{1,2}\.\d{1,4}$`,
    "Four-part firmware version on the 2.0 line, for example 2.0.5.0906. Other lines stay unverified.",
    ["2.0.5.0906", "2.0.4.0415", "2.0.0.1"],
    ["1.9.0.0100", "2.1.0.0100", "2.0.5", "2.0.x", "v2.0.5.0906"],
    ["2.0"],
  ),
  X(
    "qufirewall",
    String.raw`^2\.4\.\d{1,2}$`,
    "Three-part version on the 2.4 line from App Center, for example 2.4.1 (leave off any date in parentheses). Other lines stay unverified.",
    ["2.4.1", "2.4.0", "2.4.10"],
    ["2.3.3", "2.5.0", "2.4", "2.4.1.0", "2.4.x", "2.4.1 ( 2024/02/01 )", "v2.4.1"],
    ["2.4"],
  ),
  X(
    "qnap-helpdesk",
    String.raw`^3\.3\.\d{1,2}$`,
    "Three-part version on the 3.3 line from App Center, for example 3.3.3. Other lines stay unverified.",
    ["3.3.3", "3.3.1", "3.3.0"],
    ["3.0.3", "3.2.0", "3.4.0", "3.3", "3.3.3.1", "3.3.x", "v3.3.3"],
    ["3.3"],
  ),
  X(
    "mars-multi-application-recovery-service",
    String.raw`^1\.2\.\d{1,2}\.\d{1,4}$`,
    "Four-part version on the 1.2 line from App Center, for example 1.2.1.1686. Other lines stay unverified.",
    ["1.2.1.1686", "1.2.0.1000"],
    ["1.1.0.1000", "1.3.0.1000", "1.2.1", "1.2.x", "v1.2.1.1686"],
    ["1.2"],
  ),
  X(
    "myqnapcloud",
    String.raw`^1\.0\.\d{1,3}$`,
    "Three-part version on the 1.0 line from App Center, for example 1.0.52 (leave off any date in parentheses). Other lines stay unverified.",
    ["1.0.52", "1.0.0", "1.0.100"],
    ["1.1.0", "2.0.0", "1.0", "1.0.52.1", "1.0.x", "1.0.52 ( 2023/11/24 )", "v1.0.52"],
    ["1.0"],
  ),
  X(
    "qfiling",
    String.raw`^3\.13\.\d{1,2}$`,
    "Three-part version on the 3.13 line from App Center, for example 3.13.1. Other lines stay unverified.",
    ["3.13.1", "3.13.0", "3.13.10"],
    ["3.12.0", "3.14.0", "3.13", "3.13.1.0", "3.13.x", "v3.13.1"],
    ["3.13"],
  ),
  X(
    "malware-remover",
    String.raw`^6\.6\.\d{1,2}\.\d{8}$`,
    "Four-part version on the 6.6 line from App Center, for example 6.6.8.20251023. Other lines stay unverified.",
    ["6.6.8.20251023", "6.6.0.20250101"],
    ["6.5.0.20240101", "6.7.0.20260101", "6.6.8", "6.6.8.1234", "6.6.x", "v6.6.8.20251023"],
    ["6.6"],
  ),
  X(
    "music-station",
    String.raw`^5\.4\.\d{1,2}$`,
    "Three-part version on the 5.4 line from App Center, for example 5.4.0. Other lines stay unverified.",
    ["5.4.0", "5.4.1", "5.4.10"],
    ["5.3.0", "5.5.0", "5.4", "5.4.0.1", "5.4.x", "v5.4.0"],
    ["5.4"],
  ),
  X(
    "myqnapcloud-link",
    String.raw`^2\.4\.\d{1,3}$`,
    "Three-part version on the 2.4 line from App Center, for example 2.4.51. Other lines stay unverified.",
    ["2.4.51", "2.4.0", "2.4.100"],
    ["2.3.0", "2.5.0", "2.4", "2.4.51.1", "2.4.x", "v2.4.51"],
    ["2.4"],
  ),
  X(
    "ai-core",
    String.raw`^3\.4\.\d{1,2}$`,
    "Three-part version on the 3.4 line from App Center, for example 3.4.1. Other lines stay unverified.",
    ["3.4.1", "3.4.0", "3.4.10"],
    ["3.3.0", "3.5.0", "3.4", "3.4.1.0", "3.4.x", "v3.4.1"],
    ["3.4"],
  ),
  X(
    "qvr-firmware",
    String.raw`^5\.1\.\d{1,2}(?: build \d{8})?$`,
    "Three-part firmware version on the 5.1 line, for example 5.1.6 build 20250621 (build optional). Other lines stay unverified.",
    ["5.1.6 build 20250621", "5.1.0", "5.1.6"],
    ["5.0.0", "4.0.0", "5.2.0", "5.1", "5.1.6.1", "5.1.6 Build 20250621", "5.1.x", "v5.1.6"],
    ["5.1"],
  ),
  X(
    "qvr-pro",
    String.raw`^2\.7\.\d{1,2}\.\d{1,3}$`,
    "Four-part version on the 2.7 line from App Center, for example 2.7.4.14. Other lines stay unverified.",
    ["2.7.4.14", "2.7.0.1", "2.7.4.100"],
    ["2.6.0.1", "2.8.0.1", "2.7.4", "2.7.x", "v2.7.4.14"],
    ["2.7"],
  ),
  X(
    "qvp",
    String.raw`^2\.7\.\d{1,2}(?:\.\d{1,4})?$`,
    "QVP version on the 2.7 line, for example 2.7.4 or 2.7.5.1691. Other lines stay unverified.",
    ["2.7.4", "2.7.5.1691", "2.7.0", "2.7.10"],
    ["2.6.0", "2.8.0", "2.7", "2.7.4.1.2", "2.7.x", "QVP 2.7.4", "v2.7.4"],
    ["2.7"],
  ),
);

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

// Other pfSense products and the Fireware hold
// The umbrella pfsense product keeps no pattern (HELD_NO_PATTERN); N3 pins every product outside PATTERNS.

// N6: with the CE pattern set, a third-party record that names pfSense CE but lists one package version
// (CVE-2025-34175: Suricata 7.0.8_2; CVE-2025-34172: HAProxy 0.63_10; defaultStatus "unaffected", not filed
// by the vendor) must not clear a CE version. Before the pattern, every CE version was unverified; the pattern
// must not turn that into not_affected (rule 2; D-26 as ruled 2026-12-09). Real entries from u2-10b-cves.json.
const u210b = JSON.parse(readFileSync(`${repoRoot}packages/matcher/fixtures/u2-10b-cves.json`, "utf8")) as {
  id: string;
  affected: CnaAffected[];
}[];
for (const id of ["CVE-2025-34175", "CVE-2025-34172"])
  test(`N6: CE under the catalog pattern stays unverified on the third-party package-version record ${id}`, () => {
    const rec = u210b.find((r) => r.id === id);
    assert.ok(rec, `${id} missing from u2-10b-cves.json`);
    const entries = rec.affected.filter((a) => a.product === "pfSense CE").map((a) => normalizeEntry(a, { filedByVendor: false }));
    assert.equal(entries.length, 1);
    const versionPattern = get("pfsense-ce").version_pattern;
    assert.equal(typeof versionPattern, "string", "version_pattern not set");
    for (const version of ["2.8.1", "2.8.1-RELEASE", "2.9.1"]) {
      // the pattern accepts the version, so the unverified comes from the record, not from a rejecting pattern
      assert.ok(new RegExp(versionPattern as string).test(version), `pattern accepts ${version}`);
      assert.equal(evaluate(entries, { version, versionPattern }).status, "unverified", version);
    }
  });

test("P7: pfSense vendor notes explain the third-party package-version records for CE", () => {
  const j = JSON.parse(readFileSync(`${vendorsDir}/pfsense.json`, "utf8")) as { vendor: { notes?: string } };
  const notes = j.vendor.notes ?? "";
  assert.ok(notes.startsWith("Netgate does not file its own CVE records"), "existing note kept");
  assert.ok(
    notes.includes(
      "Some third-party records name pfSense CE but list package versions (Suricata, Snort, HAProxy, Status_Traffic_Totals); these show as unverified for CE. Check the package version in System > Package Manager. Per-package products (e.g. pfsense-pkg-frr) are used only when the CNA product string names the package.",
    ),
    "CE package-version note added",
  );
});

// Fireware OS hold (reviewed 2026-12-22): the matcher now reads the exact-start records this first waited for, but every
// train would still be cleared somewhere by silence or by a doubtful row, not by a statement about that train:
// - 12.x: CVE-2026-133523 names only 2025.1 up to 2026.5, so 12.x clears only through defaultStatus unaffected. Other
//   records with that bound name 12.x too. CVE-2026-13368 marks 12.0 up to 12.12.1 unaffected, where records with the
//   same bounds mark it affected.
// - 2025.x and 2026.x: five records published from 2025-09-15 on (CVE-2025-1547, -4106, -6946, -6947, -6999) name only
//   12.x, so these trains clear only through the default.
// - 11.x: most records do not name it and clear it only through the default.
test("N2b: Fireware OS has no version_pattern (every train is cleared by some record that does not name it)", () => {
  assert.ok(get("fireware-os").version_pattern == null);
});

// P4
const HINTS: Record<string, string> = {
  "dream-machines": UNIFI_OS_HINT,
  "dream-routers": UNIFI_OS_HINT,
  "cloud-gateways": UNIFI_OS_HINT,
  "fireware-os": "For example 12.11.9 or 2026.2.1",
  fortios: "Three-part release number, for example 7.4.14 (a leading v is fine; leave off the build number)",
  "pfsense-plus":
    "YY.MM or YY.MM.N, for example 25.11 or 25.11.1 (-RELEASE also accepted); a patch level such as 21.02-p1 shows as unverified",
  "cisco-secure-firewall-adaptive-security-appliance-asa-software":
    "Dotted form, for example 9.16.4.19. If the device shows 9.16(4)19 or 9.16(4.19), type 9.16.4.19 and keep the build number. Use the ASA software version, not the ROMMON or ASDM version.",
  "unifi-os-server": UNIFI_OS_SERVER_HINT,
};
for (const c of PATTERNS) if (c.hint) HINTS[c.slug] = c.hint;
// Held in U2.4e (no pattern, no hint), one reason each:
// - cisco-application-policy-infrastructure-controller-apic: a pattern would turn a labelled row (CVE-2024-20478) into
//   not_listed, a D-63 failure.
// - cisco-ios-xr-software: XR two-digit maintenance releases (6.6.25 is a maintenance of 6.6.2) order wrongly against
//   range bounds; needs a Cisco XR ordering rule in the matcher.
// - cisco-meraki-mr-wireless-access-points-software, cisco-meraki-mv-firmware, cisco-campus-gateway-software: records
//   list a subset of the affected releases under defaultStatus unknown, so unlisted affected releases give not_listed
//   (the Meraki MX shape).
// - cisco-ise-passive-identity-connector: its records list fewer releases than the ISE entry of the same record, so a
//   connector on an affected release can give not_listed.
// - cisco-utd-snort-ips-engine-software: records list only some releases of a train under defaultStatus unknown, so
//   unlisted affected releases give not_listed (r3 M1).
// - cisco-secure-email: records list only some builds of a release, so another build of an affected release gives
//   not_listed (r3 S1).
// - cisco-telepresence-video-communication-server-vcs-expressway: records list only some releases of a train under
//   defaultStatus unknown (X14.0.0 and X8.5.2 skipped between listed releases), so an unlisted affected release gives
//   not_listed (r4 M1).
// - fortisandbox-cloud and fortisandbox-paas: some records list only the other numbering scheme (24.1, 23.4.4374) under
//   defaultStatus unaffected, so every three-part version falls to not_affected (r4 M2).
// - cisco-license-on-prem: records list only the newest affected release (CVE-2024-20419 lists only 8-202206, the
//   advisory says "and earlier"), so earlier releases, including other trains, give not_listed (r6 M1).
// - cisco-finesse: CVE-2024-20404 and CVE-2024-20405 list only 12.6(2) builds while the advisory covers 11.6(1) and
//   earlier trains, so those give not_listed (r6 M2).
// - unifi-network-application: previously held for CVE-2024-42028 ("8.4.62 and earlier" as single-point <= 8.4.62),
//   which NORMALIZER_VERSION 8 (U2.10e) turned to unverified for earlier versions; hold released 2026-12-28 after
//   auditing all 16 hosted records (capped to 6.x–10.x).
// - ltu-ptp: one record (CVE-2026-116837, 0 to < 1.5.7); whether LTU PTP radios also run a 2.x firmware line (as
//   LTU PTMP does) is unchecked, and such a version would be cleared.
// - unifi-protect-application: CVE-2026-21633 and CVE-2026-21634 write "6.1.79 < 6.2.72" while the description says
//   "6.1.79 and earlier", so 4.x, 5.x and 6.0.x would give not_affected (r1 M1; pinned below). CVE-2025-23164 ("5.3.41
//   and earlier") is an equal-bound range and stays unverified either way.
// - unifi-access-application: CVE-2025-52665 lists 3.3.22 through 3.4.31 while the description says "fixed in Version
//   4.0.21", so 4.0.0 to 4.0.20 would give not_affected (r1 S2; pinned below).
// Held after #182 (new products), one reason each:
// - cisco-ios-xe-software: records list exact releases under defaultStatus unknown and skip whole trains between
//   listed ones (CVE-2025-20196 lists 16.1 to 16.5 and 17.x and skips 16.6 to 16.12), so the skipped trains give
//   not_listed though the record cannot speak for them. 3.x rebuilds such as 3.18.2aSP also order before their base.
// - cisco-catalyst-sd-wan-manager: records skip whole trains (CVE-2026-20128 lists up to 20.6 plus a few later builds
//   while its text says only 20.18 and later are not affected; CVE-2026-20182, a 2026 record whose text names no
//   release, lists nothing past 20.3.2), so 20.9.5 to 20.16.x give not_listed.
// - cisco-small-business-rv-series-router-firmware: one product string spans RV016/042/042G/082 (4.x, 3.x-tm),
//   RV320/325 (1.x, 1.3.1x-tm), RV340/340W/345/345P (1.0.0x.xx) and other lines (RV160/260); CVE-2023-20118 names
//   RV016/042/082 but lists only RV320 1.x builds, so 4.2.3.14 and the other real 2.x-4.x and -tm builds give
//   not_listed. A pattern for the RV340 line alone shows no silent miss,
//   but RV340 1.0.01.17 compares equal to RV320 1.0.1.17 and reads affected on 10 RV320-only records; it waits for the
//   product to be split per model line.
// - cisco-ios-software: records skip rebuilds inside a listed series (CVE-2017-6737 lists 15.0(2)EX2 and
//   15.0(2)EX8 but not EX3 to EX5, which other records list) and skip whole trains and series between listed ones,
//   so affected releases give not_listed.
// - cisco-nexus-dashboard: the records list releases inconsistently. CVE-2024-20281 lists 3.0(1f) but not 3.0(1i),
//   which the same-day CVE-2024-20282 and CVE-2024-20283 list; the September 2026 hardening records (CVE-2026-20322 and
//   siblings) start at 2.1 while CVE-2026-20041 and CVE-2026-20042 (April 2026) list 1.1 and 2.0; and the hardening
//   records mix the spellings 4.2.1 and 4.1(1g). So 3.0(1i) and the 1.1 and 2.0 releases give not_listed.
// - cisco-prime-infrastructure: CVE-2022-20656 and CVE-2022-20657 list one or two releases per train (3.4.0 but not
//   3.4.1 or 3.4.2, 3.9.0 but not 3.9.1), so older maintenance releases give not_listed. A 3.10-only pattern is
//   blocked too: CVE-2026-20111 lists 3.10.6 Update 01 but not 3.10.6 Update 02 or 3.10.6 Security Update 03, which
//   CVE-2026-20075 lists, and the 3.10 spellings mix 3.10, 3.10.0, 3.10_DP1, "Update NN" and "Security Update NN".
// Held after the 2026-12-19 new-product pattern review, one reason each:
// - photo-station: 8 of 13 records are QNAP date-suffix rows (CVE-2023-47221: "6.4.x" to < "6.4.2 ( 2023/12/15 )", U2.18 group D) and 3 are
//   QTS-keyed prose, so they give no verdict; the 6.4-only pattern waits for group D.
// - cisco-secure-email-and-web-manager: records list only some builds of a release (14.2.1-020 is listed by
//   CVE-2024-20256 but not by CVE-2025-20393, which lists 14.2.0-224 and 14.3.0-120), so another build of an affected
//   release gives not_listed (the cisco-secure-email shape).
// - cisco-data-center-network-manager: records skip builds that sibling records list (CVE-2024-20281 lists 12.1.1e but
//   not 12.1.1 or 12.1.1p) and mix spellings for one line (12.1(1) and 12.1.1, 11.5(3a), 10.3(1)R(1)), so an unlisted
//   affected build gives not_listed (the cisco-nexus-dashboard family).
// Held after the 2026-12-28 Fortinet audit:
// - fortios-6k7k: both hosted records (CVE-2023-25610 and CVE-2023-27997) list sparse exact releases and gapped ranges
//   (e.g. 6.4.2, 6.4.6, 6.4.8, 6.4.10, 6.4.12; 7.0.5, 7.0.10) under defaultStatus unaffected while CVE-2023-25610's text
//   calls 6.4.0-6.4.10 and 6.2.0-6.2.10 and below affected and CVE-2023-27997's solutions name 7.0.12+ and 6.2.15+, so
//   unlisted versions such as 6.4.9, 6.2.8 and 7.0.6 would read not_affected (pinned below).
// Held after the 2026-12-28 QNAP audit:
// - license-center: its six hosted records cover disjoint trains under defaultStatus unaffected (CVE-2024-48863,
//   CVE-2024-50406, CVE-2025-22483 and CVE-2025-62851 list 1.9.x without 2.0.x; CVE-2025-52871 and CVE-2025-53597
//   list 2.0.x without 1.9.x), so either train clears on the other train's records by silence alone.
// - notification-center: its two hosted records cover disjoint trains under defaultStatus unaffected (CVE-2025-54167
//   lists 1.9.x, 2.1.x and 3.0.x without 1.10.x; CVE-2025-58468 lists only 1.10.0 to < 1.10.0.3291 without 1.9, 2.1 or
//   3.0), so any patterned train clears on the other record by silence alone.
// - hyper-data-protector: its two hosted records cover disjoint trains under defaultStatus unaffected (CVE-2025-59389
//   lists only 2.2.x < 2.2.4.1; CVE-2025-59388 lists only 2.3.x < 2.3.1.455), so either train clears on the other record
//   by silence alone.
// Held after the 2026-12-28 Cisco audit (9 remaining Cisco products; cisco-nexus-dashboard-insights and
// cisco-industrial-ethernet-switches took patterns):
// - cisco-secure-web-appliance: records list only some builds of a release under defaultStatus unknown (CVE-2024-20256
//   lists 11.8.0-414 and 11.8.1-023 while skipping 11.8.0-429 and 11.8.0-453; same-day CVE-2025-20207 skips 14.5.0-537
//   and 14.5.0-673 listed by CVE-2025-20184), so unlisted affected builds give not_listed.
// - cisco-catalyst-sd-wan-controller: CVE-2026-20182 skips interior builds (20.12.5.4, 20.12.7.1, 20.9.9.1) and
//   same-day CVE-2026-20312 omits 25 versions (20.15.x, 20.16.1, 20.18.x, 26.1.x) listed by CVE-2026-20304; records
//   also mix 3-part, 4-part, letter (19.0.1a) and zero-padded (19.2.097) spellings.
// - cisco-sd-wan-vedge: records skip builds listed by siblings across Router and Cloud entries (CVE-2020-26071 skips
//   19.2.31/32/4/929 listed by CVE-2021-1461; CVE-2024-20496 skips 20.6.6-20.6.8 listed by CVE-2022-20775).
// - cisco-business-wireless-access-point-software: same-day records skip builds listed by siblings (CVE-2024-20271
//   skips 10.6.2.0 listed by CVE-2024-20265; CVE-2024-20336 skips 1.0.0.9-1.0.0.17 listed by CVE-2024-20335) and span
//   disjoint Small Business 100/300/500 Series / WAP371 (1.x) and separate 10.x AP lines.
// - cisco-fxos: CVE-2026-20099 skips whole trains (2.2.x before 2.3.x, plus 2.8.x including 2.8.1.105 and 2.9.x
//   between 2.6.x and 2.10.x, all listed by CVE-2024-20294), so unlisted trains give not_listed.
// - cisco-aironet-access-point-software: CVE-2024-20265 and CVE-2024-20271 mix 8.x.y.z with Mobility Express
//   (8.5.182.11 ME), omit interior AireOS builds (8.10.120.0, 8.10.180.0, 8.5.108.0) listed by WLC CVE-2025-20191, and
//   stop at 8.10.185.0 while WLC lists 8.10.190.0.
// - cisco-small-business-smart-and-managed-switches: two switch families share one slug (CBS250/CBS350 in
//   CVE-2024-20263 with zero-padded builds 2.2.7.07 and 2.2.8.04; SG350/SG350X in CVE-2026-20185 listing only 2.5.9.54
//   and 2.5.9.55), so cross-family and earlier SG350 queries give not_listed.
// - cisco-wireless-lan-controller: CVE-2025-20191 omits 8.3.200.200 (listed by sibling AireOS CVE-2024-20265; gives
//   not_listed above 8.3.150.0), omits 8.10.111.0 and 8.10.161.0, and lists sparse 8.5.182.* ES rebuilds.
// - cisco-secure-access-control-system: KEV-only record CVE-2018-0147 has unparsed version "Cisco Secure Access Control System".
// Fireware OS is held too (see N2b).
// NAMED in catalog-no-pattern.test.ts (U2.5, NP4) mirrors this list: releasing a hold edits both.
const HELD_NO_PATTERN = [
  "ltu-ptp",
  "unifi-protect-application",
  "unifi-access-application",
  "cisco-license-on-prem",
  "cisco-finesse",
  "cisco-telepresence-video-communication-server-vcs-expressway",
  "fortisandbox-cloud",
  "fortisandbox-paas",
  "cisco-utd-snort-ips-engine-software",
  "cisco-secure-email",
  "cisco-ios-xr-software",
  "cisco-meraki-mr-wireless-access-points-software",
  "cisco-meraki-mv-firmware",
  "cisco-campus-gateway-software",
  "cisco-ise-passive-identity-connector",
  "cisco-application-policy-infrastructure-controller-apic",
  "cisco-ios-xe-software",
  "cisco-catalyst-sd-wan-manager",
  "cisco-small-business-rv-series-router-firmware",
  "cisco-ios-software",
  "cisco-nexus-dashboard",
  "cisco-prime-infrastructure",
  "photo-station",
  "cisco-secure-email-and-web-manager",
  "cisco-data-center-network-manager",
  "fortios-6k7k",
  "license-center",
  "notification-center",
  "hyper-data-protector",
  // Umbrella bucket whose third-party exact-only records mix CE/Plus and package strings ("pfSense 2.8.1, Suricata package 7.0.8_3"); pfsense-ce and pfsense-plus are the patterned OS products.
  "pfsense",
  "cisco-secure-web-appliance",
  "cisco-catalyst-sd-wan-controller",
  "cisco-sd-wan-vedge",
  "cisco-business-wireless-access-point-software",
  "cisco-fxos",
  "cisco-aironet-access-point-software",
  "cisco-small-business-smart-and-managed-switches",
  "cisco-wireless-lan-controller",
  "cisco-secure-access-control-system",
];
const EMPTY_HINTS = [
  "fortiproxy",
  "fortimanager",
  "fortianalyzer",
  "cisco-secure-firewall-threat-defense-ftd-software",
  "cisco-secure-firewall-management-center-fmc",
];

for (const [slug, hint] of Object.entries(HINTS))
  test(`P4: ${slug} version_hint equals the recorded string`, () => {
    assert.equal(get(slug).version_hint, hint);
  });

// U2.4e: every hint example is itself accepted by the product's pattern, and the held products stay unpatterned.
for (const c of PATTERNS.filter((c) => c.hint))
  test(`P5: ${c.slug} hint names an accepted example`, () => {
    const vp = get(c.slug).version_pattern;
    assert.equal(typeof vp, "string", "version_pattern not set");
    const re = new RegExp(vp as string);
    const hint = c.hint as string;
    assert.ok(c.record.some((v) => re.test(v) && hint.includes(v)), `${c.slug} hint example not accepted`);
    // every version-like token in the hint is part of an accepted example, a counterexample, or a named mention
    const known = [...c.record, ...c.reject, ...(c.mentions ?? [])];
    // whole-token equality (r2 N10): a short token such as "3" must be a token of a known example itself
    const tokenRe = /[A-Za-z]*\d+(?:[.()_-][A-Za-z0-9]+)*/g;
    const knownTokens = new Set(known.flatMap((k) => k.match(tokenRe) ?? []));
    for (const t of hint.match(tokenRe) ?? [])
      assert.ok(knownTokens.has(t), `${c.slug} hint token ${JSON.stringify(t)} is not an accepted, rejected or mentioned example`);
  });

// P6 also holds the empty-on-purpose hints (6: Meraki MR left the list when it was held in U2.4e; the UniFi gateway products, Meraki MX and SonicOS got a hint); null or absent, as the lint rejects an empty string.
test("P6: the 44 U2.4e products, QuMagie, QTS, FortiPortal, SMA 100, FortiWeb, FortiADC, SonicWall Email Security, Meraki MX, SonicOS, the 17 Ubiquiti ones, the 12 earlier ones, the 11 audited Ubiquiti ones, the 13 audited Fortinet ones, the 18 audited QNAP ones, the 7 audited Ubiquiti/WatchGuard/pfSense ones, and the 2 audited Cisco ones carry a pattern; the 39 held products carry none; 5 hints stay empty", () => {
  assert.equal(PATTERNS.length, 133);
  assert.equal(new Set(PATTERNS.map((c) => c.slug)).size, 133);
  assert.equal(HELD_NO_PATTERN.length, 39);
  for (const c of PATTERNS) assert.equal(typeof get(c.slug).version_pattern, "string", `${c.slug} has no pattern`);
  assert.equal(new Set(EMPTY_HINTS).size, 5);
  for (const slug of EMPTY_HINTS) assert.ok(get(slug).version_hint == null, `${slug} hint should be empty`);
});

// One named test per held product, so a failure names it.
for (const slug of HELD_NO_PATTERN)
  test(`H: ${slug} stays held (no pattern, no hint)`, () => {
    assert.ok(get(slug).version_pattern == null, `${slug} must stay held`);
    assert.ok(get(slug).version_hint == null, `${slug} hint must stay empty`);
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

// r3 N5 (was N4): matcher-level pins for the QNAP hint promises (leading zeros, flavour prefix, v prefix), from real records.
const pilotRecords = pilot as unknown as { id: string; affected: CnaAffected[] }[];
const verdictOf = (affected: CnaAffected[], slug: string, version: string) =>
  evaluate(affected.map((a) => normalizeEntry(a)), { version, versionPattern: get(slug).version_pattern as string }).status;
const pilotAffected = (id: string): CnaAffected[] => {
  const r = pilotRecords.find((f) => f.id === id);
  assert.ok(r, `${id} missing from pilot-cves.json`);
  return r.affected;
};
// CVE-2021-28799 (HBS 3), all six real entries copied from the hosted record; CVE data is parsed, never run.
const hbsEntry = (lessThan: string): CnaAffected => ({
  vendor: "QNAP Systems Inc.",
  product: "HBS 3",
  defaultStatus: "unknown",
  versions: [{ version: "unspecified", lessThan, versionType: "custom", status: "affected" }],
});
const HBS_28799: CnaAffected[] = ["v16.0.0415", "v3.0.210412", "v3.0.210411", "v3.0.210411", "v16.0.0419", "v16.0.0419"].map(hbsEntry);
for (const [id, slug, version, want] of [
  ["CVE-2025-68404", "qurouter", "2.6.4.1", "not_affected"],
  ["CVE-2025-68404", "qurouter", "2.6.4.0", "affected"],
  ["CVE-2026-22896", "network-virtual-switch", "QuTS hero h5.2.1.2928", "affected"],
  // U2.10e item 3: the bound is "< c5.2.4.3041 build 20250211", so the fix release without a build cannot be placed.
  ["CVE-2026-22896", "network-virtual-switch", "QuTS cloud c5.2.4.3041", "unverified"],
  ["CVE-2026-22896", "network-virtual-switch", "QuTS cloud c5.2.4.3041 build 20250211", "not_affected"],
  // r11: QNAP dated spellings ("_YYYYMMDD") are unparsed under NV8, so the installed version is "version format not
  // recognised" and unverified (was affected / not_affected). The undated 5.0.0.3 / 5.0.0.4 pins below keep the verdicts.
  ["CVE-2025-29895", "qsync-central", "5.0.0.3_20260119", "unverified"],
  ["CVE-2025-29895", "qsync-central", "5.0.0.4_20260120", "unverified"],
  ["CVE-2025-29895", "qsync-central", "5.0.0.3", "affected"],
  ["CVE-2025-29895", "qsync-central", "5.0.0.4", "not_affected"],
  ["CVE-2026-50612", "qumagie", "2.9.1", "affected"],
  ["CVE-2026-50612", "qumagie", "2.9.2", "not_affected"],
  ["CVE-2026-41545", "qumagie", "2.9.0", "affected"],
  // ASA: a ROM monitor version (1.1.15) or an ASDM version (7.18.1) in the version field is unverified, not not_listed.
  ["CVE-2026-76418", "cisco-secure-firewall-adaptive-security-appliance-asa-software", "1.1.15", "unverified"],
  ["CVE-2026-76418", "cisco-secure-firewall-adaptive-security-appliance-asa-software", "7.18.1", "unverified"],
] as const)
  test(`N5 evaluate: ${id} ${slug} ${version} is ${want}`, () => {
    assert.equal(verdictOf(pilotAffected(id), slug, version), want);
  });
// CVE-2025-52425 (QuMagie), the real entry copied from the hosted record: an equal-bound range "2.7.x < 2.7.0" under
// defaultStatus unaffected. It must never clear a version, so 2.7.0 and an unlisted 2.6.9 are unverified, not not_affected.
// The pattern must accept the version, so the unverified comes from the range, not from a missing or rejecting pattern.
const QUMAGIE_52425: CnaAffected[] = [
  {
    vendor: "QNAP Systems Inc.",
    product: "QuMagie",
    defaultStatus: "unaffected",
    versions: [{ version: "2.7.x", lessThan: "2.7.0", versionType: "custom", status: "affected" }],
  },
];
for (const version of ["2.7.0", "2.6.9"])
  test(`N5 evaluate: CVE-2025-52425 qumagie ${version} is unverified (equal-bound range)`, () => {
    const vp = get("qumagie").version_pattern;
    assert.equal(typeof vp, "string", "version_pattern not set");
    assert.ok(new RegExp(vp as string).test(version), `pattern accepts ${version}`);
    assert.equal(verdictOf(QUMAGIE_52425, "qumagie", version), "unverified");
  });
test("N5 evaluate: CVE-2021-28799 hybrid-backup-sync v16.0.0418 is affected", () => {
  assert.equal(verdictOf(HBS_28799, "hybrid-backup-sync", "v16.0.0418"), "affected");
});
test("N5 evaluate: CVE-2021-28799 hybrid-backup-sync v3.0.210410 is affected (3.0 train, all six entries)", () => {
  assert.equal(verdictOf(HBS_28799, "hybrid-backup-sync", "v3.0.210410"), "affected");
});
// r7 N5: 3.0.210412 is the fixed build for QTS 4.3.6, but no entry is tied to a platform, so the
// "< v16.0.0415" entry covers every 3.0.x build. Known over-report (not a silent miss); this pin notices a change.
test("N5 evaluate: CVE-2021-28799 hybrid-backup-sync v3.0.210412 over-reports as affected", () => {
  assert.equal(verdictOf(HBS_28799, "hybrid-backup-sync", "v3.0.210412"), "affected");
});

// Meraki MX (2026-12-22), real entries from u2-10d-cves.json, normalised the way ingest does it: filed by Cisco, with the
// product's own partial_exact_lists value. A listed release is affected; anything else is unverified, never cleared.
// The label for CVE-2024-20509 says 18.107.12 is affected and 18.107.13 is fixed, and its values are junk (-16-2, -3).
const u210d = JSON.parse(readFileSync(`${repoRoot}packages/matcher/fixtures/u2-10d-cves.json`, "utf8")) as {
  id: string;
  affected: CnaAffected[];
}[];
for (const [id, version, want] of [
  ["CVE-2026-76463", "MX 18.211.2", "affected"],
  ["CVE-2026-76463", "16.2", "affected"],
  ["CVE-2026-76463", "18.211.2", "unverified"],
  ["CVE-2026-76463", "MX 18.211.3", "unverified"],
  ["CVE-2026-76463", "MX 16.2", "unverified"],
  ["CVE-2025-20212", "18.107.12", "unverified"],
  ["CVE-2024-20509", "18.107.12", "unverified"],
  ["CVE-2024-20509", "18.107.13", "unverified"],
  ["CVE-2024-20509", "16.2", "unverified"],
] as const)
  test(`MX1: ${id} Meraki MX ${version} is ${want} under the catalog pattern and flag`, () => {
    const mx = get("cisco-meraki-mx-firmware");
    assert.equal(typeof mx.version_pattern, "string", "version_pattern not set");
    assert.equal(mx.partial_exact_lists, true, "the pattern is only safe with partial_exact_lists");
    // the pattern accepts the version, so an unverified comes from the record, not from a rejecting pattern
    assert.ok(new RegExp(mx.version_pattern as string).test(version), `pattern accepts ${version}`);
    const affected = u210d.find((r) => r.id === id)?.affected.filter((a) => a.product === "Cisco Meraki MX Firmware") ?? [];
    assert.equal(affected.length, 1, `${id} has one Meraki MX entry`);
    const entries = affected.map((a) => normalizeEntry(a, { filedByVendor: true, partialList: mx.partial_exact_lists }));
    assert.equal(evaluate(entries, { version, versionPattern: mx.version_pattern }).status, want);
  });

// Ubiquiti pins, real entries copied from the hosted records (CVE data is parsed, never run). Each version is
// accepted by the product's pattern, so the verdict comes from the record, not from a missing or rejecting pattern.
const ubnt = (product: string, v: Record<string, string>): CnaAffected => ({
  vendor: "Ubiquiti Inc",
  product,
  defaultStatus: "unaffected",
  versions: [{ ...v, status: "affected", versionType: "semver" }],
});
// CVE-2026-116836: airMAX M 0 to < 6.3.26.
const AIRMAX_116836 = [ubnt("airMAX M", { version: "0", lessThan: "6.3.26" })];
// CVE-2025-23091: the equal-bound shape ("4.1.11 < 4.1.11") under defaultStatus unaffected never clears a version;
// since NORMALIZER_VERSION 12 (U2.18) versions below 4.1.11 are affected and 4.1.11 and up unverified.
const UCK_23091 = [ubnt("UCK-Enterprise", { version: "4.1.11", lessThan: "4.1.11" })];
for (const [id, entries, slug, version, want] of [
  ["CVE-2026-116836", AIRMAX_116836, "airmax-m", "6.3.25", "affected"],
  ["CVE-2026-116836", AIRMAX_116836, "airmax-m", "6.3.26", "not_affected"],
  ["CVE-2025-23091", UCK_23091, "cloud-keys", "4.1.10", "affected"],
  ["CVE-2025-23091", UCK_23091, "cloud-keys", "4.1.11", "unverified"],
  ["CVE-2025-23091", UCK_23091, "cloud-keys", "5.1.31", "unverified"],
] as const)
  test(`N5 evaluate: ${id} ${slug} ${version} is ${want}`, () => {
    const vp = get(slug).version_pattern;
    assert.equal(typeof vp, "string", "version_pattern not set");
    assert.ok(new RegExp(vp as string).test(version), `pattern accepts ${version}`);
    assert.equal(verdictOf([...entries], slug, version), want);
  });
// CVE-2026-21639 lists airMAX M 0 to < 6.3.24 beside airMAX AC 0 to < 8.7.21 (separate product airmax-ac). An AC
// version typed for airMAX M must be unverified, not cleared by the M range (r2 S1).
const AIRMAX_21639 = [ubnt("airMAX M", { version: "0", lessThan: "6.3.24" })];
test("N5 evaluate: CVE-2026-21639 airmax-m 8.7.20 (an airMAX AC version) is unverified", () => {
  assert.equal(verdictOf([...AIRMAX_21639], "airmax-m", "8.7.20"), "unverified");
});
// Why the four products are held (r1 M1, S2; r2 N2): under the UniFi pattern these real records would clear a version their
// own description calls affected. If a matcher change makes these unverified, the products can take the pattern.
// CVE-2026-21633: "6.1.79 and earlier", written as 6.1.79 to < 6.2.72.
const PROTECT_21633 = [ubnt("UniFi Protect Application", { version: "6.1.79", lessThan: "6.2.72" })];
// CVE-2025-52665: "fixed in Version 4.0.21", written as 3.3.22 to <= 3.4.31.
const ACCESS_52665 = [ubnt("UniFi Access Application", { version: "3.3.22", lessThanOrEqual: "3.4.31" })];
const NETWORK_42028 = [ubnt("UniFi Network Application", { version: "8.4.62", lessThanOrEqual: "8.4.62" })];
const LTU_PTP_116837 = [ubnt("LTU PTP", { version: "0", lessThan: "1.5.7" })];
for (const [id, entries, slug, version] of [
  ["CVE-2026-21633", PROTECT_21633, "unifi-protect-application", "6.0.34"],
  ["CVE-2026-21633", PROTECT_21633, "unifi-protect-application", "5.3.45"],
  ["CVE-2025-52665", ACCESS_52665, "unifi-access-application", "4.0.20"],
  // CVE-2026-116837: LTU PTP 0 to < 1.5.7; a 2.x line, if PTP radios run one, would be cleared.
  ["CVE-2026-116837", LTU_PTP_116837, "ltu-ptp", "2.4.2"],
] as const)
  test(`H-why: ${id} ${slug} ${version} would be not_affected under the UniFi pattern, so ${slug} stays held`, () => {
    assert.ok(get(slug).version_pattern == null, `${slug} must stay held`);
    assert.equal(evaluate(entries.map((a) => normalizeEntry(a)), { version, versionPattern: UNIFI }).status, "not_affected");
  });
// CVE-2024-42028: "8.4.62 and earlier", written as 8.4.62 to <= 8.4.62 (one point). Since NORMALIZER_VERSION 8 (U2.10e) the
// single-point shape keeps 8.4.62 affected and makes an earlier version unverified, not cleared (hold released 2026-12-28).
test("H-why: CVE-2024-42028 unifi-network-application 8.3.32 is unverified under the UniFi pattern (hold reason gone)", () => {
  assert.equal(evaluate(NETWORK_42028.map((a) => normalizeEntry(a)), { version: "8.3.32", versionPattern: UNIFI }).status, "unverified");
});
// UniFi Express pins (cvelistV5, 2026-12-19). CVE-2026-77544: Express 0 to < 4.0.21; CVE-2026-34909: 0 to < 4.0.14;
// CVE-2024-22054: the equal-bound "3.2.5 < 3.2.5" shape, which never clears a version.
const EXPRESS_77544 = [ubnt("Express", { version: "0", lessThan: "4.0.21" })];
const EXPRESS_34909 = [ubnt("Express", { version: "0", lessThan: "4.0.14" })];
const EXPRESS_22054 = [ubnt("UniFi Express", { version: "3.2.5", lessThan: "3.2.5" })];
for (const [id, entries, version, accepted, want] of [
  ["CVE-2026-77544", EXPRESS_77544, "4.0.20", true, "affected"],
  ["CVE-2026-77544", EXPRESS_77544, "4.0.21", true, "not_affected"],
  ["CVE-2026-77544", EXPRESS_77544, "3.2.4", true, "affected"],
  ["CVE-2026-77544", EXPRESS_77544, "4.1.0", true, "not_affected"],
  ["CVE-2026-34909", EXPRESS_34909, "4.0.13", true, "affected"],
  ["CVE-2026-34909", EXPRESS_34909, "4.0.14", true, "not_affected"],
  ["CVE-2024-22054", EXPRESS_22054, "3.2.5", true, "unverified"],
  ["CVE-2024-22054", EXPRESS_22054, "4.0.21", true, "unverified"],
  // an Express 7 (UniFi OS 5.x) or UniFi Network (9.x) version is rejected, so unverified
  ["CVE-2026-77544", EXPRESS_77544, "5.1.12", false, "unverified"],
  ["CVE-2026-77544", EXPRESS_77544, "9.0.114", false, "unverified"],
] as const)
  test(`N5 evaluate: ${id} unifi-express ${version} is ${want}${accepted ? "" : " (pattern rejects it)"}`, () => {
    const vp = get("unifi-express").version_pattern;
    assert.equal(typeof vp, "string", "version_pattern not set");
    assert.equal(new RegExp(vp as string).test(version), accepted, `pattern ${accepted ? "accepts" : "rejects"} ${version}`);
    assert.equal(verdictOf([...entries], "unifi-express", version), want);
  });
// Why the major is capped at 4: under the usual UniFi pattern those versions read not_affected on the "0 to < 4.0.21" range.
for (const version of ["5.1.12", "9.0.114"])
  test(`N5-why: CVE-2026-77544 unifi-express ${version} is not_affected under the UniFi pattern, which the catalog pattern rejects`, () => {
    assert.equal(evaluate(EXPRESS_77544.map((a) => normalizeEntry(a)), { version, versionPattern: UNIFI }).status, "not_affected");
    const vp = get("unifi-express").version_pattern;
    assert.equal(typeof vp, "string", "version_pattern not set");
    assert.equal(new RegExp(vp as string).test(version), false);
  });
// Other rejected spellings: a "v" prefix and a two-part version. Under an any-version pattern, v4.0.21 reads not_affected
// (a clear verdict from a spelling the catalog never saw) and 4.0 reads affected (the safe side, rejected only to stay exact).
for (const [version, want] of [
  ["v4.0.21", "not_affected"],
  ["4.0", "affected"],
] as const)
  test(`N5-why: CVE-2026-77544 unifi-express ${version} is ${want} under an any-version pattern, so the catalog pattern rejects it`, () => {
    assert.equal(evaluate(EXPRESS_77544.map((a) => normalizeEntry(a)), { version, versionPattern: ANY }).status, want);
    assert.equal(new RegExp(get("unifi-express").version_pattern as string).test(version), false);
  });

// 11 audited Ubiquiti products (2026-12-28): real-record evaluation pins from the hosted Ubiquiti vendor file.
const UISP_27216 = [ubnt("UISP Application", { version: "2.4.220", lessThan: "2.4.220" })];
const EDGESWITCH_77532 = [ubnt("EdgeMAX EdgeSwitch", { version: "0", lessThan: "1.12.2" })];
const EDGESWITCH_48978 = [ubnt("EdgeMAX EdgeSwitch", { version: "1.11.1", lessThan: "1.11.1" })];
const UBB_21638 = [ubnt("UniFi Building Bridge", { version: "0", lessThan: "3.1.7" })];
const UBB_XG_21638 = [ubnt("UniFi Building Bridge XG", { version: "0", lessThan: "1.2.3" })];
const UDB_21638 = [ubnt("UniFi Device Bridge", { version: "0", lessThan: "1.4.2" })];
const USW_25651 = [ubnt("UniFi Switches", { version: "0", lessThan: "4.0.6" })];
const USW_22054 = [ubnt("UniFi Switches", { version: "6.6.61", lessThan: "6.6.61" })];
const AF60_21639 = [ubnt("airFiber 60", { version: "0", lessThan: "2.6.8" })];
const AF60_XG_21639 = [ubnt("airFiber 60 XG", { version: "0", lessThan: "1.2.3" })];
const USG_25651 = [ubnt("UniFi Security Gateway (USG)", { version: "0", lessThan: "4.4.34" })];
const AIRMAX_AC_21639 = [ubnt("airMAX AC", { version: "0", lessThan: "8.7.21" })];
const LTE_22054 = [ubnt("UniFi LTE Backup", { version: "6.6.57", lessThan: "6.6.57" })];
for (const [id, entries, slug, version, accepted, want] of [
  ["CVE-2025-27216", UISP_27216, "uisp-application", "2.4.219", true, "affected"],
  ["CVE-2025-27216", UISP_27216, "uisp-application", "2.4.220", true, "unverified"],
  ["CVE-2025-27216", UISP_27216, "uisp-application", "3.0.0", false, "unverified"],
  ["CVE-2026-77532", EDGESWITCH_77532, "edgemax-edgeswitch", "1.12.1", true, "affected"],
  ["CVE-2026-77532", EDGESWITCH_77532, "edgemax-edgeswitch", "1.12.2", true, "not_affected"],
  ["CVE-2026-77532", EDGESWITCH_77532, "edgemax-edgeswitch", "2.0.0", false, "unverified"],
  ["CVE-2025-48978", EDGESWITCH_48978, "edgemax-edgeswitch", "1.11.0", true, "affected"],
  ["CVE-2025-48978", EDGESWITCH_48978, "edgemax-edgeswitch", "1.11.1", true, "unverified"],
  ["CVE-2026-21638", UBB_21638, "unifi-building-bridge", "3.1.5", true, "affected"],
  ["CVE-2026-21638", UBB_21638, "unifi-building-bridge", "3.1.7", true, "not_affected"],
  ["CVE-2026-21638", UBB_21638, "unifi-building-bridge", "4.0.0", false, "unverified"],
  ["CVE-2026-21638", UBB_XG_21638, "unifi-building-bridge-xg", "1.2.2", true, "affected"],
  ["CVE-2026-21638", UBB_XG_21638, "unifi-building-bridge-xg", "1.2.3", true, "not_affected"],
  ["CVE-2026-21638", UBB_XG_21638, "unifi-building-bridge-xg", "2.0.0", false, "unverified"],
  ["CVE-2026-21638", UDB_21638, "unifi-device-bridge", "1.4.1", true, "affected"],
  ["CVE-2026-21638", UDB_21638, "unifi-device-bridge", "1.4.2", true, "not_affected"],
  ["CVE-2026-21638", UDB_21638, "unifi-device-bridge", "2.0.0", false, "unverified"],
  ["CVE-2019-25651", USW_25651, "unifi-switches", "4.0.5", true, "affected"],
  ["CVE-2019-25651", USW_25651, "unifi-switches", "4.0.6", true, "not_affected"],
  ["CVE-2019-25651", USW_25651, "unifi-switches", "9.0.114", false, "unverified"],
  ["CVE-2024-22054", USW_22054, "unifi-switches", "6.6.60", true, "affected"],
  ["CVE-2024-22054", USW_22054, "unifi-switches", "6.6.61", true, "unverified"],
  ["CVE-2026-21639", AF60_21639, "airfiber-af60", "2.6.7", true, "affected"],
  ["CVE-2026-21639", AF60_21639, "airfiber-af60", "2.6.8", true, "not_affected"],
  ["CVE-2026-21639", AF60_21639, "airfiber-af60", "3.0.0", false, "unverified"],
  ["CVE-2026-21639", AF60_XG_21639, "airfiber-af60-xg", "1.2.2", true, "affected"],
  ["CVE-2026-21639", AF60_XG_21639, "airfiber-af60-xg", "1.2.3", true, "not_affected"],
  ["CVE-2026-21639", AF60_XG_21639, "airfiber-af60-xg", "2.0.0", false, "unverified"],
  ["CVE-2019-25651", USG_25651, "unifi-usg-firmware", "4.4.33", true, "affected"],
  ["CVE-2019-25651", USG_25651, "unifi-usg-firmware", "4.4.34", true, "not_affected"],
  ["CVE-2019-25651", USG_25651, "unifi-usg-firmware", "5.1.26", false, "unverified"],
  ["CVE-2026-21639", AIRMAX_AC_21639, "airmax-ac", "8.7.20", true, "affected"],
  ["CVE-2026-21639", AIRMAX_AC_21639, "airmax-ac", "8.7.21", true, "not_affected"],
  ["CVE-2026-21639", AIRMAX_AC_21639, "airmax-ac", "6.3.26", false, "unverified"],
  ["CVE-2024-22054", LTE_22054, "unifi-lte-backup", "6.6.56", true, "affected"],
  ["CVE-2024-22054", LTE_22054, "unifi-lte-backup", "6.6.57", true, "unverified"],
  ["CVE-2024-22054", LTE_22054, "unifi-lte-backup", "7.0.0", false, "unverified"],
] as const)
  test(`N5 evaluate: ${id} ${slug} ${version} is ${want}${accepted ? "" : " (pattern rejects it)"}`, () => {
    const vp = get(slug).version_pattern;
    assert.equal(typeof vp, "string", "version_pattern not set");
    assert.equal(new RegExp(vp as string).test(version), accepted, `pattern ${accepted ? "accepts" : "rejects"} ${version}`);
    assert.equal(verdictOf([...entries], slug, version), want);
  });
// Why each major version is capped: under the uncapped UniFi pattern, out-of-line or cross-product versions read not_affected.
for (const [id, entries, slug, version] of [
  ["CVE-2026-77532", EDGESWITCH_77532, "edgemax-edgeswitch", "2.0.0"],
  ["CVE-2026-21638", UBB_21638, "unifi-building-bridge", "4.0.0"],
  ["CVE-2026-21638", UBB_XG_21638, "unifi-building-bridge-xg", "2.0.0"],
  ["CVE-2026-21638", UDB_21638, "unifi-device-bridge", "2.0.0"],
  ["CVE-2019-25651", USW_25651, "unifi-switches", "9.0.114"],
  ["CVE-2026-21639", AF60_21639, "airfiber-af60", "3.0.0"],
  ["CVE-2026-21639", AF60_XG_21639, "airfiber-af60-xg", "2.0.0"],
  ["CVE-2019-25651", USG_25651, "unifi-usg-firmware", "5.1.26"],
  ["CVE-2026-21639", AIRMAX_AC_21639, "airmax-ac", "9.0.0"],
] as const)
  test(`N5-why: ${id} ${slug} ${version} is not_affected under the UniFi pattern, which the catalog pattern rejects`, () => {
    assert.equal(evaluate(entries.map((a) => normalizeEntry(a)), { version, versionPattern: UNIFI }).status, "not_affected");
    const vp = get(slug).version_pattern;
    assert.equal(typeof vp, "string", "version_pattern not set");
    assert.equal(new RegExp(vp as string).test(version), false);
  });

// QTS pins on real QNAP-filed records (qts-cves.json, copied from the hosted records; CVE data is parsed, never run).
// Each version is accepted by the qts pattern, so the verdict comes from the record, not from a missing or rejecting
// pattern. Normalised as hosted does for a QNAP-filed record (filedByVendor true).
const qtsRecords = JSON.parse(readFileSync(`${repoRoot}packages/matcher/fixtures/qts-cves.json`, "utf8")) as {
  id: string;
  affected: CnaAffected[];
}[];
const qtsVerdict = (id: string, version: string) => {
  const rec = qtsRecords.find((r) => r.id === id);
  assert.ok(rec, `${id} missing from qts-cves.json`);
  const entries = rec.affected.filter((a) => a.product === "QTS").map((a) => normalizeEntry(a, { filedByVendor: true }));
  assert.ok(entries.length > 0, `${id} has no QTS entry`);
  const versionPattern = get("qts").version_pattern;
  assert.equal(typeof versionPattern, "string", "version_pattern not set");
  assert.ok(new RegExp(versionPattern as string).test(version), `pattern accepts ${version}`);
  return evaluate(entries, { version, versionPattern: versionPattern as string }).status;
};
for (const [id, version, want] of [
  // fixed in QTS 5.2.3.3006 build 20250108
  ["CVE-2024-50405", "QTS 5.2.2.2950 build 20241114", "affected"],
  ["CVE-2024-50405", "QTS 5.2.3.3006 build 20250108", "not_affected"],
  // fixed in QTS 5.2.4.3079 build 20250321
  ["CVE-2024-56805", "QTS 5.2.3.3006 build 20250108", "affected"],
  ["CVE-2024-56805", "QTS 5.2.4.3079 build 20250321", "not_affected"],
  // fixed in QTS 5.2.3.3006 (and 5.1.9.2954)
  ["CVE-2024-14026", "QTS 5.2.2.2950 build 20241114", "affected"],
  // fixed in QTS 5.2.9.3410 build 20260214
  ["CVE-2025-62850", "QTS 5.2.8.3350 build 20251216", "affected"],
  ["CVE-2025-62850", "QTS 5.2.9.3410 build 20260214", "not_affected"],
  // the fix itself
  ["CVE-2024-13086", "QTS 5.2.0.2851 build 20240808", "not_affected"],
  // fixed in 5.1.4.2596; 5.2.0.2851 is a later build
  ["CVE-2023-51365", "QTS 5.2.0.2851 build 20240808", "not_affected"],
  // default unknown; every range ends at 4.4.2.1270
  ["CVE-2018-19943", "QTS 5.2.0.2851 build 20240808", "not_listed"],
  // unparsed "5.1.x .. < 5.2.0.2782"
  ["CVE-2024-32771", "QTS 5.2.0.2851 build 20240808", "unverified"],
  // unparsed "4.5.x, 4.4.x .." row
  ["CVE-2023-50358", "QTS 5.2.0.2851 build 20240808", "unverified"],
  // every affected range is a legacy 4.x train and a second entry lists 5.x as unaffected. The "4.2.6 .. < 4.2.6 build
  // 20240618" row parses under NV8, but its bound differs from its start only by a build, and NV8 (r11) lets a
  // build-decided rule give only affected: the matcher reports "could not evaluate" for it, and an unplaced rule blocks
  // every clear verdict. So unverified, as under NV7 (was not_affected earlier in this PR).
  ["CVE-2023-39300", "QTS 5.2.1.2930 build 20241025", "unverified"],
] as const)
  test(`N5 evaluate: ${id} qts ${version} is ${want}`, () => {
    assert.equal(qtsVerdict(id, version), want);
  });

// FortiPortal and SMA 100 pins on real vendor-filed records (fortiportal-cves.json, sma100-cves.json, copied from the
// hosted records; CVE data is parsed, never run). Normalised as hosted does for a vendor-filed record (filedByVendor
// true). `accepted` says whether the catalog pattern takes the version: an accepted version's verdict comes from the
// record; a rejected one must stay unverified.
const fixtureVerdict = (file: string, names: string[], slug: string, id: string, version: string, versionPattern?: string) => {
  const recs = JSON.parse(readFileSync(`${repoRoot}packages/matcher/fixtures/${file}`, "utf8")) as { id: string; affected: CnaAffected[] }[];
  const rec = recs.find((r) => r.id === id);
  assert.ok(rec, `${id} missing from ${file}`);
  const entries = rec.affected.filter((a) => names.includes(a.product ?? "")).map((a) => normalizeEntry(a, { filedByVendor: true }));
  assert.ok(entries.length > 0, `${id} has no ${slug} entry`);
  const vp = versionPattern ?? get(slug).version_pattern;
  assert.equal(typeof vp, "string", "version_pattern not set");
  return { accepted: new RegExp(vp as string).test(version), status: evaluate(entries, { version, versionPattern: vp as string }).status };
};
const FORTIPORTAL_NAMES = ["FortiPortal"];
const SMA100_NAMES = ["SMA100", "SMA 100 Series", "SonicWall SMA100"];
for (const [file, names, slug, id, version, accepted, want] of [
  ["fortiportal-cves.json", FORTIPORTAL_NAMES, "fortiportal", "CVE-2026-49938", "7.0.14", true, "affected"],
  // "FortiPortal 7.0 all versions", data ends 7.0.14: a later 7.0 build is rejected, so unverified, not not_affected
  ["fortiportal-cves.json", FORTIPORTAL_NAMES, "fortiportal", "CVE-2026-49938", "7.0.15", false, "unverified"],
  // Pins an accepted contradiction between description and data. CVE-2024-35278's description says "7.2.4 through 7.2.0
  // and 7.0.0 through 7.2.8"; its CNA data (default unaffected) says 7.2.0 to 7.2.4 and 7.0.0 to 7.0.8, so 7.0.9 to
  // 7.0.14 and 7.2.5 to 7.2.8 read not_affected. The verdict follows the data, as "7.2.8" is most likely a typo for
  // "7.0.8": (a) the first clause is already garbled (a reversed range); (b) the data's bounds 7.2.4 and 7.0.8 equal the
  // "7.2.4 and below, 7.0.8 and below" bounds of CVE-2024-40590, from the same CNA two months later; (c) the data agrees
  // with the readable half of the text. If the record's data changes, this pin fails and the reading is checked again.
  ["fortiportal-cves.json", FORTIPORTAL_NAMES, "fortiportal", "CVE-2024-35278", "7.0.9", true, "not_affected"],
  // data ends 7.0.11
  ["fortiportal-cves.json", FORTIPORTAL_NAMES, "fortiportal", "CVE-2025-24470", "7.0.12", true, "not_affected"],
  // 7.2.0 listed alone
  ["fortiportal-cves.json", FORTIPORTAL_NAMES, "fortiportal", "CVE-2024-21759", "7.2.1", true, "not_affected"],
  ["fortiportal-cves.json", FORTIPORTAL_NAMES, "fortiportal", "CVE-2025-54838", "7.4.5", true, "affected"],
  // older trains are rejected: the record lists no 6.0 range (default unaffected), and 5.3.8 would be affected
  ["fortiportal-cves.json", FORTIPORTAL_NAMES, "fortiportal", "CVE-2025-24470", "6.0.15", false, "unverified"],
  ["fortiportal-cves.json", FORTIPORTAL_NAMES, "fortiportal", "CVE-2023-48783", "5.3.8", false, "unverified"],
  ["sma100-cves.json", SMA100_NAMES, "sma100", "CVE-2025-40596", "10.2.1.15-81sv", true, "affected"],
  // above the record's only bound, on the 10.2.2 train from its first release a record names (10.2.2.2-92sv)
  ["sma100-cves.json", SMA100_NAMES, "sma100", "CVE-2025-40596", "10.2.2.2-92sv", true, "not_listed"],
  // several "and earlier" bounds on deep trains: soft train scope, "10.2.1.1-19sv and earlier" literally covers it
  ["sma100-cves.json", SMA100_NAMES, "sma100", "CVE-2021-20038", "10.2.1.0-17sv", true, "unverified"],
  // a later 9.0 build, literally covered by "10.2.0.7-34sv and earlier"
  ["sma100-cves.json", SMA100_NAMES, "sma100", "CVE-2021-20035", "9.0.0.11-31sv", true, "unverified"],
  // "9.0.0.3 and earlier": 10.2 is above the bound
  ["sma100-cves.json", SMA100_NAMES, "sma100", "CVE-2019-7481", "10.2.1.15-81sv", true, "not_listed"],
  // "9.0.0.3 and earlier" has no build: a 9.0.0.3 build is release 9.0.0.3 but orders above the bound, so the pattern
  // rejects 9.0.0.3 and it stays unverified; 9.0.0.2 is below the bound
  ["sma100-cves.json", SMA100_NAMES, "sma100", "CVE-2019-7481", "9.0.0.3-17sv", false, "unverified"],
  ["sma100-cves.json", SMA100_NAMES, "sma100", "CVE-2019-7481", "9.0.0.2-5sv", true, "affected"],
  ["sma100-cves.json", SMA100_NAMES, "sma100", "CVE-2025-40603", "10.2.2.2-92sv", true, "affected"],
  // 10.2.2 builds before 10.2.2.2: no record says whether they carry the fixes for "10.2.1.15-81sv and earlier
  // versions", so they are rejected and stay unverified
  ["sma100-cves.json", SMA100_NAMES, "sma100", "CVE-2025-40596", "10.2.2.0-88sv", false, "unverified"],
  ["sma100-cves.json", SMA100_NAMES, "sma100", "CVE-2025-40596", "10.2.2.1-90sv", false, "unverified"],
] as const)
  test(`N5 evaluate: ${id} ${slug} ${version} is ${want}${accepted ? "" : " (pattern rejects it)"}`, () => {
    const got = fixtureVerdict(file, [...names], slug, id, version);
    assert.equal(got.accepted, accepted, `pattern ${accepted ? "accepts" : "rejects"} ${version}`);
    assert.equal(got.status, want);
  });

// Why FortiPortal is narrowed: under the usual Fortinet pattern a 6.0 version reads not_affected on a record that lists
// no 6.0 range at all, so the catalog pattern must reject it.
test("N5-why: CVE-2025-24470 fortiportal 6.0.15 is not_affected under the generic Fortinet pattern, which the catalog pattern rejects", () => {
  assert.equal(fixtureVerdict("fortiportal-cves.json", FORTIPORTAL_NAMES, "fortiportal", "CVE-2025-24470", "6.0.15", FORTI).status, "not_affected");
  assert.equal(fixtureVerdict("fortiportal-cves.json", FORTIPORTAL_NAMES, "fortiportal", "CVE-2025-24470", "6.0.15").accepted, false);
});

// Why the other rejections: each version would read a clear verdict on a record that says or may mean it is affected.
const ANY = "^.*$";
for (const [file, names, slug, id, version, want] of [
  ["fortiportal-cves.json", FORTIPORTAL_NAMES, "fortiportal", "CVE-2026-49938", "7.0.15", "not_affected"],
  ["sma100-cves.json", SMA100_NAMES, "sma100", "CVE-2019-7481", "9.0.0.3-17sv", "not_listed"],
  ["sma100-cves.json", SMA100_NAMES, "sma100", "CVE-2025-40596", "10.2.2.0-88sv", "not_listed"],
  ["sma100-cves.json", SMA100_NAMES, "sma100", "CVE-2025-40596", "10.2.2.1-90sv", "not_listed"],
] as const)
  test(`N5-why: ${id} ${slug} ${version} reads ${want} if accepted, so the catalog pattern rejects it`, () => {
    assert.equal(fixtureVerdict(file, [...names], slug, id, version, ANY).status, want);
    assert.equal(fixtureVerdict(file, [...names], slug, id, version).accepted, false);
  });

// FortiWeb pins. Each entry is built from the FortiWeb CNA data of a real Fortinet-filed record (cvelistV5 commit
// 42d562e8, 2026-12-19; CVE data is parsed, never run): defaultStatus unaffected, "a-b" is the semver range a to <= b and
// a bare version is one affected version. The override flag comes from the catalog's unverified_overrides rows, as ingest
// sets it for a vendor-filed record.
const fortinetOverrides =
  (JSON.parse(readFileSync(`${vendorsDir}/fortinet.json`, "utf8")) as { unverified_overrides?: { cve_id: string; products: string[] }[] })
    .unverified_overrides ?? [];
const overridden = (id: string, slug: string) => fortinetOverrides.some((r) => r.cve_id === id && r.products.includes(slug));
const fw = (...items: string[]): CnaAffected[] => [
  {
    vendor: "Fortinet",
    product: "FortiWeb",
    defaultStatus: "unaffected",
    versions: items.map((s) => {
      const [version, lte] = s.split("-");
      return { version, ...(lte ? { lessThanOrEqual: lte } : {}), versionType: "semver", status: "affected" };
    }),
  },
];
const fortiwebVerdict = (id: string, entries: CnaAffected[], version: string, opts: { pattern?: string; override?: boolean } = {}) => {
  const vp = opts.pattern ?? get("fortiweb").version_pattern;
  assert.equal(typeof vp, "string", "version_pattern not set");
  const override = opts.override ?? overridden(id, "fortiweb");
  const normalized = entries.map((a) => normalizeEntry(a, { filedByVendor: true, override }));
  return { accepted: new RegExp(vp as string).test(version), status: evaluate(normalized, { version, versionPattern: vp as string }).status };
};
const FW_64446 = fw("8.0.0-8.0.1", "7.6.0-7.6.4", "7.4.0-7.4.9", "7.2.0-7.2.11", "7.0.0-7.0.11");
for (const [version, accepted, want] of [
  ["8.0.1", true, "affected"],
  ["8.0.2", true, "not_affected"],
  ["7.0.11", true, "affected"],
  ["7.0.12", true, "not_affected"],
  ["v7.4.9", true, "affected"],
  ["7.4.8", true, "affected"],
  ["7.4.10", true, "not_affected"],
  ["7.2.11", true, "affected"],
  ["7.2.12", true, "not_affected"],
  ["7.6.4", true, "affected"],
  ["7.6.5", true, "not_affected"],
  // older trains and builds past a capped train are rejected, so unverified, not not_affected
  ["6.4.3", false, "unverified"],
  ["7.0.13", false, "unverified"],
  ["7.2.14", false, "unverified"],
  ["7.4.14", false, "unverified"],
  ["7.4.04", false, "unverified"],
] as const)
  test(`N5 evaluate: CVE-2025-64446 fortiweb ${version} is ${want}${accepted ? "" : " (pattern rejects it)"}`, () => {
    assert.equal(overridden("CVE-2025-64446", "fortiweb"), false, "no override row");
    const got = fortiwebVerdict("CVE-2025-64446", FW_64446, version);
    assert.equal(got.accepted, accepted, `pattern ${accepted ? "accepts" : "rejects"} ${version}`);
    assert.equal(got.status, want);
  });
// Why 6.x is rejected and 7.0 is capped: under the usual Fortinet pattern both read not_affected on CVE-2025-64446.
for (const version of ["6.4.3", "7.0.13"])
  test(`N5-why: CVE-2025-64446 fortiweb ${version} is not_affected under the generic Fortinet pattern, which the catalog pattern rejects`, () => {
    assert.equal(fortiwebVerdict("CVE-2025-64446", FW_64446, version, { pattern: FORTI }).status, "not_affected");
    assert.equal(fortiwebVerdict("CVE-2025-64446", FW_64446, version).accepted, false);
  });
// Why the caps hold: the "all versions" records with no override row end their data exactly at each cap (CVE-2024-47569,
// CVE-2026-24640, CVE-2026-24641, CVE-2026-30897, CVE-2026-70466). Raising a cap turns the next build not_affected on
// them, so a cap raise must re-check those records (and fails here first).
const FW_24641 = fw("8.0.0-8.0.2", "7.6.0-7.6.6", "7.4.0-7.4.13", "7.2.0-7.2.13", "7.0.0-7.0.12");
for (const version of ["7.0.13", "7.2.14", "7.4.14"])
  test(`N5-why: CVE-2026-24641 ("all versions") fortiweb ${version} is not_affected under the generic Fortinet pattern, which the catalog pattern rejects`, () => {
    assert.equal(overridden("CVE-2026-24641", "fortiweb"), false, "no override row");
    assert.equal(fortiwebVerdict("CVE-2026-24641", FW_24641, version, { pattern: FORTI }).status, "not_affected");
    assert.equal(fortiwebVerdict("CVE-2026-24641", FW_24641, version).accepted, false);
  });

// FortiWeb override rows: on each record the CNA data clears a version (accepted by the pattern) that the record's own
// text calls affected. Without the row the version reads not_affected; with it, unverified. The text, data and NVD of each
// record are in the row's evidence.
const FW_OVERRIDDEN: [string, CnaAffected[], string[]][] = [
  // 8.0.0-8.0.1, 7.6.0-7.6.5, 7.4.0-7.4.10, 7.0.0-7.0.11 in the text
  ["CVE-2025-58034", fw("7.6.0-7.6.4", "7.4.0-7.4.8", "7.2.0-7.2.11", "7.0.2-7.0.11"), ["8.0.0", "8.0.1", "7.6.5", "7.4.10", "7.0.1"]],
  // "before 7.4.8"
  ["CVE-2025-32766", fw("7.6.0-7.6.3", "7.4.1-7.4.8"), ["7.4.0"]],
  ["CVE-2025-47857", fw("7.6.0-7.6.3", "7.4.1-7.4.8"), ["7.4.0"]],
  // "7.0 all versions", "7.2 all versions" or "7.4 all versions", data ends before the train's last release
  ["CVE-2024-33509", fw("7.2.0-7.2.1", "7.0.0-7.0.10", "6.4.0-6.4.3", "6.3.0-6.3.23"), ["7.0.11", "7.0.12"]],
  ["CVE-2024-48885", fw("7.6.0", "7.4.0-7.4.4", "7.2.0-7.2.12", "7.0.0-7.0.12", "6.4.0-6.4.3"), ["7.2.13"]],
  ["CVE-2025-25254", fw("7.6.0-7.6.2", "7.4.0-7.4.6", "7.2.0-7.2.11", "7.0.0-7.0.11"), ["7.2.12", "7.2.13", "7.0.12"]],
  ["CVE-2025-48840", fw("7.6.0-7.6.3", "7.4.0-7.4.8", "7.2.0-7.2.12", "7.0.0-7.0.12"), ["7.2.13"]],
  ["CVE-2025-59669", fw("7.6.0", "7.4.0-7.4.11", "7.2.0-7.2.12", "7.0.0-7.0.12"), ["7.4.12", "7.4.13", "7.2.13"]],
  ["CVE-2026-39811", fw("8.0.0-8.0.3", "7.6.0-7.6.6", "7.4.0-7.4.12", "7.2.0-7.2.12", "7.0.0-7.0.12"), ["7.4.13", "7.2.13"]],
  // one range across trains ("7.0.0 through 7.6.0", "6.3.17 through 7.6.1", "7.4.0 through 7.6.0")
  ["CVE-2024-50569", fw("7.6.0", "7.4.0-7.4.5", "7.2.0-7.2.10", "7.0.0-7.0.10"), ["7.2.11", "7.0.11"]],
  ["CVE-2024-55597", fw("7.6.0", "7.4.0-7.4.5", "7.2.0-7.2.10", "7.0.0-7.0.10"), ["7.2.11", "7.0.12"]],
  ["CVE-2024-55593", fw("7.6.0-7.6.1", "7.4.0-7.4.6", "7.2.0-7.2.10", "7.0.0-7.0.10", "6.4.0-6.4.3", "6.3.6-6.3.23"), ["7.4.7", "7.2.13"]],
  ["CVE-2024-50567", fw("7.6.0", "7.4.0-7.4.5"), ["7.4.6", "7.4.13"]],
  // "at least versions"
  ["CVE-2023-42784", fw("7.4.0-7.4.7", "7.2.0-7.2.10", "7.0.0-7.0.10"), ["7.2.11", "7.0.11"]],
  ["CVE-2024-55594", fw("7.4.0-7.4.6", "7.2.0-7.2.10", "7.0.0-7.0.10"), ["7.2.11", "7.0.12"]],
];
test("N6: the FortiWeb override rows are exactly the reviewed records, each a fortinet.json row for fortiweb", () => {
  const rows = fortinetOverrides.filter((r) => r.products.includes("fortiweb")).map((r) => r.cve_id);
  assert.deepEqual(rows.sort(), FW_OVERRIDDEN.map(([id]) => id).sort());
  assert.equal(rows.length, 15);
});
for (const [id, entries, versions] of FW_OVERRIDDEN)
  for (const version of versions)
    test(`N6 evaluate: ${id} fortiweb ${version} is unverified with the override row (not_affected without it)`, () => {
      assert.equal(fortiwebVerdict(id, entries, version, { override: false }).status, "not_affected");
      const got = fortiwebVerdict(id, entries, version);
      assert.equal(got.accepted, true, `pattern accepts ${version}`);
      assert.equal(got.status, "unverified");
    });
// The override never clears or adds an affected version: a listed version stays affected.
test("N6 evaluate: CVE-2025-58034 fortiweb 7.4.8 stays affected with the override row", () => {
  const [, entries] = FW_OVERRIDDEN[0];
  assert.equal(fortiwebVerdict("CVE-2025-58034", entries, "7.4.8").status, "affected");
});

// FortiADC pins, built the same way from the FortiADC CNA data of real Fortinet-filed records (cvelistV5, 2026-12-19).
const fadc = (...items: string[]): CnaAffected[] => fw(...items).map((a) => ({ ...a, product: "FortiADC" }));
const fortiadcVerdict = (id: string, entries: CnaAffected[], version: string, opts: { pattern?: string; override?: boolean } = {}) => {
  const vp = opts.pattern ?? get("fortiadc").version_pattern;
  assert.equal(typeof vp, "string", "version_pattern not set");
  const override = opts.override ?? overridden(id, "fortiadc");
  const normalized = entries.map((a) => normalizeEntry(a, { filedByVendor: true, override }));
  return { accepted: new RegExp(vp as string).test(version), status: evaluate(normalized, { version, versionPattern: vp as string }).status };
};
const FADC_48839 = fadc("8.0.0", "7.6.0-7.6.2", "7.4.0-7.4.7", "7.2.0-7.2.8", "7.1.0-7.1.5", "7.0.0-7.0.6", "6.2.0-6.2.6");
for (const [version, accepted, want] of [
  ["8.0.0", true, "affected"],
  ["8.0.1", true, "not_affected"],
  ["7.6.2", true, "affected"],
  ["7.6.3", true, "not_affected"],
  ["v7.4.7", true, "affected"],
  ["7.4.8", true, "not_affected"],
  ["7.4.9", true, "not_affected"], // r1 S1: the data stops at 7.4.7, the pattern's cap is 7.4.9
  ["7.2.8", true, "affected"],
  ["7.1.5", true, "affected"],
  ["7.0.6", true, "affected"],
  ["6.2.6", true, "affected"],
  // older trains and releases past a capped train are rejected, so unverified, not not_affected
  ["6.1.6", false, "unverified"],
  ["6.2.7", false, "unverified"],
  ["7.0.7", false, "unverified"],
  ["7.1.6", false, "unverified"],
  ["7.2.9", false, "unverified"],
  ["7.4.10", false, "unverified"],
  ["7.4.04", false, "unverified"],
] as const)
  test(`N5 evaluate: CVE-2025-48839 fortiadc ${version} is ${want}${accepted ? "" : " (pattern rejects it)"}`, () => {
    assert.equal(overridden("CVE-2025-48839", "fortiadc"), false, "no override row");
    const got = fortiadcVerdict("CVE-2025-48839", FADC_48839, version);
    assert.equal(got.accepted, accepted, `pattern ${accepted ? "accepts" : "rejects"} ${version}`);
    assert.equal(got.status, want);
  });
// Why the rejections: under the usual Fortinet pattern each reads not_affected on a record with no override row that
// never considered it (6.1 is listed by CVE-2025-31104 but not CVE-2025-48839) or that says "all versions" of its
// train and ends its data at the cap (CVE-2025-54971: 7.2, 7.1, 7.0 and 6.2 all; CVE-2025-58412: 7.4 all). Raising a
// cap turns the next release not_affected on them, so a cap raise must re-check those records (and fails here first).
const FADC_54971 = fadc("7.4.0", "7.2.0-7.2.8", "7.1.0-7.1.5", "7.0.0-7.0.6", "6.2.0-6.2.6");
const FADC_58412 = fadc("8.0.0", "7.6.0-7.6.3", "7.4.0-7.4.9", "7.2.0-7.2.8");
for (const [id, entries, version] of [
  ["CVE-2025-48839", FADC_48839, "6.1.6"],
  ["CVE-2025-54971", FADC_54971, "6.2.7"],
  ["CVE-2025-54971", FADC_54971, "7.0.7"],
  ["CVE-2025-54971", FADC_54971, "7.1.6"],
  ["CVE-2025-54971", FADC_54971, "7.2.9"],
  ["CVE-2025-58412", FADC_58412, "7.4.10"],
] as const)
  test(`N5-why: ${id} fortiadc ${version} is not_affected under the generic Fortinet pattern, which the catalog pattern rejects`, () => {
    assert.equal(overridden(id, "fortiadc"), false, "no override row");
    assert.equal(fortiadcVerdict(id, entries, version, { pattern: FORTI }).status, "not_affected");
    assert.equal(fortiadcVerdict(id, entries, version).accepted, false);
  });

// FortiADC override rows: on each record the CNA data clears versions (accepted by the pattern) that the record's own
// text calls affected. Without the row the version reads not_affected; with it, unverified.
const FADC_OVERRIDDEN: [string, CnaAffected[], string[]][] = [
  // "7.4.0, 7.2.0 through 7.2.3, 7.1 all versions, 7.0 all versions"; data 7.1.0 alone and 7.0 to 7.0.2
  ["CVE-2023-50178", fadc("7.1.0", "7.0.0-7.0.2", "6.2.0-6.2.6", "6.1.0-6.1.6", "6.0.0-6.0.4"), ["7.4.0", "7.2.0", "7.2.3", "7.1.1", "7.1.5", "7.0.3", "7.0.6"]],
  // "7.2 all versions, 7.1 all versions, 7.0 all versions", data ends before the train's last release
  ["CVE-2023-50179", fadc("7.4.0", "7.2.0-7.2.6", "7.1.0-7.1.4", "7.0.0-7.0.5"), ["7.2.7", "7.2.8", "7.1.5", "7.0.6"]],
  ["CVE-2024-36511", fadc("7.4.0-7.4.4", "7.2.0-7.2.7", "7.1.0-7.1.4", "7.0.0-7.0.5", "6.2.0-6.2.6", "6.1.0-6.1.6", "6.0.0-6.0.4"), ["7.2.8", "7.1.5", "7.0.6"]],
  // "before 7.2.4", "before 7.1.3", "before 7.1.1": the data leaves out the later releases of older trains
  ["CVE-2023-50181", fadc("7.4.0-7.4.1", "7.2.0-7.2.4", "7.1.0-7.1.4", "7.0.0-7.0.5", "6.2.0-6.2.6", "6.1.0-6.1.6", "6.0.0-6.0.4"), ["7.1.5", "7.0.6"]],
  ["CVE-2023-37933", fadc("7.4.0", "7.2.0-7.2.1", "7.1.0-7.1.3", "7.0.0-7.0.5", "6.2.0-6.2.6", "6.1.0-6.1.6", "6.0.0-6.0.4", "5.4.0-5.4.5", "5.3.0-5.3.7"), ["7.0.6"]],
];
test("N6: the FortiADC override rows are exactly the reviewed records, each a fortinet.json row for fortiadc", () => {
  const rows = fortinetOverrides.filter((r) => r.products.includes("fortiadc"));
  assert.deepEqual(rows.map((r) => r.cve_id).sort(), FADC_OVERRIDDEN.map(([id]) => id).sort());
  assert.equal(rows.length, 5);
  for (const r of rows) assert.deepEqual(r.products, ["fortiadc"]);
});
for (const [id, entries, versions] of FADC_OVERRIDDEN)
  for (const version of versions)
    test(`N6 evaluate: ${id} fortiadc ${version} is unverified with the override row (not_affected without it)`, () => {
      assert.equal(fortiadcVerdict(id, entries, version, { override: false }).status, "not_affected");
      const got = fortiadcVerdict(id, entries, version);
      assert.equal(got.accepted, true, `pattern accepts ${version}`);
      assert.equal(got.status, "unverified");
    });
// r1: CVE-2025-49813 has no override row. FG-IR-25-501: "FortiADC 7.0 all versions are not affected" (the description's
// "before 7.1.1" is loose wording), so the data's silence on 7.0 is right.
const FADC_49813 = fadc("7.2.0", "7.1.0-7.1.1", "6.2.0-6.2.6");
for (const version of ["7.0.0", "7.0.6"])
  test(`N6 evaluate: CVE-2025-49813 fortiadc ${version} is not_affected, no override row`, () => {
    assert.equal(overridden("CVE-2025-49813", "fortiadc"), false, "no override row");
    const got = fortiadcVerdict("CVE-2025-49813", FADC_49813, version);
    assert.equal(got.accepted, true);
    assert.equal(got.status, "not_affected");
  });
// r1 S2: production-path not_affected pins on records with no override row.
for (const [id, entries, version] of [
  ["CVE-2025-58412", FADC_58412, "6.2.0"],
  ["CVE-2025-58412", FADC_58412, "7.0.3"],
  ["CVE-2025-58412", FADC_58412, "7.1.3"],
] as const)
  test(`N5 evaluate: ${id} fortiadc ${version} is not_affected under the catalog pattern`, () => {
    assert.equal(overridden(id, "fortiadc"), false, "no override row");
    const got = fortiadcVerdict(id, entries, version);
    assert.equal(got.accepted, true);
    assert.equal(got.status, "not_affected");
  });
// The override never clears or adds an affected version: a listed version stays affected.
test("N6 evaluate: CVE-2023-50179 fortiadc 7.2.6 stays affected with the override row", () => {
  const [, entries] = FADC_OVERRIDDEN[1];
  assert.equal(fortiadcVerdict("CVE-2023-50179", entries, "7.2.6").status, "affected");
});

// 13 audited Fortinet products (2026-12-28) + fortios-6k7k hold: built from the real Fortinet-filed CNA entries.
const fortiProduct = (product: string, ...items: string[]): CnaAffected[] => fw(...items).map((a) => ({ ...a, product }));
const fortiVerdict = (
  slug: string,
  id: string,
  entries: CnaAffected[],
  version: string,
  opts: { pattern?: string; override?: boolean } = {},
) => {
  const vp = opts.pattern ?? get(slug).version_pattern;
  assert.equal(typeof vp, "string", `${slug} version_pattern not set`);
  const override = opts.override ?? overridden(id, slug);
  const normalized = entries.map((a) => normalizeEntry(a, { filedByVendor: true, override }));
  return { accepted: new RegExp(vp as string).test(version), status: evaluate(normalized, { version, versionPattern: vp as string }).status };
};
const FWM_23667 = fortiProduct("FortiWebManager", "7.2.0", "7.0.0-7.0.4", "6.3.0", "6.2.3-6.2.4", "6.0.2");
const FWLC_23439 = fortiProduct("FortiWLC", "8.6.0-8.6.7", "8.5.0-8.5.5", "8.4.4-8.4.8", "8.4.0-8.4.2");
const FWLM_34990 = fortiProduct("FortiWLM", "8.6.0-8.6.5", "8.5.0-8.5.4");
const FEX_64153 = fortiProduct("FortiExtender", "7.6.0-7.6.3", "7.4.0-7.4.7", "7.2.0-7.2.5", "7.0.0-7.0.5");
const FAP_53680 = fortiProduct("FortiAP", "7.6.0-7.6.2", "7.4.0-7.4.5", "7.2.0-7.2.6", "7.0.0-7.0.7", "6.4.3-6.4.9");
const FNAC_33300 = fortiProduct("FortiNAC", "9.4.0-9.4.3", "7.2.0-7.2.1");
const FNAC_31488 = fortiProduct("FortiNAC", "9.4.0-9.4.3", "9.2.0-9.2.8", "9.1.0-9.1.10", "8.8.0-8.8.11", "8.7.0-8.7.6", "7.2.0-7.2.2");
const FNACF_21741 = fortiProduct("FortiNAC-F", "7.6.0-7.6.5", "7.4.0-7.4.4", "7.2.0-7.2.9");
const FWAN_26102 = fortiProduct("FortiWAN", "4.5.0-4.5.7", "4.4.0-4.4.1");
const FAPW2_53680 = fortiProduct("FortiAP-W2", "7.4.0-7.4.4", "7.2.0-7.2.5", "7.0.0-7.0.8");
const FAPS_26012 = fortiProduct("FortiAP-S", "6.4.0-6.4.9", "6.2.0-6.2.6");
const FAPU_53680 = fortiProduct("FortiAP-U", "7.0.0-7.0.5", "6.2.0-6.2.6");
const FSWAX_22627 = fortiProduct("FortiSwitchAXFixed", "1.0.0-1.0.1");
const FDDOSF_45325 = fortiProduct("FortiDDoS-F", "7.0.0-7.0.2", "6.6.0-6.6.3", "6.5.0-6.5.1", "6.4.0-6.4.2", "6.3.0-6.3.5", "6.2.0-6.2.3", "6.1.0-6.1.5");
const FDDOSF_27486 = fortiProduct("FortiDDoS-F", "6.5.0", "6.4.0-6.4.1", "6.3.0-6.3.4", "6.2.0-6.2.2", "6.1.0-6.1.5");
for (const [slug, id, entries, version, accepted, want] of [
  ["fortiwebmanager", "CVE-2024-23667", FWM_23667, "7.2.0", true, "affected"],
  ["fortiwebmanager", "CVE-2024-23667", FWM_23667, "7.2.1", true, "not_affected"],
  ["fortiwebmanager", "CVE-2024-23667", FWM_23667, "7.4.0", true, "not_affected"],
  ["fortiwebmanager", "CVE-2024-23667", FWM_23667, "6.0.2", false, "unverified"],
  ["fortiwlc", "CVE-2022-23439", FWLC_23439, "8.6.7", true, "affected"],
  ["fortiwlc", "CVE-2022-23439", FWLC_23439, "8.6.8", true, "not_affected"],
  ["fortiwlc", "CVE-2022-23439", FWLC_23439, "8.5.5", true, "affected"],
  ["fortiwlc", "CVE-2022-23439", FWLC_23439, "8.5.6", false, "unverified"],
  ["fortiwlc", "CVE-2022-23439", FWLC_23439, "8.4.3", false, "unverified"],
  ["fortiwlm", "CVE-2023-34990", FWLM_34990, "8.6.5", true, "affected"],
  ["fortiwlm", "CVE-2023-34990", FWLM_34990, "8.6.6", true, "not_affected"],
  ["fortiwlm", "CVE-2023-34990", FWLM_34990, "8.4.0", false, "unverified"],
  ["fortiextender", "CVE-2025-64153", FEX_64153, "7.6.3", true, "affected"],
  ["fortiextender", "CVE-2025-64153", FEX_64153, "7.6.4", true, "not_affected"],
  ["fortiextender", "CVE-2025-64153", FEX_64153, "7.2.5", true, "affected"],
  ["fortiextender", "CVE-2025-64153", FEX_64153, "7.2.6", false, "unverified"],
  ["fortiextender", "CVE-2025-64153", FEX_64153, "5.3.2", false, "unverified"],
  ["fortiap", "CVE-2025-53680", FAP_53680, "7.6.2", true, "affected"],
  ["fortiap", "CVE-2025-53680", FAP_53680, "7.6.3", true, "not_affected"],
  ["fortiap", "CVE-2025-53680", FAP_53680, "7.0.7", true, "affected"],
  ["fortiap", "CVE-2025-53680", FAP_53680, "7.0.8", false, "unverified"],
  ["fortiap", "CVE-2025-53680", FAP_53680, "6.4.0", false, "unverified"],
  ["fortinac", "CVE-2023-33300", FNAC_33300, "9.4.3", true, "affected"],
  ["fortinac", "CVE-2023-33300", FNAC_33300, "9.4.4", true, "not_affected"],
  ["fortinac", "CVE-2023-33300", FNAC_33300, "9.2.8", false, "unverified"],
  ["fortinac-f", "CVE-2026-21741", FNACF_21741, "7.6.5", true, "affected"],
  ["fortinac-f", "CVE-2026-21741", FNACF_21741, "7.6.6", true, "not_affected"],
  ["fortinac-f", "CVE-2026-21741", FNACF_21741, "7.4.4", true, "affected"],
  ["fortinac-f", "CVE-2026-21741", FNACF_21741, "7.4.5", false, "unverified"],
  ["fortinac-f", "CVE-2026-21741", FNACF_21741, "7.2.10", false, "unverified"],
  ["fortiwan", "CVE-2021-26102", FWAN_26102, "4.5.7", true, "affected"],
  ["fortiwan", "CVE-2021-26102", FWAN_26102, "4.5.8", true, "not_affected"],
  ["fortiwan", "CVE-2021-26102", FWAN_26102, "4.4.1", true, "affected"],
  ["fortiwan", "CVE-2021-26102", FWAN_26102, "4.4.2", false, "unverified"],
  ["fortiwan", "CVE-2021-26102", FWAN_26102, "4.3.1", false, "unverified"],
  ["fortiap-w2", "CVE-2025-53680", FAPW2_53680, "7.4.4", true, "affected"],
  ["fortiap-w2", "CVE-2025-53680", FAPW2_53680, "7.4.5", true, "not_affected"],
  ["fortiap-w2", "CVE-2025-53680", FAPW2_53680, "7.2.6", false, "unverified"],
  ["fortiap-w2", "CVE-2025-53680", FAPW2_53680, "6.4.10", false, "unverified"],
  ["fortiap-s", "CVE-2024-26012", FAPS_26012, "6.4.9", true, "affected"],
  ["fortiap-s", "CVE-2024-26012", FAPS_26012, "6.4.10", true, "not_affected"],
  ["fortiap-s", "CVE-2024-26012", FAPS_26012, "6.2.6", true, "affected"],
  ["fortiap-s", "CVE-2024-26012", FAPS_26012, "6.2.7", false, "unverified"],
  ["fortiap-u", "CVE-2025-53680", FAPU_53680, "7.0.5", true, "affected"],
  ["fortiap-u", "CVE-2025-53680", FAPU_53680, "7.0.6", true, "not_affected"],
  ["fortiap-u", "CVE-2025-53680", FAPU_53680, "6.2.6", true, "affected"],
  ["fortiap-u", "CVE-2025-53680", FAPU_53680, "6.2.7", false, "unverified"],
  ["fortiswitch-ax-fixed", "CVE-2026-22627", FSWAX_22627, "1.0.1", true, "affected"],
  ["fortiswitch-ax-fixed", "CVE-2026-22627", FSWAX_22627, "1.0.2", true, "not_affected"],
  ["fortiswitch-ax-fixed", "CVE-2026-22627", FSWAX_22627, "7.4.4", false, "unverified"],
  ["fortiddos-f", "CVE-2024-45325", FDDOSF_45325, "7.0.2", true, "affected"],
  ["fortiddos-f", "CVE-2024-45325", FDDOSF_45325, "7.0.3", true, "not_affected"],
  ["fortiddos-f", "CVE-2024-45325", FDDOSF_45325, "6.6.3", true, "affected"],
  ["fortiddos-f", "CVE-2024-45325", FDDOSF_45325, "6.6.4", false, "unverified"],
  ["fortiddos-f", "CVE-2022-27486", FDDOSF_27486, "6.3.5", false, "unverified"],
] as const)
  test(`N5 evaluate: ${id} ${slug} ${version} is ${want}${accepted ? "" : " (pattern rejects it)"}`, () => {
    assert.equal(overridden(id, slug), false, "no override row");
    const got = fortiVerdict(slug, id, entries, version);
    assert.equal(got.accepted, accepted, `pattern ${accepted ? "accepts" : "rejects"} ${version}`);
    assert.equal(got.status, want);
  });
// Why the train caps and rejections hold: under the generic Fortinet pattern each reads not_affected on a record that
// omitted that train, had a gap in it, or called "all versions" of the train affected up to the cap.
for (const [slug, id, entries, version] of [
  ["fortiwebmanager", "CVE-2024-23667", FWM_23667, "6.2.0"],
  ["fortiwlc", "CVE-2022-23439", FWLC_23439, "8.4.3"],
  ["fortiwlc", "CVE-2022-23439", FWLC_23439, "8.5.6"],
  ["fortiextender", "CVE-2025-64153", FEX_64153, "7.2.6"],
  ["fortiap", "CVE-2025-53680", FAP_53680, "6.4.0"],
  ["fortiap", "CVE-2025-53680", FAP_53680, "7.0.8"],
  ["fortinac", "CVE-2023-33300", FNAC_33300, "9.2.8"],
  ["fortinac-f", "CVE-2026-21741", FNACF_21741, "7.4.5"],
  ["fortiwan", "CVE-2021-26102", FWAN_26102, "4.3.1"],
  ["fortiwan", "CVE-2021-26102", FWAN_26102, "4.4.2"],
  ["fortiap-w2", "CVE-2025-53680", FAPW2_53680, "6.4.10"],
  ["fortiap-s", "CVE-2024-26012", FAPS_26012, "6.2.7"],
  ["fortiap-u", "CVE-2025-53680", FAPU_53680, "6.2.7"],
  ["fortiddos-f", "CVE-2022-27486", FDDOSF_27486, "6.3.5"],
  ["fortiddos-f", "CVE-2024-45325", FDDOSF_45325, "6.6.4"],
] as const)
  test(`N5-why: ${id} ${slug} ${version} is not_affected under the generic Fortinet pattern, which the catalog pattern rejects`, () => {
    assert.equal(overridden(id, slug), false, "no override row");
    assert.equal(fortiVerdict(slug, id, entries, version, { pattern: FORTI }).status, "not_affected");
    assert.equal(fortiVerdict(slug, id, entries, version).accepted, false);
  });
// Override rows for the 13 audited Fortinet products: each record's description or solutions name versions past the
// CNA data bounds, so without the override those accepted versions read not_affected.
const FWLC_26093 = fortiProduct("FortiWLC", "8.6.0", "8.5.0-8.5.3", "8.4.4-8.4.8", "8.4.0-8.4.2", "8.3.0-8.3.3", "8.2.4-8.2.7", "8.1.2-8.1.3", "8.0.6");
const FNAC_26206 = fortiProduct("FortiNAC", "9.4.0-9.4.2", "9.2.0-9.2.8", "9.1.0-9.1.10", "7.2.0");
const FEX_46775 = fortiProduct("FortiExtender", "7.6.0-7.6.1", "7.4.0-7.4.6", "7.2.0-7.2.5", "7.0.0-7.0.5");
const FORTI_BATCH2_OVERRIDDEN: [string, string, CnaAffected[], string[], string][] = [
  ["fortiwlc", "CVE-2021-26093", FWLC_26093, ["8.6.1", "8.6.2", "8.5.4", "8.5.5"], "8.6.0"],
  ["fortinac", "CVE-2023-26206", FNAC_26206, ["9.4.3", "7.2.1", "7.2.2"], "9.4.2"],
  ["fortinac", "CVE-2024-31488", FNAC_31488, ["9.4.4", "7.2.3"], "9.4.3"],
  ["fortiextender", "CVE-2025-46775", FEX_46775, ["7.6.2", "7.4.7"], "7.6.1"],
  ["fortiextender", "CVE-2025-46776", FEX_46775, ["7.6.2", "7.4.7"], "7.4.6"],
];
for (const [slug, wantIds] of [
  ["fortiwlc", ["CVE-2021-26093"]],
  ["fortinac", ["CVE-2023-26206", "CVE-2024-31488"]],
  ["fortiextender", ["CVE-2025-46775", "CVE-2025-46776"]],
] as const)
  test(`N6: the ${slug} override rows are exactly the reviewed records in fortinet.json`, () => {
    const rows = fortinetOverrides.filter((r) => r.products.includes(slug));
    assert.deepEqual(rows.map((r) => r.cve_id).sort(), [...wantIds].sort());
    for (const r of rows) assert.deepEqual(r.products, [slug]);
  });
for (const [slug, id, entries, gaps, listed] of FORTI_BATCH2_OVERRIDDEN) {
  for (const version of gaps)
    test(`N6 evaluate: ${id} ${slug} ${version} is unverified with the override row (not_affected without it)`, () => {
      assert.equal(fortiVerdict(slug, id, entries, version, { override: false }).status, "not_affected");
      const got = fortiVerdict(slug, id, entries, version);
      assert.equal(got.accepted, true, `pattern accepts ${version}`);
      assert.equal(got.status, "unverified");
    });
  test(`N6 evaluate: ${id} ${slug} ${listed} stays affected with the override row`, () => {
    assert.equal(fortiVerdict(slug, id, entries, listed).status, "affected");
  });
}
// Why fortios-6k7k is held: CVE-2023-25610 lists sparse exacts (7.0.5; 6.4.2, 6.4.6, 6.4.8, 6.4.10; 6.2.4, 6.2.6-6.2.7,
// 6.2.9-6.2.12) under defaultStatus unaffected while its text calls 6.4.0-6.4.10 and 6.2.0-6.2.10 and below affected.
const FOS6K7K_25610 = fortiProduct("FortiOS-6K7K", "7.0.5", "6.4.10", "6.4.8", "6.4.6", "6.4.2", "6.2.9-6.2.12", "6.2.6-6.2.7", "6.2.4", "6.0.12-6.0.18", "6.0.10");
for (const version of ["6.4.9", "6.2.8", "7.0.6"])
  test(`N5-why: CVE-2023-25610 fortios-6k7k ${version} is not_affected under the generic Fortinet pattern, so fortios-6k7k stays held`, () => {
    assert.equal(get("fortios-6k7k").version_pattern ?? null, null);
    assert.equal(fortiVerdict("fortios-6k7k", "CVE-2023-25610", FOS6K7K_25610, version, { pattern: FORTI }).status, "not_affected");
  });

// QNAP QuTS hero override pins (2026-12-28): CVE-2025-48725 and CVE-2025-59386 list only h5.3.x < h5.3.2.3354
// under defaultStatus unaffected without stating h5.2 is unaffected, so quts-hero carries unverified_overrides for both.
const qnapOverrides =
  (JSON.parse(readFileSync(`${vendorsDir}/qnap.json`, "utf8")) as { unverified_overrides?: { cve_id: string; products: string[] }[] })
    .unverified_overrides ?? [];
test("N6: the quts-hero override rows are exactly CVE-2025-48725 and CVE-2025-59386 in qnap.json", () => {
  const rows = qnapOverrides.filter((r) => r.products.includes("quts-hero"));
  assert.deepEqual(rows.map((r) => r.cve_id).sort(), ["CVE-2025-48725", "CVE-2025-59386"]);
  for (const r of rows) assert.deepEqual(r.products, ["quts-hero"]);
});
const HERO_H53_ONLY: CnaAffected[] = [
  {
    vendor: "QNAP Systems Inc.",
    product: "QuTS hero",
    defaultStatus: "unaffected",
    versions: [{ status: "affected", version: "h5.3.x", lessThan: "h5.3.2.3354 build 20251225", versionType: "custom" }],
  },
];
for (const id of ["CVE-2025-48725", "CVE-2025-59386"])
  test(`N6 evaluate: ${id} quts-hero h5.2.6.3195 is unverified with the override row (not_affected without it)`, () => {
    const vp = get("quts-hero").version_pattern;
    assert.equal(typeof vp, "string", "version_pattern not set");
    const ver = "QuTS hero h5.2.6.3195 build 20250715";
    const without = HERO_H53_ONLY.map((a) => normalizeEntry(a, { filedByVendor: true, override: false }));
    assert.equal(evaluate(without, { version: ver, versionPattern: vp as string }).status, "not_affected");
    const hasOverride = qnapOverrides.some((r) => r.cve_id === id && r.products.includes("quts-hero"));
    assert.equal(hasOverride, true);
    const withOv = HERO_H53_ONLY.map((a) => normalizeEntry(a, { filedByVendor: true, override: hasOverride }));
    assert.equal(evaluate(withOv, { version: ver, versionPattern: vp as string }).status, "unverified");
  });

// SonicWall Email Security pins, built from the Email Security CNA data of real SonicWall-filed records (cvelistV5,
// 2026-12-19): one entry, defaultStatus unknown (absent on the 2021 records, which reads the same), each version an
// "X and earlier" string. The override flag comes from sonicwall.json's unverified_overrides rows.
const sonicwallOverrides =
  (JSON.parse(readFileSync(`${vendorsDir}/sonicwall.json`, "utf8")) as { unverified_overrides?: { cve_id: string; products: string[] }[] })
    .unverified_overrides ?? [];
const swOverridden = (id: string, slug = "sonicwall-email-security") => sonicwallOverrides.some((r) => r.cve_id === id && r.products.includes(slug));
const swes = (...versions: string[]): CnaAffected[] => [
  { vendor: "SonicWall", product: "Email Security", defaultStatus: "unknown", versions: versions.map((version) => ({ status: "affected", version })) },
];
const emailVerdict = (id: string, entries: CnaAffected[], version: string, opts: { pattern?: string; override?: boolean } = {}) => {
  const vp = opts.pattern ?? get("sonicwall-email-security").version_pattern;
  assert.equal(typeof vp, "string", "version_pattern not set");
  const override = opts.override ?? swOverridden(id);
  const normalized = entries.map((a) => normalizeEntry(a, { filedByVendor: true, override }));
  return { accepted: new RegExp(vp as string).test(version), status: evaluate(normalized, { version, versionPattern: vp as string }).status };
};
const SWES_66149 = swes("10.0.35.8405 and earlier versions");
const SWES_3468 = swes("10.0.34.8215 and earlier versions", "10.0.34.8223 and earlier versions");
const SWES_22398 = swes("10.0.26.7807 and earlier versions");
for (const [id, entries, version, accepted, want] of [
  ["CVE-2026-66149", SWES_66149, "10.0.35.8405", true, "affected"],
  ["CVE-2026-66149", SWES_66149, "10.0.8.1000", true, "affected"],
  ["CVE-2026-66149", SWES_66149, "10.0.36.8557", true, "not_listed"],
  ["CVE-2026-3468", SWES_3468, "10.0.34.8215", true, "affected"],
  ["CVE-2026-3468", SWES_3468, "10.0.34.8223", true, "affected"],
  ["CVE-2026-3468", SWES_3468, "10.0.34.8224", true, "not_listed"],
  // two "and earlier" builds of one release: a build outside them, or an earlier release, is not placed (fails safe)
  ["CVE-2026-3468", SWES_3468, "10.0.34.8216", true, "unverified"],
  ["CVE-2026-3468", SWES_3468, "10.0.33.8195", true, "unverified"],
  ["CVE-2024-22398", SWES_22398, "10.0.26.7807", true, "affected"],
  ["CVE-2024-22398", SWES_22398, "10.0.33.8195", true, "not_listed"],
  // no build, another line or another spelling is rejected, so unverified
  ["CVE-2026-66149", SWES_66149, "10.0.35", false, "unverified"],
  ["CVE-2026-66149", SWES_66149, "9.2.1.1000", false, "unverified"],
  ["CVE-2026-66149", SWES_66149, "10.0.35.8405-1", false, "unverified"],
  ["CVE-2024-22398", SWES_22398, "10.1.0.1000", false, "unverified"],
] as const)
  test(`N5 evaluate: ${id} sonicwall-email-security ${version} is ${want}${accepted ? "" : " (pattern rejects it)"}`, () => {
    assert.equal(swOverridden(id), false, "no override row");
    const got = emailVerdict(id, entries, version);
    assert.equal(got.accepted, accepted, `pattern ${accepted ? "accepts" : "rejects"} ${version}`);
    assert.equal(got.status, want);
  });
// Why the rejections: accepted, a suffixed build or a 10.1 version reads not_listed on a record that never considered it.
for (const [id, entries, version] of [
  ["CVE-2026-66149", SWES_66149, "10.0.35.8405-1"],
  ["CVE-2024-22398", SWES_22398, "10.1.0.1000"],
] as const)
  test(`N5-why: ${id} sonicwall-email-security ${version} is not_listed if accepted, so the catalog pattern rejects it`, () => {
    assert.equal(emailVerdict(id, entries, version, { pattern: ANY }).status, "not_listed");
    assert.equal(emailVerdict(id, entries, version).accepted, false);
  });
// 10.0.35 has no build, and the build decides on CVE-2026-3468 ("10.0.34.8215/8223 and earlier"): accepted, it would read
// not_listed, so the catalog pattern rejects it.
test("N5-why: CVE-2026-3468 sonicwall-email-security 10.0.35 is not_listed if accepted, so the catalog pattern rejects it", () => {
  assert.equal(emailVerdict("CVE-2026-3468", SWES_3468, "10.0.35", { pattern: ANY }).status, "not_listed");
  assert.equal(emailVerdict("CVE-2026-3468", SWES_3468, "10.0.35").accepted, false);
});

// SonicWall Email Security override rows: the 2021 records' text says "version 10.0.9.x" while the data says "10.0.9 and
// earlier" (<= 10.0.9), so every 10.0.9 build and every later release reads not_listed without the row.
const SWES_2021 = swes("10.0.9 and earlier");
const SWES_OVERRIDDEN = ["CVE-2021-20021", "CVE-2021-20022", "CVE-2021-20023"];
test("N6: the SonicWall Email Security override rows are exactly the reviewed records, each a sonicwall.json row for the product", () => {
  const rows = sonicwallOverrides.filter((r) => r.products.includes("sonicwall-email-security"));
  assert.deepEqual(rows.map((r) => r.cve_id).sort(), SWES_OVERRIDDEN);
  for (const r of rows) assert.deepEqual(r.products, ["sonicwall-email-security"]);
});
for (const id of SWES_OVERRIDDEN)
  for (const version of ["10.0.9.6000", "10.0.9.6103", "10.0.36.8557"])
    test(`N6 evaluate: ${id} sonicwall-email-security ${version} is unverified with the override row (not_listed without it)`, () => {
      assert.equal(emailVerdict(id, SWES_2021, version, { override: false }).status, "not_listed");
      const got = emailVerdict(id, SWES_2021, version);
      assert.equal(got.accepted, true, `pattern accepts ${version}`);
      assert.equal(got.status, "unverified");
    });
// The override never clears or adds an affected version: an earlier release stays affected.
test("N6 evaluate: CVE-2021-20021 sonicwall-email-security 10.0.8.1000 stays affected with the override row", () => {
  assert.equal(swOverridden("CVE-2021-20021"), true, "override row");
  assert.equal(emailVerdict("CVE-2021-20021", SWES_2021, "10.0.8.1000").status, "affected");
});

// SonicOS override rows (panel 2026-12-22): these records list one exact build of 7.1.2 or 8.0.0, so without the row the
// other builds of that release, and later 7.1.1 builds, read not_listed below a build the record calls affected. The
// CVE-2024-12803 family also leaves out the "7.1.1-7058 and older" bound its sibling CVE-2024-53705 states.
const sonicos = (...versions: string[]): CnaAffected[] => [
  { vendor: "SonicWall", product: "SonicOS", defaultStatus: "unknown", versions: versions.map((version) => ({ status: "affected", version })) },
];
const sonicosVerdict = (id: string, entries: CnaAffected[], version: string, override = swOverridden(id, "sonicos")) => {
  const vp = get("sonicos").version_pattern;
  assert.equal(typeof vp, "string", "version_pattern not set");
  const normalized = entries.map((a) => normalizeEntry(a, { filedByVendor: true, override }));
  return evaluate(normalized, { version, versionPattern: vp as string }).status;
};
const SOS_12803 = sonicos("6.5.4.15-117n and older versions", "7.0.1-5161 and older version", "7.1.2-7019", "8.0.0-8035");
const SOS_53704 = sonicos("7.1.1-7058 and older versions", "7.1.2-7019", "8.0.0-8035");
const SOS_53705 = sonicos("6.5.4.15-117n and older versions", "7.0.1-5161 and older versions", "7.1.1-7058 and older versions", "7.1.2-7019", "8.0.0-8035");
const SOS_53706 = sonicos("7.1.1-7058 and older versions", "7.1.2-7019");
const GAPS_71 = ["7.1.1-7059", "7.1.2-7018"];
const GAPS_71_8 = [...GAPS_71, "8.0.0-8030", "8.0.0-8036"];
const GAPS_12803 = ["7.1.0-7000", "7.1.1-7040", "7.1.1-7058", ...GAPS_71_8];
const LISTED_12803 = ["6.5.4.15-117n", "7.0.1-5161", "7.1.2-7019", "8.0.0-8035"];
const SOS_OVERRIDDEN: [id: string, entries: CnaAffected[], gaps: string[], affected: string[]][] = [
  ["CVE-2024-12803", SOS_12803, GAPS_12803, LISTED_12803],
  ["CVE-2024-12805", SOS_12803, GAPS_12803, LISTED_12803],
  ["CVE-2024-12806", SOS_12803, GAPS_12803, LISTED_12803],
  ["CVE-2024-40762", SOS_53704, GAPS_71_8, ["7.1.1-7058", "7.1.2-7019", "8.0.0-8035"]],
  ["CVE-2024-53704", SOS_53704, GAPS_71_8, ["7.1.1-7058", "7.1.2-7019", "8.0.0-8035"]],
  ["CVE-2024-53705", SOS_53705, GAPS_71_8, ["6.5.4.15-117n", "7.0.1-5161", "7.1.1-7058", "7.1.2-7019", "8.0.0-8035"]],
  ["CVE-2024-53706", SOS_53706, GAPS_71, ["7.1.1-7058", "7.1.2-7019"]],
];
test("N6: the SonicOS override rows are exactly the reviewed records, each a sonicwall.json row for the product", () => {
  const rows = sonicwallOverrides.filter((r) => r.products.includes("sonicos"));
  assert.deepEqual(rows.map((r) => r.cve_id).sort(), SOS_OVERRIDDEN.map(([id]) => id));
  for (const r of rows) assert.deepEqual(r.products, ["sonicos"]);
});
for (const [id, entries, gaps, affected] of SOS_OVERRIDDEN)
  test(`N6 evaluate: ${id} sonicos: versions the data leaves out are unverified with the override row (not_listed without it); listed ones stay affected`, () => {
    for (const version of gaps) {
      assert.equal(sonicosVerdict(id, entries, version, false), "not_listed", `${version} without the row`);
      assert.equal(sonicosVerdict(id, entries, version), "unverified", version);
    }
    for (const version of affected) assert.equal(sonicosVerdict(id, entries, version), "affected", version);
  });
// No row: each bound is the last affected build of its generation, so a later build is clear.
test("N6 evaluate: CVE-2024-40766 sonicos has no override row; each bound is affected and the next fixed build is not_listed", () => {
  const id = "CVE-2024-40766";
  const entries = sonicos("5.9.2.14-12o and older versions", "6.5.4.14-109n and older versions", "7.0.1-5035 and older versions");
  assert.equal(swOverridden(id, "sonicos"), false, "no override row");
  for (const version of ["5.9.2.14-12o", "6.5.4.14-109n", "7.0.1-5035"]) assert.equal(sonicosVerdict(id, entries, version), "affected", version);
  for (const version of ["5.9.2.14-13o", "6.5.4.15-116n", "7.0.1-5036"]) assert.equal(sonicosVerdict(id, entries, version), "not_listed", version);
});
test("N6 evaluate: a sonicos version without its build is unverified", () => {
  for (const version of ["7.1.1", "6.5.4.15"]) assert.equal(sonicosVerdict("CVE-2024-53704", SOS_53704, version, false), "unverified", version);
});

// Batch 4 audited Ubiquiti, WatchGuard and pfSense pins (2026-12-28): real-record evaluation checks.
const UGATEWAYS_77544 = [ubnt("UniFi Gateways", { version: "0", lessThan: "5.1.26" })];
const UAP_25651 = [
  ubnt("UniFi UAP Firmware", { version: "0", lessThan: "4.0.6" }),
  ubnt("UniFi UAP-AC Firmware", { version: "0", lessThan: "3.8.17" }),
];
const UAP_37380 = [ubnt("UniFi U6+ Access Point", { version: "6.6.74", lessThan: "6.6.74" })];
const AIRCONTROL_37052: CnaAffected[] = [
  { vendor: "Ubiquiti, Inc.", product: "AirControl", defaultStatus: "unknown", versions: [{ status: "affected", version: "<= 1.4.2" }] },
];
const UNA_25652: CnaAffected[] = [
  {
    vendor: "Ubiquiti",
    product: "UniFi Network Controller",
    defaultStatus: "unaffected",
    versions: [
      { status: "affected", version: "0", lessThan: "5.6.42", versionType: "semver" },
      { status: "affected", version: "5.6.43", lessThan: "5.10.22", versionType: "semver" },
      { status: "affected", version: "5.11", lessThan: "5.11.18", versionType: "semver" },
    ],
  },
];
const UNA_56842 = [ubnt("UniFi Network Application", { version: "0", lessThan: "10.4.57" })];
const WG_AP_86102: CnaAffected[] = [
  {
    vendor: "WatchGuard",
    product: "WatchGuard AP",
    defaultStatus: "unaffected",
    versions: [{ status: "affected", version: "1.0", lessThan: "3.4.8", versionType: "custom" }],
  },
];
const WG_WSM_129093: CnaAffected[] = [
  {
    vendor: "WatchGuard",
    product: "WatchGuard System Manager",
    defaultStatus: "unaffected",
    versions: [{ status: "affected", version: "12.0", lessThan: "2026.5", versionType: "custom" }],
  },
];
const PFSENSE_FRR_110908: CnaAffected[] = [
  {
    vendor: "Netgate",
    product: "pfSense-pkg-frr",
    defaultStatus: "unknown",
    versions: [
      { status: "affected", version: "2.0.2_1" },
      { status: "affected", version: "2.1.2_1" },
    ],
  },
];
for (const [id, entries, slug, version, accepted, want, filedByVendor] of [
  ["CVE-2026-77544", UGATEWAYS_77544, "unifi-gateways", "5.1.25", true, "affected", true],
  ["CVE-2026-77544", UGATEWAYS_77544, "unifi-gateways", "5.1.26", true, "not_affected", true],
  ["CVE-2026-77544", UGATEWAYS_77544, "unifi-gateways", "10.5.67", false, "unverified", true],
  ["CVE-2019-25651", UAP_25651, "unifi-access-points", "3.9.0", true, "affected", false],
  ["CVE-2019-25651", UAP_25651, "unifi-access-points", "4.0.6", true, "not_affected", false],
  ["CVE-2024-37380", UAP_37380, "unifi-access-points", "6.6.65", true, "affected", false],
  ["CVE-2024-37380", UAP_37380, "unifi-access-points", "6.6.74", true, "unverified", false],
  ["CVE-2020-37052", AIRCONTROL_37052, "aircontrol", "1.4.2", true, "unverified", false],
  ["CVE-2019-25652", UNA_25652, "unifi-network-application", "5.6.42", false, "unverified", false],
  ["CVE-2019-25652", UNA_25652, "unifi-network-application", "6.5.55", true, "not_affected", false],
  ["CVE-2024-42028", NETWORK_42028, "unifi-network-application", "8.4.62", true, "affected", false],
  ["CVE-2024-42028", NETWORK_42028, "unifi-network-application", "8.3.32", true, "unverified", false],
  ["CVE-2026-56842", UNA_56842, "unifi-network-application", "10.3.58", true, "affected", false],
  ["CVE-2026-56842", UNA_56842, "unifi-network-application", "10.4.57", true, "not_affected", false],
  ["CVE-2026-86102", WG_AP_86102, "watchguard-ap", "1.0", true, "affected", true],
  ["CVE-2026-86102", WG_AP_86102, "watchguard-ap", "3.4.7", true, "affected", true],
  ["CVE-2026-86102", WG_AP_86102, "watchguard-ap", "3.4.8", true, "not_affected", true],
  ["CVE-2026-86102", WG_AP_86102, "watchguard-ap", "0.9.9", false, "unverified", true],
  ["CVE-2026-86102", WG_AP_86102, "watchguard-ap", "8.8.4", false, "unverified", true],
  ["CVE-2026-129093", WG_WSM_129093, "watchguard-system-manager", "12.0", true, "affected", true],
  ["CVE-2026-129093", WG_WSM_129093, "watchguard-system-manager", "12.11.3", true, "affected", true],
  ["CVE-2026-129093", WG_WSM_129093, "watchguard-system-manager", "2026.4", true, "affected", true],
  ["CVE-2026-129093", WG_WSM_129093, "watchguard-system-manager", "2026.5", true, "not_affected", true],
  ["CVE-2026-129093", WG_WSM_129093, "watchguard-system-manager", "11.12.4", false, "unverified", true],
  ["CVE-2026-110908", PFSENSE_FRR_110908, "pfsense-pkg-frr", "2.0.2_1", true, "affected", false],
  ["CVE-2026-110908", PFSENSE_FRR_110908, "pfsense-pkg-frr", "2.1.2_1", true, "affected", false],
  ["CVE-2026-110908", PFSENSE_FRR_110908, "pfsense-pkg-frr", "2.0.2_2", true, "unverified", false],
] as const)
  test(`N5 evaluate: ${id} ${slug} ${version} is ${want}${accepted ? "" : " (pattern rejects it)"}`, () => {
    const vp = get(slug).version_pattern;
    assert.equal(typeof vp, "string", "version_pattern not set");
    assert.equal(new RegExp(vp as string).test(version), accepted, `pattern ${accepted ? "accepts" : "rejects"} ${version}`);
    const normalized = entries.map((a) => normalizeEntry(a, { filedByVendor }));
    assert.equal(evaluate(normalized, { version, versionPattern: vp as string }).status, want);
  });

// Batch 5 audited Cisco pins (2026-12-28): real-record evaluation checks for the 2 newly patterned Cisco products.
const ciscoExact = (product: string, ...versions: string[]): CnaAffected[] => [
  { vendor: "Cisco", product, defaultStatus: "unknown", versions: versions.map((version) => ({ status: "affected", version })) },
];
const NDI_20041 = ciscoExact(
  "Cisco Nexus Dashboard Insights",
  "2.2.2.125",
  "2.2.2.126",
  "5.0.1.150",
  "5.0.1.154",
  "5.1.0.131",
  "5.1.0.135",
  "6.0.1",
  "6.0.2",
  "6.1.1",
  "6.1.2",
  "6.1.3",
  "6.2.1",
  "6.2.2",
  "6.3.1",
  "6.4.1",
);
const IE1000_20177 = ciscoExact(
  "Cisco Industrial Ethernet Switches",
  "1.1",
  "1.2",
  "1.3",
  "1.6",
  "1.7.0",
  "1.8.0",
  "1.8.1",
  "1.8.2",
  "1.9.1",
  "1.9.2",
  "1.9.2a",
  "1.9.3",
  "1.9.4",
  "1.9.5",
);
for (const [id, entries, slug, version, accepted, want] of [
  ["CVE-2026-20041", NDI_20041, "cisco-nexus-dashboard-insights", "6.4.1", true, "affected"],
  ["CVE-2026-20041", NDI_20041, "cisco-nexus-dashboard-insights", "5.1.0.135", true, "affected"],
  ["CVE-2026-20041", NDI_20041, "cisco-nexus-dashboard-insights", "6.4.2", true, "not_listed"],
  ["CVE-2026-20041", NDI_20041, "cisco-nexus-dashboard-insights", "3.0(1f)", false, "unverified"],
  ["CVE-2026-20177", IE1000_20177, "cisco-industrial-ethernet-switches", "1.9.5", true, "affected"],
  ["CVE-2026-20177", IE1000_20177, "cisco-industrial-ethernet-switches", "1.9.2a", true, "affected"],
  ["CVE-2026-20177", IE1000_20177, "cisco-industrial-ethernet-switches", "1.6", true, "affected"],
  ["CVE-2026-20177", IE1000_20177, "cisco-industrial-ethernet-switches", "1.9.6", true, "not_listed"],
  ["CVE-2026-20177", IE1000_20177, "cisco-industrial-ethernet-switches", "15.2(7)E", false, "unverified"],
] as const)
  test(`N5 evaluate: ${id} ${slug} ${version} is ${want}${accepted ? "" : " (pattern rejects it)"}`, () => {
    const vp = get(slug).version_pattern;
    assert.equal(typeof vp, "string", "version_pattern not set");
    assert.equal(new RegExp(vp as string).test(version), accepted, `pattern ${accepted ? "accepts" : "rejects"} ${version}`);
    const normalized = entries.map((a) => normalizeEntry(a, { filedByVendor: true }));
    assert.equal(evaluate(normalized, { version, versionPattern: vp as string }).status, want);
  });

// Batch 5 Cisco holds (2026-12-28): live-sourced counterexamples proving unlisted builds would give not_listed
// under Cisco's defaultStatus unknown if patterned.
for (const [id, slug, product, listed, skipped] of [
  ["CVE-2024-20256", "cisco-secure-web-appliance", "Cisco Secure Web Appliance", ["11.8.0-414", "11.8.1-023"], "11.8.0-429"],
  ["CVE-2026-20182", "cisco-catalyst-sd-wan-controller", "Cisco Catalyst SD-WAN Controller", ["20.12.5.3", "20.12.6"], "20.12.5.4"],
  ["CVE-2020-26071", "cisco-sd-wan-vedge", "Cisco SD-WAN vEdge Router", ["19.2.2", "19.2.3"], "19.2.31"],
  ["CVE-2024-20271", "cisco-business-wireless-access-point-software", "Cisco Business Wireless Access Point Software", ["10.6.1.0", "10.7.1.0"], "10.6.2.0"],
  ["CVE-2026-20099", "cisco-fxos", "Cisco Firepower Extensible Operating System (FXOS)", ["2.6.1.272", "2.10.1.159"], "2.8.1.105"],
  ["CVE-2024-20265", "cisco-aironet-access-point-software", "Cisco Aironet Access Point Software", ["8.10.183.0", "8.10.185.0"], "8.10.190.0"],
  ["CVE-2024-20263", "cisco-small-business-smart-and-managed-switches", "Cisco Small Business Smart and Managed Switches", ["2.5.9.16", "3.0.0.61"], "2.5.9.54"],
  ["CVE-2025-20191", "cisco-wireless-lan-controller", "Cisco Wireless LAN Controller (WLC)", ["8.3.150.0", "8.4.100.0"], "8.3.200.200"],
] as const)
  test(`N5-why: ${id} ${slug} ${skipped} gives not_listed under an any-version pattern, so ${slug} stays held`, () => {
    assert.equal(get(slug).version_pattern ?? null, null);
    const entries = ciscoExact(product, ...listed).map((a) => normalizeEntry(a, { filedByVendor: true }));
    assert.equal(evaluate(entries, { version: skipped, versionPattern: ANY }).status, "not_listed");
  });

test("N4b: the catalog lint accepts version_pattern as a product key", () => {
  const files = VENDORS.map((v) => {
    const j = JSON.parse(readFileSync(`${vendorsDir}/${v}.json`, "utf8")) as { products: Product[] };
    for (const p of j.products) if (PATTERN_SLUGS.has(p.slug)) p.version_pattern = CISCO;
    return { path: `catalog/vendors/${v}.json`, text: JSON.stringify(j, null, 1) };
  });
  assert.deepEqual(checkCatalog(files), []);
});
