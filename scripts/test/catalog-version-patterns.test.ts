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
  hint?: string; // the recorded version_hint (U2.4e products)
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

// U2.4e: patterns for the existing products that had none. Accept lists come from the hint examples and
// real record strings in the derivation reports; reject lists are the spellings the reports show would
// give a silent not_listed (or a wrong train) if the pattern let them through.
const X = (slug: string, pattern: string, hint: string, accept: string[], reject: string[]): PatternCase => ({
  slug,
  pattern,
  hint,
  real: [],
  record: accept,
  reject,
  thin: true,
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
  X("fortisandbox-cloud", String.raw`^[vV]?\d\.\d{1,2}\.\d{1,2}$`, "Three-part release number, for example 5.0.5 (a leading v is fine; leave off the build number). Older two-part releases such as 24.1 show as unverified",
    ["5.0.5","v5.0.5"],
    ["24.1","23.4.4374","5.0"]),
  X("fortisandbox-paas", String.raw`^[vV]?\d\.\d{1,2}\.\d{1,2}$`, "Three-part release number, for example 5.0.4 (a leading v is fine; leave off the build number). Older builds such as 23.4.4374 show as unverified",
    ["5.0.4","v5.0.4"],
    ["24.1","23.4.4374","5.0"]),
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
  X("global-management-system-gms", String.raw`^\d\.\d\.\d$`, "Three-part version, for example 9.5.2",
    ["9.5.2","9.3.2"],
    ["9.3.2-SP1","9.5","10.1.1"]),
  X("network-security-manager-nsm", String.raw`^\d\.\d\.\d$`, "Three-part version, for example 4.3.1",
    ["4.3.1","2.3.5"],
    ["2.3.5-R11","4.3","10.1.1"]),
  X("dimension", String.raw`^\d\.\d{1,2}(\.\d{1,2})?$`, "For example 2.3.2",
    ["2.3.2","2.3"],
    ["2.2.1 Update 3","2","2.3.2.1"]),
  X("authpoint-authentication-gateway", String.raw`^\d\.\d{1,2}(\.\d{1,2})?$`, "For example 7.6.0",
    ["7.6.0","7.6"],
    ["7.6.0.123","7","7.6.0 Update 1"]),
  X("download-station", String.raw`^\d{1,2}\.\d{1,2}\.\d{1,2}\.\d{1,4}$`, "Four-part version from App Center, for example 5.11.3.322",
    ["5.11.3.322"],
    ["5.11.x","5.11.3","5.10.0.305 ( 2025/09/16 )","5.11.3.322.1"]),
  X("file-station-5", String.raw`^\d{1,2}\.\d{1,2}\.\d{1,2}\.\d{1,4}$`, "Four-part version, for example 5.5.6.5243",
    ["5.5.6.5243"],
    ["5.11.x","5.11.3","5.10.0.305 ( 2025/09/16 )","5.11.3.322.1"]),
  X("hybrid-backup-sync", String.raw`^[vV]?\d{1,2}\.\d{1,2}\.\d{1,6}(\.\d{1,4})?$`, "Version from App Center, for example 26.4.1.563; older HBS 3 builds such as 16.0.0415 or 3.0.210412 are accepted (a leading v is fine)",
    ["26.4.1.563","16.0.0415","3.0.210412","v3.0.210412"],
    ["26.1.x","unspecified","26.4"]),
  X("hybriddesk-station", String.raw`^\d{1,2}\.\d{1,2}\.\d{1,2}$`, "Three-part version from App Center, for example 4.3.4",
    ["4.3.4"],
    ["4.3.x","4.3","4.3.4.1","5.8.1 ( 2024/02/26 )"]),
  X("network-virtual-switch", String.raw`^(?:QTS |QuTS hero h|QuTS cloud c)\d\.\d\.\d{1,2}\.\d{4}(?: build \d{8})?$`, "The NAS firmware version with its OS name, for example QTS 5.2.1.2930 build 20241025 or QuTS hero h5.2.1.2929 (build date optional); not the app's own version",
    ["QTS 5.2.1.2930 build 20241025","QuTS hero h5.2.1.2929","QuTS cloud c5.2.3.3006","QTS 5.1.7.2770"],
    ["5.1.7.2770","QuTS hero 5.1.7.2770","QTS 5.1.x","qts 5.2.1.2930"]),
  X("notes-station-3", String.raw`^\d{1,2}\.\d{1,2}\.\d{1,2}$`, "Three-part version from App Center, for example 3.9.12",
    ["3.9.12"],
    ["4.3.x","4.3","4.3.4.1","5.8.1 ( 2024/02/26 )"]),
  X("qcalagent", String.raw`^\d{1,2}\.\d{1,2}\.\d{1,2}$`, "Three-part version from App Center, for example 1.1.10",
    ["1.1.10"],
    ["4.3.x","4.3","4.3.4.1","5.8.1 ( 2024/02/26 )"]),
  X("qsirch", String.raw`^\d{1,2}\.\d{1,2}\.\d{1,2}(\.\d{1,3})?$`, "Version from App Center, for example 7.0.3.0",
    ["7.0.3.0","7.0.3"],
    ["7.0.x","7.0","7.0.3.0.1"]),
  X("qsync-central", String.raw`^\d{1,2}\.\d{1,2}\.\d{1,2}\.\d{1,3}(_\d{8})?$`, "Four-part version from App Center, for example 5.0.0.4",
    ["5.0.0.4","4.4.0.16_20240819"],
    ["5.0.0.4 ( 2026/01/20 )","5.0.0","4.3.x.x"]),
  X("quftp-service", String.raw`^\d{1,2}\.\d{1,2}\.\d{1,2}$`, "Three-part version from App Center, for example 1.6.5",
    ["1.6.5"],
    ["4.3.x","4.3","4.3.4.1","5.8.1 ( 2024/02/26 )"]),
  X("qurouter", String.raw`^\d{1,2}\.\d{1,2}\.\d{1,2}\.\d{1,3}$`, "Four-part firmware version, for example 2.7.2.113 (keep leading zeros such as 2.6.4.001 or drop them, both work)",
    ["2.7.2.113","2.6.4.001"],
    ["2.7.x","2.7.2","2.7.2.1134"]),
  X("smedio-dtcp-move", String.raw`^\d{1,2}\.\d{1,2}\.\d{1,2}$`, "Three-part version from App Center, for example 1.4.5",
    ["1.4.5"],
    ["4.3.x","4.3","4.3.4.1","5.8.1 ( 2024/02/26 )"]),
  X("video-station", String.raw`^\d{1,2}\.\d{1,2}\.\d{1,2}$`, "Three-part version from App Center, for example 5.8.8",
    ["5.8.8"],
    ["4.3.x","4.3","4.3.4.1","5.8.1 ( 2024/02/26 )"]),
  X("virtualization-station", String.raw`^\d{1,2}\.\d{1,2}\.\d{1,2}\.\d{1,4}$`, "Four-part version from App Center, for example 4.1.1.130",
    ["4.1.1.130"],
    ["5.11.x","5.11.3","5.10.0.305 ( 2025/09/16 )","5.11.3.322.1"]),
  X("cisco-open-source-snort3", String.raw`^3\.\d{1,2}\.\d{1,3}\.\d{1,2}$`, "Four-part Snort 3 version, for example 3.1.2.0.",
    ["3.1.2.0","3.1.74.0"],
    ["3.1.2","2.9.20.0","3.1.2.0-1"]),
  X("cisco-nx-os-software", String.raw`^\d{1,2}\.\d{1,2}\(\d{1,2}[a-z]?\)(?:[A-Z]{1,2}\d{0,2}\(\d{1,2}(?:\.\d{1,2})?[a-z]?\))?$`, "As show version prints it, with brackets and train letters, for example 9.3(7a) or 7.0(3)I7(5a).",
    ["9.3(7a)","9.3(5)","7.0(3)I7(5a)","5.2(1)SV5(1.3a)","10.3(99w)"],
    ["9.3.5","9.3","7.0(3)i7(5a)","9.3(7A)"]),
  X("cisco-utd-snort-ips-engine-software", String.raw`^(?:17|2\d)\.\d{1,2}\.\d{1,2}[a-z]?$`, "The IOS XE release the UTD engine runs on, for example 17.12.1a or 17.9.4; keep the letter. 16.x and 3.x releases show as unverified.",
    ["17.12.1a","17.9.4","26.1.1"],
    ["16.6.4","Fuji-16.9.5","3.17.1S","17.12.1.1"]),
  X("cisco-unified-communications-manager", String.raw`^(?:1[4-9](?:SU\d{1,2}[a-z]?)?|1[0-2]\.[05]\(\d[a-z]?\)(?:SU\d{1,2}[a-z]?)?)$`, "Release name as Cisco lists it, no spaces, for example 15SU2, 14SU4a or 12.5(1)SU7a. A build number such as 15.0.1.13010-1 is not accepted.",
    ["15SU2","14SU4a","12.5(1)SU7a","11.5(1)SU3a"],
    ["14 SU1","15.0.1.13010-1","N/A","12.5(1) SU7"]),
  X("cisco-telepresence-video-communication-server-vcs-expressway", String.raw`^X(?:8\.[1-9](?:\.[1-9]\d?)?|8\.1\d\.\d{1,2}|1\d\.\d{1,2}\.\d{1,2})$`, "With the X, as the web interface shows it, for example X15.2.4 or X8.10.0. X8.1 to X8.9 base releases have no third number: type X8.5.",
    ["X15.2.4","X8.10.0","X8.5"],
    ["X8.5.0","X8.10","X14.0","8.5.1","x8.5.1","X15.2.4."]),
  X("cisco-emergency-responder", String.raw`^(?:1[4-9](?:SU\d{1,2}[a-z]?)?|1[0-2]\.5\(\d[a-z]?\)(?:SU\d{1,2}[a-z]?)?|11\.[05]\(\d[a-z]?\)|1[0-2]\.0\(1\))$`, "Release name as Cisco lists it, no spaces, for example 15SU2, 14SU3a or 12.5(1)SU8. A build number is not accepted.",
    ["15SU2","14SU3a","12.5(1)SU8","11.0(1)","12.0(1)"],
    ["12.0(1)SU2","10.0(2)","12.0(1) SU1","10.0.2"]),
  X("cisco-unified-communications-manager-im-and-presence-service", String.raw`^(?:1[4-9](?:SU\d{1,2}[a-z]?)?|1[0-2]\.[05]\(\d[a-z]?\)(?:SU\d{1,2}[a-z]?)?)$`, "Release name as Cisco lists it, no spaces, for example 15SU1, 14SU2a or 11.5(1)SU3a. A build number is not accepted.",
    ["15SU1","14SU2a","11.5(1)SU3a"],
    ["14 SU1","15.0.1.13010-1","N/A","12.5(1) SU7"]),
  X("cisco-unity-connection", String.raw`^(?:1[4-9](?:SU\d{1,2}[a-z]?)?|1[0-2]\.[05]\(\d[a-z]?\)(?:SU\d{1,2}[a-z]?)?)$`, "Release name as Cisco lists it, no spaces, for example 15SU3, 14SU3a or 12.5(1)SU8a. A build number is not accepted.",
    ["15SU3","14SU3a","12.5(1)SU8a"],
    ["14 SU1","15.0.1.13010-1","N/A","12.5(1) SU7"]),
  X("cisco-license-on-prem", String.raw`^(?:\d{1,2}-20\d{4}|\d\.\d{1,2}(?:\.\d{1,2})?)$`, "Release as the About page shows it, for example 8-202206; older releases as 6.3.0.",
    ["8-202206","8-202004","6.3.0"],
    ["8.202004","5.1.0 (LD)","8-2022"]),
  X("cisco-nx-os-system-software-in-aci-mode", String.raw`^\d{2}\.\d\(\d{1,2}[a-z]\)$`, "Switch release with its letter, for example 15.2(1g) or 16.0(5h).",
    ["15.2(1g)","16.0(5h)"],
    ["15.2(1)","15.2.1g","15.2(1G)"]),
  X("cisco-unified-computing-system-managed", String.raw`^\d\.\d\(\d{1,2}[a-z]\)$`, "UCS Manager release with its letter, for example 4.2(3d). Leave off a bundle letter after the bracket.",
    ["4.2(3d)","3.1(2b)"],
    ["4.2(3)","4.2.3d","4.2(3D)"]),
  X("cisco-campus-gateway-software", String.raw`^CG \d{2}\.\d{1,2}(?:\.[1-9]\d?)?$`, "With the CG prefix as the Meraki dashboard shows it, for example CG 33.1.3.",
    ["CG 33.1.3","CG 33.1"],
    ["33.1.3","CG 33.1.0","cg 33.1.3"]),
  X("cisco-meraki-mr-wireless-access-points-software", String.raw`^MR \d{2}\.\d{1,2}(?:\.[1-9]\d?)?$`, "With the MR prefix as the Meraki dashboard shows it, for example MR 30.6 or MR 33.1.2.",
    ["MR 30.6","MR 33.1.2"],
    ["MR 30.6.0","30.6","MR 30"]),
  X("cisco-meraki-mv-firmware", String.raw`^(?:[2-6]\.\d{1,2}(?:\.\d{1,2})?|MV (?:[7-9]|\d{2})\.\d{1,2}(?:\.[1-9]\d?)?)$`, "As the Meraki dashboard shows it: MV 7.3.1 from release 7 on, plain 5.4.1 before it.",
    ["MV 7.3.1","5.4.1","MV 7.3"],
    ["7.3","MV 7.3.0","MV 5.4"]),
  X("cisco-roomos-software", String.raw`^RoomOS \d{1,2}\.\d{1,2}\.\d{1,2}\.\d{1,2}$`, "With the RoomOS prefix and four numbers, for example RoomOS 11.5.2.4. Leave off the build hash.",
    ["RoomOS 11.5.2.4"],
    ["10.11.2.2","RoomOS 10.19 StepUpg","RoomOS 11.5.2"]),
  X("cisco-cyber-vision", String.raw`^\d\.\d{1,2}\.\d{1,2}$`, "Three-part release, for example 4.2.5 or 5.0.0.",
    ["4.2.5","5.0.0"],
    ["3.0","4.2.X","4.2.5.1"]),
  X("cisco-identity-services-engine-software", String.raw`^(?:(?:2\.\d|3\.[01])\.0(?: [pP]\d{1,2})?|3\.2\.0(?: [pP][1-7])?|3\.2 [Pp]atch (?:[89]|1\d)|(?:3\.[3-9]|[4-9]\.\d)\.0|(?:3\.[3-9]|[4-9]\.\d) [Pp]atch \d{1,2})$`, "Release and patch as Cisco writes them: 3.3.0, 3.3 Patch 2, 3.2 Patch 8; for 2.7 to 3.1 and 3.2 patch 1 to 7 type 3.1.0 p4 or 3.2.0 p7. Not the build number.",
    ["3.3.0","3.3 Patch 2","3.2 Patch 8","3.1.0 p4","3.2.0 p7","3.4 Patch 3","3.3 Patch 11"],
    ["3.3.0 p2","3.2.0 p8","3.2 Patch 4","3.1.0.518"]),
  X("cisco-ise-passive-identity-connector", String.raw`^\d\.\d\.0$`, "Base release only, for example 3.2.0. Records list no patch levels, so a patched connector is checked as its base release.",
    ["3.2.0","3.3.0"],
    ["3.2.0 p3","3.2.0.542","3.2"]),
  X("cisco-catalyst-center", String.raw`^(?:[12]\.\d\.\d{1,2}\.\d{1,2}|3\.\d\.\d{1,2}(?:\.\d{1,2})?)$`, "Release as the About page shows it, for example 2.3.7.6 or 3.1.5. Leave off -VA, -AIRGAP or hotfix suffixes.",
    ["2.3.7.6","3.1.5","3.1.5.1"],
    ["2.3.7.6-VA","3.1.5-VA","VA Launchpad 1.2","1.16.54","0.0.0.0"]),
  X("cisco-unified-computing-system-central-software", String.raw`^\d\.\d\(\d[a-z]\)$`, "UCS Central release with its letter, for example 2.0(1e).",
    ["2.0(1e)"],
    ["2.0(1)","2.0.1e"]),
  X("cisco-umbrella-insights-virtual-appliance", String.raw`^\d\.\d{1,2}(?:\.\d{1,2})?$`, "Release as the Umbrella dashboard shows it, for example 2.5.6 or 2.7.",
    ["2.5.6","2.7"],
    ["2","2.5.6.1","v2.5.6"]),
  X("cisco-ios-xr-software", String.raw`^\d{1,2}\.\d{1,2}\.\d{1,3}$`, "Three-part release as show version prints it, for example 7.8.2 or 24.1.1.",
    ["7.8.2","24.1.1","6.5.351"],
    ["7.8","unspecified","7.8.2.1"]),
  X("cisco-finesse", String.raw`^(?:1[0-2]\.\d\(\d\)(?:ES\d{1,2})?|12\.5\(1\)SU|1[5-9]\.\d\(\d\)(?:SU\d{1,2}|ES20\d{4})?)$`, "Release as Cisco lists it, no spaces, for example 12.6(1), 12.6(1)ES3, 12.5(1)SU or 15.0(1)SU1.",
    ["12.6(1)","12.6(1)ES3","12.5(1)SU","15.0(1)SU1"],
    ["12.5(1)SU1","12.5(1)_SU","11.6(1)ES","12.6(1) ES3"]),
  X("cisco-secure-email", String.raw`^\d{1,2}\.\d{1,2}\.\d{1,2}-\d{1,4}$`, "AsyncOS release with its build, for example 15.5.1-055 (shown as 15.5.1 build 055).",
    ["15.5.1-055"],
    ["14.0.0","14.0.0.698","15.5.1 build 055"]),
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
for (const c of PATTERNS) if (c.hint) HINTS[c.slug] = c.hint;
// Held in U2.4e: no pattern yet (reasons in the derivation reports); QuMagie waits for NV5 on hosted rules,
// Meraki MX and APIC would fail labelled rows (D-63), SonicOS and Fireware have their own holds.
const HELD_NO_PATTERN = [
  "qumagie",
  "cisco-meraki-mx-firmware",
  "cisco-application-policy-infrastructure-controller-apic",
  "sonicos",
];
const EMPTY_HINTS = [
  "fortiproxy",
  "fortimanager",
  "fortianalyzer",
  "cisco-secure-firewall-threat-defense-ftd-software",
  "cisco-secure-firewall-management-center-fmc",
  "cisco-meraki-mx-firmware",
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

// U2.4e: every hint example is itself accepted by the product's pattern, and the held products stay unpatterned.
for (const c of PATTERNS.filter((c) => c.hint))
  test(`P5: ${c.slug} hint names an accepted example`, () => {
    const vp = get(c.slug).version_pattern;
    assert.equal(typeof vp, "string", "version_pattern not set");
    const re = new RegExp(vp as string);
    assert.ok(c.record.some((v) => re.test(v) && (c.hint as string).includes(v)), `${c.slug} hint example not accepted`);
  });

// P6 also holds the empty-on-purpose hints (11: Meraki MR gained one in U2.4e); null or absent, as the lint rejects an empty string.
test("P6: the 56 U2.4e products plus the 11 earlier ones carry a pattern; the 4 held products carry none; 11 hints stay empty", () => {
  assert.equal(PATTERNS.length, 67);
  assert.equal(new Set(PATTERNS.map((c) => c.slug)).size, 67);
  for (const c of PATTERNS) assert.equal(typeof get(c.slug).version_pattern, "string", `${c.slug} has no pattern`);
  assert.equal(new Set(EMPTY_HINTS).size, 11);
  for (const slug of EMPTY_HINTS) assert.ok(get(slug).version_hint == null, `${slug} hint should be empty`);
  for (const slug of HELD_NO_PATTERN) {
    assert.ok(get(slug).version_pattern == null, `${slug} must stay held`);
    assert.ok(get(slug).version_hint == null, `${slug} hint must stay empty`);
  }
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
