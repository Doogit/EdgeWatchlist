// Shared test data for the KEV "names no catalog vendor" ruling (Q2 round 2, 2026-12-14): the 48 KEV records
// whose CNA vendor is "n/a" (or IntelliShield), the products each must reach (70 entries), and a catalog shaped
// as the build seeds it (5 new Cisco aliases, 1 QNAP alias, the new Cisco Secure ACS product, 30 attribution rows).
// Used by ingest-cves, ingest-kev and worker tests. Not a test file itself.
import records from "./kev-na-48.json" with { type: "json" };

// biome-ignore lint/suspicious/noExplicitAny: fixture JSON of arbitrary shape
export type Json = any;
export const KEV_NA_RECORDS = records as Json[];

export const ORG = {
  cisco: "d1c1063e-7a18-46af-9102-31f8928bc633",
  fortinet: "6abe59d8-c742-4dff-8ce8-9b0ca1073da8",
  qnap: "2fd009eb-170a-4625-932b-17a53af1051f",
  ubiquiti: "fe490ce8-0395-4072-90d8-2707e1bdf984",
  watchguard: "5d1c2695-1a31-4499-88ae-e847036fd7e3",
  mitre: "8254265b-2729-46b6-b9e3-3dfca2d5bfca",
};

const IOS = "cisco-ios-software";
const XE = "cisco-ios-xe-software";
const XR = "cisco-ios-xr-software";
const ASA = "cisco-secure-firewall-adaptive-security-appliance-asa-software";

/** Group, mechanism and target product slugs per CVE (the ruling's per-group table). */
export interface Group {
  group: string;
  via: "gate" | "attribution";
  vendor: string; // catalog vendor slug
  slugs: string[];
}
const g = (group: string, via: Group["via"], vendor: string, slugs: string[], ids: string[]): [string, Group][] =>
  ids.map((id) => [id, { group, via, vendor, slugs }]);

export const GROUPS = new Map<string, Group>([
  ...g("A", "gate", "fortinet", ["fortios"], ["CVE-2020-12812"]),
  ...g("B1", "gate", "cisco", [IOS], [
    "CVE-2017-12231", "CVE-2017-12232", "CVE-2017-12233", "CVE-2017-12234", "CVE-2017-12235", "CVE-2017-12238",
    "CVE-2018-0154", "CVE-2018-0161", "CVE-2018-0179", "CVE-2018-0180",
  ]),
  ...g("B2", "gate", "cisco", [XE], ["CVE-2017-12319"]),
  ...g("B3", "gate", "cisco", [ASA], ["CVE-2018-0296"]),
  ...g("B4", "gate", "cisco", ["cisco-small-business-rv-series-router-firmware"], ["CVE-2018-0125"]),
  ...g("B5", "gate", "cisco", ["cisco-secure-access-control-system"], ["CVE-2018-0147"]),
  ...g("B6", "gate", "qnap", ["photo-station"], ["CVE-2019-7192", "CVE-2019-7194", "CVE-2019-7195"]),
  ...g("C1", "attribution", "cisco", [IOS, XE], [
    "CVE-2017-12237", "CVE-2017-12240", "CVE-2017-3881", "CVE-2017-6627", "CVE-2017-6663", "CVE-2018-0151", "CVE-2018-0155",
    "CVE-2018-0156", "CVE-2018-0158", "CVE-2018-0159", "CVE-2018-0171", "CVE-2018-0172", "CVE-2018-0173", "CVE-2018-0174",
  ]),
  ...g("C2", "attribution", "cisco", [IOS, XE, XR], ["CVE-2018-0167", "CVE-2018-0175"]),
  ...g("C3", "attribution", "qnap", ["qts"], ["CVE-2019-7193"]),
  ...g("D1", "attribution", "cisco", [XR], ["CVE-2009-2055", "CVE-2010-3035"]),
  ...g("D2", "attribution", "cisco", [ASA], ["CVE-2014-2120", "CVE-2016-6366", "CVE-2016-6367"]),
  ...g("D3", "attribution", "cisco", ["cisco-data-center-network-manager"], ["CVE-2015-0666"]),
  ...g("D4", "attribution", "cisco", [IOS, XE, XR], ["CVE-2016-6415"]),
  ...g("D5", "attribution", "cisco", [IOS, XE], ["CVE-2017-6739"]),
  ...g("E1", "attribution", "cisco", [IOS], ["CVE-2004-1464", "CVE-2008-4128"]),
  ...g("E2", "attribution", "ubiquiti", ["airmax-m", "airmax-ac"], ["CVE-2010-5330"]),
  ...g("E3", "attribution", "watchguard", ["fireware-os"], ["CVE-2022-23176", "CVE-2022-26318"]),
]);

export function recordOf(cveId: string): Json {
  const r = KEV_NA_RECORDS.find((x) => x.cveMetadata.cveId === cveId);
  if (!r) throw new Error(`no fixture record for ${cveId}`);
  return structuredClone(r);
}

export const KEV_IDS: ReadonlySet<string> = new Set(KEV_NA_RECORDS.map((r) => r.cveMetadata.cveId as string));

// ---------------------------------------------------------------- test catalog (shaped as the build seeds it)

interface V {
  id: number;
  slug: string;
  name: string;
  org: string;
  products: [slug: string, vendorString: string, productString: string][];
}
const VENDORS: V[] = [
  {
    id: 1,
    slug: "cisco",
    name: "Cisco",
    org: ORG.cisco,
    products: [
      [IOS, "Cisco", "IOS"],
      [IOS, "Cisco", "Cisco IOS"], // new hand alias (B1)
      [XE, "Cisco", "Cisco IOS XE Software"],
      [XE, "Cisco", "Cisco IOS XE"], // new hand alias (B2)
      [XR, "Cisco", "Cisco IOS XR Software"],
      [ASA, "Cisco", "Cisco Adaptive Security Appliance (ASA) Software"],
      [ASA, "Cisco", "Cisco Adaptive Security Appliance unknown"], // new hand alias (B3)
      ["cisco-small-business-rv-series-router-firmware", "Cisco", "Cisco Small Business RV Series Router Firmware"],
      ["cisco-small-business-rv-series-router-firmware", "Cisco", "Cisco RV132W and RV134W"], // new hand alias (B4)
      ["cisco-secure-access-control-system", "Cisco", "Cisco Secure Access Control System"], // new product and alias (B5)
      ["cisco-data-center-network-manager", "Cisco", "Cisco Data Center Network Manager"],
    ],
  },
  { id: 2, slug: "fortinet", name: "Fortinet", org: ORG.fortinet, products: [["fortios", "Fortinet", "FortiOS"], ["fortios", "Fortinet", "Fortinet FortiOS"]] },
  {
    id: 4,
    slug: "qnap",
    name: "QNAP",
    org: ORG.qnap,
    products: [
      ["qts", "QNAP Systems Inc.", "QTS"],
      ["photo-station", "QNAP Systems Inc.", "Photo Station"],
      ["photo-station", "QNAP Systems Inc.", "QNAP NAS devices running Photo Station"], // new hand alias (B6)
    ],
  },
  { id: 6, slug: "ubiquiti", name: "Ubiquiti", org: ORG.ubiquiti, products: [["airmax-m", "Ubiquiti Inc", "airMAX M"], ["airmax-ac", "Ubiquiti Inc", "airMAX AC"]] },
  { id: 7, slug: "watchguard", name: "WatchGuard", org: ORG.watchguard, products: [["fireware-os", "WatchGuard", "Fireware OS"]] },
];

/** "vendor/product slug" -> product id in the test catalog. */
export const PID = new Map<string, number>();
{
  let pid = 100;
  for (const v of VENDORS) for (const [slug] of v.products) if (!PID.has(`${v.slug}/${slug}`)) PID.set(`${v.slug}/${slug}`, pid++);
}
export const VID = new Map(VENDORS.map((v) => [v.slug, v.id]));
export const SLUG_OF = new Map([...PID].map(([k, id]) => [id, k.split("/")[1]]));

/** An attribution row as the build's Catalog carries it (see the test API note). */
export interface TestAttribution {
  vendorId: number;
  cveId: string;
  assignerOrgId: string;
  cnaVendor: string;
  cnaProduct: string;
  productIds: number[];
}

/** One row per attribution-group CVE, pinned to the record's own assigner org id and CNA strings. */
export function attributionRows(): TestAttribution[] {
  const out: TestAttribution[] = [];
  for (const [cveId, grp] of GROUPS) {
    if (grp.via !== "attribution") continue;
    const rec = recordOf(cveId);
    const a = rec.containers.cna.affected[0];
    out.push({
      vendorId: VID.get(grp.vendor) as number,
      cveId,
      assignerOrgId: rec.cveMetadata.assignerOrgId,
      cnaVendor: a.vendor,
      cnaProduct: a.product,
      productIds: grp.slugs.map((s) => PID.get(`${grp.vendor}/${s}`) as number),
    });
  }
  return out;
}

/**
 * The test catalog. Typed loosely on purpose: `kevIds` and `kevAttributions` are the new Catalog fields, so the
 * object is passed where a Catalog is wanted without a fresh-literal excess-property check (the file must
 * type-check against the old parse.ts too).
 */
export function kevCatalog(opts: { kevIds?: ReadonlySet<string> | null; attributions?: TestAttribution[]; orgOverride?: Record<string, string[]> } = {}) {
  const vendors = VENDORS.map((v) => ({
    id: v.id,
    slug: v.slug,
    name: v.name,
    vendorStrings: [...new Set(v.products.map((p) => p[1]))],
    ownFilers: [v.slug],
    ownFilerOrgIds: opts.orgOverride?.[v.slug] ?? [v.org],
  }));
  const aliases = VENDORS.flatMap((v) =>
    v.products.map(([slug, vendorString, productString]) => ({
      vendorId: v.id,
      vendorString,
      productString,
      productId: PID.get(`${v.slug}/${slug}`) as number,
      outOfScope: false,
    })),
  );
  const cat = {
    vendors,
    aliases,
    partialListProductIds: [] as number[],
    kevAttributions: opts.attributions ?? attributionRows(),
  };
  return opts.kevIds === null ? cat : { ...cat, kevIds: opts.kevIds ?? KEV_IDS };
}
