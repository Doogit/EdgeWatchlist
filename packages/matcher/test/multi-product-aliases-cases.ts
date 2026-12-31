// Test-only: every CNA value that a multi_product_aliases row of catalog/vendors/fortinet.json covers, copied from its
// CVE record (cveawg.mitre.org). Used by the pin test and by the differential check, so a matcher change that starts
// reading one of them shows as a verdict change (D-13, 2026-12-21, condition 4).
export interface MultiAliasCase {
  cveId: string;
  cnaProduct: string;
  version: string;
}

export const MULTI_ALIAS_CASES: MultiAliasCase[] = [
  {
    cveId: "CVE-2018-13374",
    cnaProduct: "Fortinet FortiOS, fortiADC",
    version: "FortiOS 6.0.2, 5.6.7 and before, FortiADC 6.1.0, 6.0.0 to 6.0.1, 5.4.0 to 5.4.4",
  },
  {
    cveId: "CVE-2018-13379",
    cnaProduct: "Fortinet FortiOS, FortiProxy",
    version:
      "FortiOS 6.0.0 to 6.0.4, 5.6.3 to 5.6.7 and 5.4.6 to 5.4.12, FortiProxy 2.0.0, 1.2.0 to 1.2.8, 1.1.0 to 1.1.6, 1.0.0 to 1.0.7",
  },
  {
    cveId: "CVE-2018-13382",
    cnaProduct: "Fortinet FortiOS, FortiProxy",
    version:
      "FortiOS 6.0.0 to 6.0.4, 5.6.0 to 5.6.8, 5.4.1 to 5.4.10, FortiProxy 2.0.0, 1.2.0 to 1.2.8,  1.1.0 to 1.1.6, 1.0.0 to 1.0.7",
  },
  {
    cveId: "CVE-2018-13383",
    cnaProduct: "Fortinet FortiOS and FortiProxy",
    version:
      "FortiOS 6.0.0 through 6.0.4, 5.6.0 through 5.6.10, 5.4.0 through 5.4.12, 5.2.14 and earlier, FortiProxy 2.0.0, 1.2.8 and earlier",
  },
  {
    cveId: "CVE-2022-40684",
    cnaProduct: "Fortinet FortiOS, FortiProxy, FortiSwitchManager",
    version:
      "FortiOS 7.2.1, 7.2.0, 7.0.6, 7.0.5, 7.0.4, 7.0.3, 7.0.2, 7.0.1, 7.0.0; FortiProxy 7.2.0, 7.0.6, 7.0.5, 7.0.4, 7.0.3, 7.0.2, 7.0.1, 7.0.0; FortiSwitchManager 7.2.0, 7.0.0",
  },
];

/** Installed versions the values name, their neighbours, and versions far above and below all of them. */
export const MULTI_ALIAS_PROBES = [
  "1.0.0", "1.2.8", "1.2.9", "2.0.0", "2.0.1", "5.2.14", "5.4.4", "5.4.12", "5.6.7", "5.6.10", "5.6.11", "6.0.0", "6.0.2",
  "6.0.4", "6.0.5", "6.1.0", "6.2.0", "7.0.0", "7.0.6", "7.0.7", "7.2.0", "7.2.1", "7.2.2", "7.4.4", "7.6.1",
];
