# Gate questions settled by external research (2026-12-05)

The owner's rule (2026-12-05, in `docs/reviews/2026-12-04-owner-gates-persona-review.md`, "The owner's answers"): where the panel agreed, take its recommendation. Where it did not, settle the question with external research. This file records that research for the six questions without consensus.

Method: one research pass per question, then a spot-check of at least one cited URL per question in a separate pass. Every spot-checked quote matched. Sources marked "snippet" were seen only in search results and were not opened; check them before quoting them anywhere else in the repo.

This file does not edit `docs/DECISIONS.md`. The last column names the entries that need a dated line.

## Summary

| Question | Decision | Confidence | DECISIONS change? |
|---|---|---|---|
| K-CSV 1: device key | A: keep (client, device). Document separate rows for HA members and second components (`fw-01-a`, `fw-01-b`, `fw-01-vpn`). A repeated device name with different vendor or product is a duplicate-row conflict (decision 3: all rows `unverified`) | Medium | No. D-55 stands as written |
| K-CSV 2: criticality scale | B, tightened: accept `low`/`medium`/`high` (documented first, as the main form) and `1`/`2`/`3` with 3 = high. State the direction in the column table. Print a one-line note on every run that uses numbers | Medium | No. Spec wording only; D-34 and D-55 unchanged |
| K-CSV 4: exit code with `unverified` rows | B: exit 0 by default, a summary line on every run, `--strict` returns a distinct non-zero code. The spec lists every exit code, with separate codes for findings (if used), unverified-under-strict, and hard failure | Medium | No. No entry covers exit codes |
| K-LABELS 4: CVEs with no stated range | Leave them out of the labelled set and publish the skip count. No third label value | Medium | Optional dated line on D-45: the skip count is published next to any rate |
| Catalog 3: version patterns | Agent proposes each pattern, tested against every version string seen; the owner accepts or rejects. Only for the 15 to 20 short-list products; "keep none" elsewhere. A failing string is kept and shown as `unverified`, never dropped and never a verdict input | Medium | No. Needs the owner's waiver of the packet's "nothing proposed" rule, which is a packet rule, not a decision |
| Catalog 4: which end-of-life date | Show "fixes stop" as the main date, set per vendor by a checked mapping. Where the vendor gives a second date, show it labelled. For FortiOS, "fixes stop" is End of Support, not End of Engineering Support. If a vendor's meaning is unclear, show "unknown" | Medium | Yes. Dated line on D-67 defining `eol_date` as the per-vendor "fixes stop" date |

## K-CSV decision 1: device key

**Decision.** Option A. Keep (client, device) as the key, as D-55 says. The spec documents how to name HA members and second components as their own rows, and says device names are unique within a client. A repeated device name with different vendor or product values is a duplicate-row conflict, and decision 3 marks every row in it `unverified`.

**Why.** Every tool we could check keys a device as one asset with one ID, and product and version are attributes of that asset. Lansweeper picks one unique key per asset, even for a device with several MACs. Datto RMM identifies a device by one `uid`, and the site is a separate grouping. No tool we found keys on (device, vendor, product), so option B would ask MSPs for something their exports do not give them. Under B, a typo in vendor or product would also create a phantom second device instead of a visible conflict.

**Cost.** Two products on one box are linked only by a naming convention. That matches how MSP tools already behave.

**Confidence.** Medium. Lansweeper and Datto were read directly. ConnectWise, IT Glue, HaloPSA, NinjaOne, Hudu and Auvik rest on secondary pages or snippets. No source covered a FortiGate with a separately versioned component.

**Sources**
- Lansweeper (spot-checked): "If a non-Windows device has multiple MAC addresses, Lansweeper picks one MAC as the unique key." https://docs.lansweeper.com/classic/docs/how-lansweeper-uniquely-identifies-assets
- Datto RMM API v2: "the uid is used to direct the request to the correct device". https://rmm.datto.com/help/en/Content/2SETUP/APIv2.htm
- Datto RMM, IDs are fixed once assigned. https://rmm.datto.com/help/de/Content/Troubleshooting/WebPortal/KB360021150932.htm
- HaloPSA, key fields are list-view columns, not identifiers. https://halopsa.com/guides/article?kbid=923
- IT Glue field mappings for ConnectWise Manage configurations (manufacturer and model are attributes). https://help.itglue.kaseya.com/help/Content/1-admin/psa-integrations/connectwise-manage-field-mappings.html
- NinjaOne device columns. https://www.ninjaone.com/docs/endpoint-management/devices-search-columns/
- Barracuda HA naming (secondary named with `-HA`). https://campus.barracuda.com/doc/96026361

## K-CSV decision 2: criticality scale

**Decision.** Option B, tightened. Accept `low`/`medium`/`high` and `1`/`2`/`3` with 3 = high. The spec lists the words first as the main form. The column table states the direction. When any row uses a number, the run prints one line such as "criticality 1 read as low, 3 as high; use low/medium/high to avoid doubt".

**Why.** The two families of tools run in opposite directions. Ticket priority in ITSM tools puts 1 at the top (ServiceNow's default lookup maps the most severe case to "1 - Critical"). Security asset-criticality scores put the high number at the top: Qualys runs 1 to 5 with 5 most critical, and Tenable runs 1 to 10 with higher more critical. Words cannot be misread, and several tools use only words (Elastic, Autotask). Words only (option C) would make scanner users translate their numbers. B matches the scanners and the merged `packages/display` code, and the printed note makes the reading visible on every run, so a PSA-minded user is not misled silently.

**Residual risk.** No numeric form is safe for everyone. If the owner wants zero ambiguity, C is the only option that cannot be misread.

**Confidence.** Medium. Qualys, Tenable, ServiceNow incident priority, Autotask and Elastic were read. The Stanford, Microsoft Defender and ConnectWise items are snippets.

**Sources**
- Qualys ACS (spot-checked): a scale of 1 to 5, 5 most critical. https://docs.qualys.com/en/vm/latest/onboarding_guide/asset_criticality.htm
- Tenable ACR: "an integer from 1 to 10 ... A higher ACR indicates higher criticality." https://docs.tenable.com/tenableio/Content/Lumin/LuminMetrics.htm
- ServiceNow default priority lookup (1 = most severe). https://www.servicenow.com/docs/r/zurich/it-service-management/incident-management/def-prio-lookup-rules.html
- Autotask named priorities (Critical, High, Medium, Low). https://autotask.net/help/content/4_Admin/2FeaturesSettings/ServiceDeskTickets/Tickets/Task_Ticket_Priorities.htm
- Elastic asset criticality, words only. https://www.elastic.co/guide/en/security/master/asset-criticality.html
- Stanford ServiceNow CMDB toolkit, 1 = Critical (snippet). https://uit.stanford.edu/service-management/toolkit/cmdb/configuration

## K-CSV decision 4: exit code when rows are `unverified`

**Decision.** Option B. Exit 0 by default when some rows are `unverified`. Print a summary line with the unverified count on every run. `--strict` returns a distinct non-zero code when any row is `unverified`. The spec lists every exit code: clean or unverified-only (0), findings (if the CLI exposes a findings code), unverified under `--strict`, and hard failure, each different.

**Why.** Comparable tools make failing thresholds opt-in: npm audit's `--audit-level` defaults to null, and Trivy and Grype use flags (`--exit-code`, `--fail-on`). pip-audit reports skipped dependencies but exits 0 unless `--strict` is set, which is the closest match to B. Tools that do separate codes keep findings apart from errors: osv-scanner uses 1 for findings, 127 for a general error and 128 for "no packages found"; Snyk uses 1, 2 and 3. Non-zero by default (C) would fire on almost every MSP run, since some rows are nearly always unverified, and would teach people to ignore the code. The summary line and the unverified rows in the output keep rule 2 intact.

**Note on the dissent.** osv-scanner and Snyk do fail when nothing at all was scanned. If every row is unverified, the CLI should treat that as a failure even without `--strict`. That is a variant worth adding to the spec.

**Confidence.** Medium. osv-scanner, Snyk, Grype, npm audit, pip-audit and Trivy were read. govulncheck rests on snippets. nmap and nuclei were not checked.

**Sources**
- osv-scanner exit codes (spot-checked): 0 clean, 1 findings, 127 general error, 128 no packages found. https://google.github.io/osv-scanner/output/
- Snyk CLI exit codes 0 to 3. https://docs.snyk.io/developer-tools/snyk-cli/commands/test
- Grype `--fail-on` sets exit 2. https://oss.anchore.com/docs/reference/grype/cli/
- npm audit `--audit-level`. https://docs.npmjs.com/cli/v10/commands/npm-audit
- pip-audit `--strict` and exit codes. https://raw.githubusercontent.com/pypa/pip-audit/main/pip_audit/_cli.py and https://raw.githubusercontent.com/pypa/pip-audit/main/README.md
- Trivy `--exit-code`. https://trivy.dev/latest/docs/references/configuration/cli/trivy_image/
- govulncheck exits 3 on findings (snippet). https://pkg.go.dev/golang.org/x/vuln/cmd/govulncheck

## K-LABELS decision 4: CVEs whose advisory states no range

**Decision.** Leave them out of the labelled set and publish how many were skipped. Do not add a third label value meaning "the matcher must say unverified".

**Why.** The version-identification studies we could read build ground truth only from cases where the right versions can be established, and they use no third class. The "unknown" states that exist in real data describe the source, not a scoring answer: CVE JSON 5 has an `unknown` status, and Debian's `<undetermined>` means someone must "come back and revisit the issue". A CVE record can carry a range even when the advisory does not, so a "must be unverified" label would sometimes be wrong. Leaving records out is not hidden if the skip count is published next to any rate, and the matcher still returns `unverified` when it cannot decide.

**Follow-up.** If we later want to measure how often the matcher says `unverified` on range-less advisories, track it as a separate unlabelled measure.

**Confidence.** Medium. No source states the exclusion practice outright; it is inferred from how the studies build their sets. The V-SZZ paper rests on snippets.

**Sources**
- Debian security tracker (spot-checked): `<undetermined>` "indicates that someone needs to come back and revisit the issue." https://security-team.debian.org/security_tracker.html
- 2025 affected-version benchmark: "All versions between the inducing-commit and patch-commit are labeled as vulnerable." https://arxiv.org/html/2509.03876v1
- CVE JSON 5 schema, `unknown` status and default. https://ftp2.gwdg.de/pub/linux/suse/projects/security/csaf-vex/vulns/cve/CVE_JSON_5.0_schema.json
- V-SZZ (ICSE 2022), NVD version data unreliable (snippet). https://baolingfeng.github.io/papers/ICSE2022VSZZ.pdf

## Catalog decision 3: version format patterns

**Decision.** The panel's option 2 with the technician's scope. An agent proposes each pattern and tests it against every version string seen in the CVE data, the packet's sample strings and the forms users type. The owner accepts or rejects each one. Patterns are written only for the 15 to 20 short-list products with enough real samples; every other product stays at "keep none". A pattern is a soft flag, not a gate: a string that fails it is kept as typed and shown as `unverified`, never dropped and never treated as "not affected". A pattern never decides a verdict.

**Why.** No established tool we found keeps per-vendor firmware version grammars. OSV treats ecosystem versions as "arbitrary, uninterpreted strings" and recommends listing versions explicitly. The CVE format has a `custom` version type for vendor-specific ordering. Renovate's regex scheme needs purely numeric capture groups, so it cannot hold `17.9.4a` or `9.16(4)19`. Real strings vary within one vendor (Cisco letter suffixes, ASA interim builds, SonicOS build suffixes), and Cisco is changing its numbering again. Strict patterns from 3 samples would overfit and reject real versions, which breaks rule 2 if a failing row is dropped.

**Needs.** the owner's waiver of the packet's "nothing proposed" rule. The pattern spec must say which string it checks: the one the user types or the one in the CVE.

**Confidence.** Medium. The "no tool has per-vendor grammars" finding is negative and from partial reading. Cisco format claims rest on a community page and a third-party site.

**Sources**
- OSV schema (spot-checked): ECOSYSTEM versions are "arbitrary, uninterpreted strings specific to the package ecosystem"; it recommends an enumerated `versions` list. https://ossf.github.io/osv-schema/
- Renovate regex versioning: "all capture groups must contain only purely numeric values". https://docs.renovatebot.com/modules/versioning/regex/
- Tenable FortiOS plugin relies on the self-reported version. https://tenable.com/plugins/nessus/174262
- CVE `custom` version type and misuse of `semver`. https://darakian.github.io/2025/06/04/parsing-semver-from-cve.html
- Cisco IOS XE letter suffixes. https://community.cisco.com/t5/networking-knowledge-base/cisco-ios-and-ios-xe-naming-convention-for-routing-platforms/ta-p/4520161
- ASA interim numbers (third party). https://notes.networklessons.com/asa-understanding-version-numbers
- Cisco FTD 10.0 maps to ASA 9.24.1. https://www.cisco.com/c/en/us/products/collateral/security/firewalls/bulletin-c25-743178.html

## Catalog decision 4: which end-of-life date users see

**Decision.** Show "fixes stop" as the main date. Where a vendor publishes a second date, show it too, labelled. Which vendor date counts as "fixes stop" is set per vendor in a mapping that K-EOL (U3.10) checks against the vendor's own pages:
- Fortinet: End of Support (EOS). End of Engineering Support (EOES) is shown second, labelled "reduced fixes from".
- Cisco: End of Vulnerability/Security Support where published, else End of SW Maintenance Releases. Last Date of Support is a contract date and is not the main date.
- SonicWall: End of Support. Active Retirement and Limited Retirement are not fixes-stop dates.
- Any vendor whose meaning is unclear: "unknown" (D-67's rule), never the later date by guess.

**Why.** Fortinet's own definition says that after EOES it still builds fixes for "industry-wide critical issues and PSIRT vulnerabilities", so security fixes stop at EOS, not EOES. This corrects the panel doc's example, which implied EOES is the cut-off. Cisco publishes a separate End of Vulnerability/Security Support date, and its Last Date of Support is about service contracts. CISA BOD 26-02 defines end of support as no longer receiving "timely, supported updates" and defers to the vendor's own status. Showing the support-contract date would make a device look safe for longer than it is.

**Data shape.** The site-pivot plan's train row has one `eol_date`. That field should mean "fixes stop". A labelled second date would be an added optional field, which is allowed within 1.x.

**Confidence.** Medium. The Fortinet wording was read on endoflife.date, which reproduces Fortinet's definitions; Fortinet's policy PDF could not be opened. Cisco EoVS and SonicWall phases rest on snippets and must be checked per product at K-EOL. NCSC and Five Eyes guidance do not pick a date.

**Sources**
- endoflife.date FortiOS (spot-checked): after EOES, builds "only for industry-wide critical issues and PSIRT vulnerabilities". https://endoflife.date/fortios
- Fortinet community, product life cycle. https://community.fortinet.com/t5/Customer-Service/Technical-Tip-Product-Life-Cycle-Information-on-Fortinet/ta-p/194438
- CISA BOD 26-02: "no longer receive timely, supported updates". https://www.cisa.gov/news-events/directives/bod-26-02-mitigating-risk-end-support-edge-devices
- Cisco EoL policy, Last Date of Support is a service-contract date. https://www.cisco.com/c/en/us/products/eos-eol-policy.html
- Cisco End of Vulnerability/Security Support milestone (snippet). https://www.cisco.com/c/en/us/products/collateral/ios-nx-os-software/ios-xe-26/bulletin-c25-2378701.html
- SonicWall product lifecycle (snippet). https://www.sonicwall.com/support/knowledge-base/understanding-sonicwall-product-lifecycle/200522061430347/
- NCSC edge device guidance (snippet). https://www.ncsc.gov.uk/news/cyber-agencies-unveil-new-guidelines-to-secure-edge-devices-from-increasing-threat
