# Set D: version spellings (U7.9)

`spellings.jsonl` is JSON Lines: line 1 is the header `{"schema":"u7.9-spellings/1"}`, and each later line is one row. It was converted from a pretty-printed `spellings.json` (1,526 lines) to one row per line; no value, key or row changed (checked field by field against the old file). Each row pairs a version string written as a CNA `affected` entry in the frozen records under `packages/matcher/fixtures/` (`canonical`, with its `cna_record`) with the same version written another way (`variant`). Each row cites either a vendor doc page (`source_url`) or another CNA record that writes versions in that form (`variant_cna_record`). `vendor_prints` is true only when the vendor page shows that exact string.

Source rules: CNA records in the frozen fixtures; vendor documentation pages fetched individually on 2026-12-18. No NVD, no `cpe:` strings, no blogs or forums, no crawling, and the catalog `version_pattern` was not read. Only catalog `slug`, `name`, `aliases` were used to map records to products.

This set is partial: second pass, 117 rows. Most rows beyond the first pass apply a printed or CNA-written shape to other versions of the same product (`vendor_prints: false`); only rows marked true quote a vendor page. Forms with no source are listed below, not invented.

## Products and rows

fortios 15, cisco ASA 13, FTD 12, cisco-meraki-mx-firmware 9, sonicos 19, pfsense-plus 2, pfsense-ce 9, qts 18, dream-machines 6, fireware-os 14. No substitutions made. The pass target of about 15 was not reached for pfsense-plus (only two CNA canonicals in the corpus, 26.07 and 26.07.1), meraki (the corpus writes few cross-record spellings) and dream-machines (one vendor page, one version).

## Documentation used (all retrieved 2026-12-18)

- https://docs.fortinet.com/document/fortigate/7.4.3/fortios-release-notes ("FortiOS 7.4.3 build 2573")
- https://docs.netgate.com/pfsense/en/latest/releases/index.html (titles "Plus 26.07.1 / CE 2.9.1 ...", "2.9.0 ...")
- https://www.cisco.com/c/en/us/td/docs/security/asa/asa916/release/notes/asarn916.html (9.16(3.19), 9.16(4), 9.16.2.14, 9.16.1.28)
- https://www.qnap.com/en/release-notes/qts/5.2.0 (prints "QTS 6.1.0.3696 build 20261202": shape only, so the QTS rows from it are `vendor_prints: false`)

- https://cisco.com/go/fmc-ftd-release-notes-72 (FTD 7.2.x: "Resolved Bugs in Version 7.2.5.1", "Version 7.2.10.2", "Version 7.2.x"; build numbers appear only as a bare Build column, never as 7.2.5-208)
- https://watchguard.com/support/release-notes/fireware/12/en-US/EN_ReleaseNotes_Fireware_12_10_4/Fireware_Release-Notes_v12_10_4.pdf (outline: "Fireware v12.10.4", "Fireware v12.10.4 Update 1"; body text compressed, no build label read)
- https://community.ui.com/releases/UniFi-Gateways-4-1-13/ad1d9577-094d-4669-af11-af04f9293262 (URL slug names the release "UniFi-Gateways-4-1-13"; page title "4.1.13 | Ubiquiti Community")

## Not sourced

- FortiOS `v7.4.3,build2573,...` from `get system status`; the 7.2.5 admin guide fetch (first 100k chars) had no sample output.
- FTD, Fireware OS (`12.x` help pages: 404), Ubiquiti UniFi OS/UDM (help.ui.com: 403), SonicWall release notes (article not found): no fetchable vendor page.
- ASA `9.16(4)19`: not in a Cisco document (only community posts). Cisco docs print `9.16.4.19` (https://cisco.com/web/software/280775065/163160/ASA-9164-Interim-Release-Notes.html, https://www.cisco.com/c/en/us/support/docs/field-notices/741/fn74153.html; reported by the coordinator, not fetched here). ASA paren rows are the bracket-dot style applied to other releases, so `vendor_prints` is false.
- Meraki `wireless-25-14` shape (https://developer.cisco.com/meraki/api-v1/get-organization-devices.md, per coordinator): no MX row written; `MX 18.211` not on that page.
- pfSense `2.7.2-RELEASE` / `24.03-RELEASE` suffix forms: Netgate titles do not use them.
- Leading `v`, case and spacing typing forms: no source found for any product.
- FTD `7.2.5-208` and `build 208` forms: the 7.2.x release notes do not print them.
- Fireware `12.10.4 Update 1`, `B693766`-style build and `+build` forms: the fetched PDF text did not show them; `Update 1` is also a different release, not a spelling.
- UniFi OS `UniFi OS 4.0.6`, `v4.0.6`: the one fetched page prints only the bare version; the 5.1.x `UniFi Gateways` rows are shape by analogy.
- Meraki `MX 26.1.x` to plain `26.1.x`: no record writes the plain form, so no row.
- FortiOS `build` suffix for versions other than 7.4.3: build numbers not sourced.
- pfSense Plus rows beyond `Plus 26.07`: no further CNA canonical.
