# cisco-ios-xe-trimmed.json provenance

- 20 Cisco IOS XE Software CVEs for `test/safe-versions-diff.test.ts`, so both the long per-release lists (up to 450 exact rules in one entry) and the unparsed and unspecified shapes are in.
- Source: the public published Cisco `vendor-part` files (`cisco.p1` to `cisco.p8`) and the catalog, from the public index at seq 276, generated 2026-12-16T13:00:12Z (the JSON's top-level `source` field says the same). The content-addressed file names (the hashes in `cisco.p<N>.<hash>.json`) were not recorded; the index at seq 276 lists them. Parsed as data only.
- Trim rule: keep each CVE's entries whose `product` is `cisco-ios-xe-software`; sort those CVEs by id (118 in all); with `step = 118 / 20 = 5.9`, take CVE number `floor(i * step)` (0-based) for `i` = 0 to 19.
- Fields kept: `source` (a string), `product` (catalog slug, vendor slug, `version_pattern`), `trains` (the catalog's train names; here only `"*"`), and per CVE its id and, per entry for this product, the published `default_status`, `platforms` and `rules` verbatim. The test builds each `NormalizedEntry` as the worker's `toNormalized` does (vendor "Cisco").
- Not kept: the database's `known_trains` and `unmapped_count`. The test drops the catalog's `"*"` row from `knownTrains`, as the worker does, and passes an arbitrary `unmappedCount` of 9 or 0.
- The kept rules are all `affected` and the entries have no `platforms`; the status mix in the differential comes from the generated tables.
- Only `test/safe-versions-diff.test.ts` reads it.
