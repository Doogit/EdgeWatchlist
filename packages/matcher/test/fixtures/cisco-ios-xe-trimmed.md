# cisco-ios-xe-trimmed.json provenance

- 20 Cisco IOS XE Software CVEs for `test/safe-versions-diff.test.ts`: every 5.9th `cisco-ios-xe-software` CVE by id (118 in all), so both the long per-release lists (up to 450 exact rules in one entry) and the unparsed and unspecified shapes are in.
- Source: the public published Cisco `vendor-part` files and catalog, index seq 276, generated 2026-12-16T13:00:12Z. Parsed as data only.
- Fields kept: `product` (catalog slug, vendor slug, `version_pattern`), `trains` (catalog trains), and per CVE its id and, per entry for this product, the published `default_status`, `platforms` and `rules` verbatim. The test builds each `NormalizedEntry` as the worker's `toNormalized` does (vendor "Cisco").
- Only `test/safe-versions-diff.test.ts` reads it.
