# Per-CVE page fixtures (U6.9)

Publisher output, generated once and committed. No test regenerates or compares them.

- `hostile-fortinet-vendor.json`: the fortinet vendor file the publisher writes for `supabase/functions/ingest-cves/fixtures/synthetic-hostile-CVE-2026-99999.json`, with the real `catalog/vendors/fortinet.json`. Made at commit `30a1c3cc` by running the steps of the U3.7 test in `scripts/test/publish-schemas.test.ts` (`makeWorld`, `w.ingest`, `queueVendor`, `makePublishHandlers`, `w.drain`, from `supabase/functions/worker/fixtures/publish-fake.ts`; in memory, no database) and writing the `v1/vendors/fortinet.*.json` upload as is.
- `withdrawn-CVE-2026-20191.json`: one CVE object from the cisco vendor-part file the publisher writes after `cisco-CVE-2026-20191.json` and then `synthetic-rejected-CVE-2026-20191.json` are ingested (the same harness, real `catalog/vendors/cisco.json`), at commit `30a1c3cc`.

The other page data is built at test time from real records in `packages/matcher/fixtures/pilot-cves.json` and `u2-16-cves.json` through the matcher's `normalizeEntry` (`../../cve-helpers.ts`).
