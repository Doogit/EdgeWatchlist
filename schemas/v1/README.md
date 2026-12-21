# JSON Schemas, data contract 1.x

JSON Schemas for every published file under `v1/` and for the CLI's JSON output (ARCHITECTURE section 4, D-47).

| Kind | File it describes |
|---|---|
| `index` | `v1/index.json` |
| `catalog` | `v1/catalog.<sha>.json` |
| `vendor` | `v1/vendors/<vendor>.<sha>.json` |
| `vendor-part` | `v1/vendor-parts/<vendor>.p<n>.<sha>.json`: one part of a vendor published as a part set (D-53) |
| `signals` | `v1/signals.<sha>.json` |
| `safe-versions` | `v1/safe-versions.<sha>.json` (rows as `buildSafeVersionTable` returns them) |
| `texts` | `v1/texts.<sha>.json`: site-only per-CVE CNA description, solutions, workarounds and configurations (D-53, U6.11) |
| `cli-output` | the CLI's per-client JSON output |

## Layout

- `<kind>.1.<minor>.schema.json`: one schema per kind and 1.x minor version. A released schema is frozen: never edit it; add `<kind>.1.<minor+1>.schema.json` instead. The highest minor is the newest.
- `fixtures/<kind>.1.<minor>[.<label>].json`: samples. They are frozen too.
- `released.txt`: the kinds that are frozen. A kind is added in the PR of its first real publish; until then its 1.0 files may still be corrected (nothing has consumed them). The U3.7 release lists every data kind (`index`, `vendor`, `catalog`, `signals`, `safe-versions`). Freezing a kind freezes all its minors, so `catalog.1.1.schema.json` and its hand-written sample are frozen too, although the publisher emitted catalog 1.0 until U3.11 (1.1 from U3.11): a correction U3.10 or U3.11 needs is a new `catalog.1.2`. Because check-schemas validates every sample against every 1.x schema of its kind, 1.1's constraints now bind all of catalog 1.x: a 1.2 can only add, not loosen or remove a requirement.

Check: `npm run check-schemas -w scripts` (CI runs it in the Node job). It needs a schema for every sample and a sample for every schema, and validates every sample against every 1.x schema of its kind. Against older schemas that proves new output still fits every frozen 1.x schema; against newer ones it proves frozen samples still fit the newest. The tests in `scripts/test/schemas.test.ts` also rebuild the samples from the live catalog and matcher and validate that fresh output against every 1.x schema. They do not compare it with the committed files, so a catalog or normaliser change never needs a frozen sample regenerated. Data-file samples carry no `generated_at`, so their hash changes only when their content does (a publisher should do the same).

## Dialect

JSON Schema draft-07. Ajv supports it with its default class, and so do most other validators in other languages, which matters because the schemas are for reuse (D-47). Nothing here needs a 2019-09 or 2020-12 keyword.

## Contract choices

Within 1.x only fields are added (D-47). So every 1.x schema:

- allows unknown properties at every object level (no `additionalProperties: false`): consumers ignore fields they do not know;
- accepts any `schema_version` matching `1.<minor>`, so later 1.x output validates against earlier schemas;
- keeps enums **open** (any string). A rule's `kind` and `status`, an entry's `default_status`, a CVE's `state`, a row's `status`, `verdict`, `priority` and `change` are all `string`. Within 1.x a new value may appear, and an older schema must still accept that output. The schema does not decide what an unknown value means: the consumer does. Outside the verdict path it is ignored; in the verdict path (rule kind, status, comparison or vendor profile id) the CLI makes the entry `unverified` (ARCHITECTURE 4.1). The values known at 1.0 are listed in ARCHITECTURE section 4 and in `packages/matcher/src/types.ts` and `safe-versions.ts`;
- keeps types and required fields **closed**: a wrong type or a missing required field fails.

Fields are optional where ARCHITECTURE says they may be absent (`cvss_cna`, `cvss_adp`, the single CVSS set, `kev`, `epss`, `ssvc` and each SSVC field, `version_hint`, `withdrawn_at`, and client and device names in CLI output, which agent mode hides, D-66), and where the contract is silent. A KEV entry's `ransomware` is `true` for CISA's "Known", `false` for "Unknown", and `null` when the value was not given or could not be read. `cvss_cna` and `cvss_adp`, when present, must hold `score`, `version` and `vector` (D-54); vendor 1.1 marks CVSS that cannot be held that way with `cvss_cna_invalid` / `cvss_adp_invalid` (below).

Catalog 1.1 (U3.9) adds optional end-of-life fields (D-67, D-69): a product's `trains` rows (`train`, `eol_date`, `status`, `source_url`, `as_of`; all five keys required in a row, `eol_date` and `source_url` may be null, `status` is an open enum) and `upgrade_url`, and a vendor's `hosts` and `hardware_eol_url`. When absent or null (all four accept null) they mean "not recorded", and an empty `trains` or `hosts` array means the same; a train with no row is unknown, never supported. Values are checked by the catalog lint, not the schema: a row other than the product-level `"*"` row always carries an https `source_url`, `eol_date` and `as_of` are `YYYY-MM-DD`, and the `"*"` row has status `unknown`. The publisher emitted catalog 1.0 until U3.11, and emits 1.1 from U3.11, with all four keys always present (null when not recorded). The lifecycle rows in `fixtures/catalog.1.1.json` are written by hand and show the shape only, not checked statements; the checked rows are in `catalog/vendors/*.json` (from U3.10).

Safe-versions 1.1 (U3.11) adds an optional `eol` per row: `{ status, eol_date, source_url, as_of }`, all four keys required when present, `eol_date` and `source_url` may be null, `status` is an open enum. It is copied from the product's catalog lifecycle row for that train, or from the product's `"*"` row, which applies to every train; with neither the key is absent, and a reader shows a missing `eol` as unknown, never supported. `eol` is display only: it never changes a row's `status`, `lowest_clear` or counts (D-67). The `eol` objects in `fixtures/safe-versions.1.1.json` are written by hand and show the shape only.

Vendor 1.1 adds an optional boolean `cvss_cna_invalid` and `cvss_adp_invalid` per CVE. The publisher writes `true` when that container has CVSS of the picked version but none that the `cvss` object can hold (no 0 to 10 score, or an empty vector); the matching `cvss_cna` or `cvss_adp` is then absent. Otherwise the key is absent. A consumer reads a present flag other than `false` as invalid CVSS for that CVE (the CLI's level is "unknown (signals invalid)"), never as no CVSS. The publisher emits vendor 1.1 from this change. The flag in `fixtures/vendor.1.1.json` is written by hand on a real record and shows the shape only.

CLI output 1.1 (U4.14, D-69) adds two optional fields to each item in `rows`, both a string or null: `condition`, a neutral line from the CVSS vector (`CVSS vector not available` when no vector can be read; null only when `cve` is null or on the row for a CVE that left the list, verdict `withdrawn`, `not_affected` or `not_listed`), and `upgrade_url`, an https link to the vendor's upgrade tool from the catalog product's `upgrade_url` (null when the catalog has none, when its value is not a plain https link, and where `condition` is null). 1.0 output still validates against 1.1, and 1.1 output against 1.0. The CLI emits 1.1 from the change that writes the fields; that change's test validates the CLI's real output against 1.1, so there is no hand-written 1.1 sample. `cli-output` is not in `released.txt` yet: the first CLI release adds it, which freezes 1.0 and 1.1.

Vendor-part 1.0 (U3.12, D-53) is a separate kind, so `vendor.1.0` and `vendor.1.1` are unchanged. Its body is the vendor 1.1 body (including the optional `cvss_cna_invalid` / `cvss_adp_invalid`) plus a required `part: { n, of }` (`n` an integer from 1, `of` an integer from 2), in the key order `schema_version`, `vendor`, `coverage`, `part`, `cves`, `unmapped_products`. A vendor is published as one vendor file or as one complete set of parts, never both; each CVE is in exactly one part. A consumer uses a vendor's parts only when every part of the set is listed, fetched and hash-checked; otherwise that vendor's devices are `unverified`.

Index 1.1 (U3.12) adds three optional fields to a `files` entry, written only on a `vendor-part` entry: `vendor` (the slug), `part` (this part's number) and `parts` (the size of the set). Index 1.0 already accepts a 1.1 index, because the kind is an open enum and unknown keys are allowed. `vendor-part` was added to `released.txt` after its first real part publish (Cisco, 2026-12-16), so `vendor-part.1.0` is frozen. `index` is released, so `index.1.1` is frozen from its merge.

Texts 1.0 (U6.11, D-53) is the site-only per-CVE text file (`v1/texts.<sha>.json`, listed in `index.json` as kind `texts`; fetched by the browser page, never by the CLI). Its `cves` array is sorted by numeric CVE ID with no `generated_at`. Each entry requires `id`, `description` (`string | null`, max 10,000 chars), `solutions`, `workarounds`, `configurations` (each an array of up to 10 strings, max 4,096 chars per item), and `truncated` (`boolean`), plus optional `truncated_fields` (array of unique strings, `minItems: 1`, open enum — no closed `enum` and no `maxItems`, D-47; present iff `truncated === true`, listing truncated fields in canonical order from the known 1.0 names `"description"`, `"solutions"`, `"workarounds"`, `"configurations"`). `solutions`, `workarounds` or `configurations` is also listed in `truncated_fields` when non-blank items were left out because their `lang` is not English (English is `en`, `en-*`, `en_*` in any case, or a missing, null or blank `lang`). `texts` was added to `released.txt` after its first real hosted publish (2026-12-21), so `texts.1.0` is frozen.

## Samples

`npx tsx scripts/schema-samples.ts --write` writes the ones that do not exist yet; it is deterministic. It never overwrites a released sample (they are frozen); `--force` is for a sample not yet released. CI runs `check-schemas --base <sha>`, which fails if a schema or sample of a kind listed in `released.txt` was modified or deleted, or if a released kind was removed from `released.txt` (a kind stays released once listed). Where a builder exists the samples are its real output over real data:

- `vendor`: ingest's `parseRecord` over real CVE records, with `cvss_cna`/`cvss_adp` from the display package. Two samples, because no record in the corpus has CVSS in both the CNA and the ADP container: Fortinet carries it in the CNA, SonicWall only in CISA-ADP.
- `vendor-part`: the Fortinet vendor sample split into 2 parts by `1 + (CVE number % 2)`, part 1 (both of its CVEs have that key, so part 2 is empty), with the same hand-written `cvss_cna_invalid` as `fixtures/vendor.1.1.json` to show the 1.1 body. `index.1.1.json` lists both parts in place of the Fortinet vendor file.
- `safe-versions`: the matcher's `buildSafeVersionTable` over the pilot fixtures and catalog patterns.
- `catalog`: cut down from `catalog/vendors/*.json`.
- `texts`: ingest's `extractCnaTexts` over the vendor samples' real corpus CVE records, sorted by numeric CVE ID.
- `cli-output`: the matcher's `evaluate()` and the display package's priority over one device of the CLI's example CSV.

`index` and `signals` samples are built by `scripts/schema-samples.ts` from ARCHITECTURE 4.1 and D-54: the signals values come from the real corpus (KEV, EPSS, CISA-ADP SSVC); the index lists the real hashes and sizes of the other samples.
