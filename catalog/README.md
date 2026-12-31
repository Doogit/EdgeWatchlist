# Catalog

Vendors and products, with the names CVE filers actually use for them. Released under CC0-1.0 (`LICENSE` in this folder): use it for anything.

This is a **seed**, generated from real CVE records (July, October and November 2026) by `docs/research/scripts/make_fixtures.py`. Nothing in it has been reviewed by a person yet: every product has `"reviewed": false`.

## File format

One file per vendor in `vendors/`.

| Field | Meaning |
|---|---|
| `vendor.slug`, `vendor.name` | Our identifier and display name |
| `vendor.profile` | The matcher profile to use (`packages/matcher/src/profiles.ts`) |
| `vendor.vendor_strings` | Vendor names seen in CVE records |
| `vendor.filed_by` | Who filed the records we saw, most frequent first |
| `vendor.own_filers` | Which of those filers are the vendor itself, as seen in the records (for display) |
| `vendor.own_filer_org_ids` | Required, may be empty: the CVE `assignerOrgId` values that are the vendor itself, as lowercase UUIDs with no duplicates. Decision D-26 will use these |
| `products[].name`, `slug` | Product as the filer names it. A slug is unique across all vendors and is never reused or moved to another vendor, even after the product is retired (retired rows keep it) |
| `products[].aliases` | `(source, vendor, product)` strings that mean this product |
| `products[].cpe` | CPE `vendor:product` pairs the filer supplied, if any |
| `products[].platforms` | Models or platforms the vendor distinguishes, if any |
| `products[].observed` | How many CVEs named it, and example version strings |
| `products[].kind` | To be set in review: `os`, `firmware`, `application`, `hardware`, `service` |
| `products[].version_hint` | Optional: where the version is shown in the product, and an example. A non-empty string of at most 200 characters, or null. Absent is seeded as null |
| `products[].version_pattern` | Optional: the shape a version string must have, as a JavaScript regular expression source. A non-empty string of at most 200 characters that compiles and starts with `^` and ends with `$`, or null. Absent is seeded as null, so removing it clears it. A version that fails the pattern, or is over 64 characters, is `unverified` (D-22). The matcher refuses a pattern that quantifies a group holding a quantifier or a `\|` with anything but `?`, and one that allows over 10,000 backtracking choices (each unbounded quantifier counts 65, so three in a row are too many); a refused pattern makes every version of the product `unverified`, and the catalog lint fails it |
| `vendor.hosts` | The vendor's own web hosts. Every `source_url`, `upgrade_url` and `hardware_eol_url` in the file must be https with a hostname exactly equal to one of them (D-67) |
| `vendor.hardware_eol_url` | Optional: the vendor's hardware end-of-life page, on a listed host, or null |
| `products[].trains` | End-of-life rows `{train, eol_date, status, source_url, as_of}` (D-67, D-69; `docs/ARCHITECTURE.md` 3.1). Each `train` is the matcher's train key for the product's versions. A row other than `"*"` has an https `source_url` on a listed host; the product-level `"*"` row stands alone with status `unknown` and null `eol_date` and `source_url`. `status` is `supported`, `end_of_life` or `unknown`. Dates are `YYYY-MM-DD`. A train with no row is unknown, never supported. The catalog lint checks these rules |
| `products[].upgrade_url` | Optional: the vendor's upgrade guide for the product, on a listed host, or null |
| `out_of_scope` | Optional top-level array, beside `vendor` and `products`: known strings that mean no product we track. Each entry is `{source, vendor, product, reason}`; `source` takes the same values as product aliases and `reason` is a required non-empty string. An entry must not repeat a product alias or another entry, in this file or any other (same comparison as aliases: case and extra spaces ignored). Seeded as an alias with no product and that reason, so CVEs naming the string are not reported as unmapped. Removing an entry removes its alias on the next seed (D-13) |
| `kev_attributions` | Optional top-level array (D-13 and D-47, 2026-12-14): KEV records whose CNA vendor names no catalog vendor, put on products of this file by hand. Each row is `{cve_id, assigner_org_id, cna_vendor, cna_product, products, basis, reviewed}`: pinned to the record's assigner org id (a lowercase UUID) and its exact CNA vendor and product strings; `products` names products of this file; `basis` is a non-empty string; `reviewed` is a `YYYY-MM-DD` date. A CVE has at most one row across all files, and `cna_product` must not be an alias product string of this vendor. Ingest uses a row only while the record is on KEV, the pins still match and every rule from the entry is `unspecified` or `unparsed`, so an attributed entry is always `unverified`; otherwise the row is inert and an `unmapped_product` issue says so. Stored by migration `0024` |
| `unverified_overrides` | Optional top-level array (U2.16, D-47 and D-48, 2026-12-16): CVEs whose CNA data leaves out versions the vendor's advisory calls affected. Each row is `{cve_id, products, reason, evidence, reviewed}`: `products` names active products of this file, each once; `reason` and `evidence` are non-empty strings (the evidence says what the description, NVD and the data each give); `reviewed` is a `YYYY-MM-DD` date. From `reviewed` 2026-12-22, `evidence` must hold a double-quoted phrase (straight quotes, 3 or more non-space characters) copied from the CVE description; the lint checks the form only. A CVE has at most one row across all files. Ingest adds one unreadable rule to the CNA entries of the listed products, and gives each listed product with no CNA entry on that CVE one entry holding only that rule (when the record has a CNA entry of this vendor; `default_status` `unknown`, no CNA product string), so every `not_affected` and `not_listed` verdict for them is `unverified`, an `affected` one stands, and no safe version is given for any train of those products, including trains the record never names. Hand-edited and reviewed like aliases; a database before migration `0026` refuses a seed with this key |
| `multi_product_aliases` | Optional top-level array (D-13, D-47, D-48, 2026-12-21): maps one CNA product string that names several catalog products of this vendor to each of them. Each row is `{cna_vendor, cna_product, products, evidence, reviewed}`: `cna_vendor` is in `vendor.vendor_strings` and matches the vendor slug or the vendor spelling of an existing CNA alias (including `out_of_scope`). Ingest classifies the vendor first, then matches the product within that vendor. The string `cna_product` does not collide with any plain or `out_of_scope` alias of this vendor, `products` lists at least two distinct active slugs of this file, `evidence` is non-empty, and `reviewed` is a `YYYY-MM-DD` date. Ingest stores one copy per listed product only while every CNA rule on the entry is `unspecified`, `unparsed`, or an `exact` value that both exceeds 64 characters and returns `true` from `unreadExact`, and not all rules are `unaffected`; otherwise the row is inert and opens a single `unmapped_product` issue. Not published as an alias (CSV never resolves through it). Stored by migration `0033` |

## What review needs to do (roadmap Phase 2)

- Merge products that are the same thing under two names.
- Set `kind`, and write a `version_hint` for products a small organisation is likely to run: where the version is shown in the product, and an example.
- Confirm `own_filers`.
- Move products that are out of scope (desktop software, endpoint agents, cloud services with no version to match) out of `products`, and add each of their alias strings to `out_of_scope` with a reason. Do not just delete them: their strings would come back as unmapped products. The seed retires the removed product (its row is kept) and maps its CVE entries to no product.
