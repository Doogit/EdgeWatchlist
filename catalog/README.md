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
| `vendor.own_filers` | Which of those filers are the vendor itself (used by decision D-26) |
| `products[].name`, `slug` | Product as the filer names it |
| `products[].aliases` | `(source, vendor, product)` strings that mean this product |
| `products[].cpe` | CPE `vendor:product` pairs the filer supplied, if any |
| `products[].platforms` | Models or platforms the vendor distinguishes, if any |
| `products[].observed` | How many CVEs named it, and example version strings |
| `products[].kind` | To be set in review: `os`, `firmware`, `application`, `hardware`, `service` |

## What review needs to do (roadmap Phase 2)

- Merge products that are the same thing under two names.
- Set `kind`, and write a `version_hint` for products a small organisation is likely to run: where the version is shown in the product, and an example.
- Confirm `own_filers`.
- Drop products that are out of scope (desktop software, cloud services with no version to match).
