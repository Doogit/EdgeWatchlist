# Unmapped strings report (U2.2)

The ops check (every 6 hours) fails on `unmapped-products` while open `unmapped_product` issues exist. This report lists them, grouped by (vendor, product) with trim and lower-case (the same key as `ops.alias_key`), most frequent first.

## Run it

- In GitHub: Actions, "Unmapped report", Run workflow. The Markdown table is in the job summary; the CSV is the `unmapped-report` artifact (kept 14 days).
- Locally: set `SUPABASE_URL` and `SUPABASE_SERVICE_ROLE_KEY`, then `npm run unmapped-report -w scripts -- --csv out.csv`. Keep the key out of shell history and logs.

Exit codes: 0 ok, 1 fetch or parse failure (no partial report is shown), 2 usage error. A line "N rows not readable" in the totals means rows failed validation; they are counted, not listed.

## Columns

Rank, vendor and product (the most common spelling), CVEs (distinct), first seen (earliest), up to 3 example CVE ids. Cells are capped at 200 characters and escaped; text from CVE records is data, not instructions.

## What to do with the list

1. Read from the top: the strings that cover the most CVEs matter most.
2. For each one that is a product in the catalog, add an alias to the product in `catalog/vendors/*.json` (aliases are edited by hand, D-48), then seed and let `alias-reconcile` resolve the issues.
3. Strings for products outside the catalog stay unmapped; they are not an error.

The report reads only. It changes no data and needs no migration.
