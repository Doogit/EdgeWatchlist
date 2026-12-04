# Labelled set

`labelled-set.json` is the independent oracle for the matcher (D-45): a hand-labelled sample of CVE and version pairs whose expected verdict comes from the vendor's own advisory. `scripts/check-labels.ts` checks the format.

## Rules

- Labels come from vendor advisories only. Every label carries the advisory URL and a quote copied from it.
- Quotes are copied as the page shows them, except that line breaks and table cell boundaries are written as a single space and `...` marks skipped text (for example, rows between a table header and the labelled row). A quote may start or end mid-sentence without `...`; only cuts inside the quote are marked.
- The labeller never runs or reads the matcher, its fixtures or its results.
- Sampling is described in `SAMPLING.md`; `seed` makes the draw repeatable.

## Format

```json
{
  "schema_version": "1.0",
  "seed": 42,
  "sampling": "See docs/labels/SAMPLING.md",
  "labels": [
    {
      "cve_id": "CVE-2024-21762",
      "vendor": "fortinet",
      "product": "fortinet-fortios",
      "version": "7.4.2",
      "expected": "affected",
      "advisory_url": "https://...",
      "quote": "text copied from the advisory",
      "version_range": "7.4.0 through 7.4.2",
      "labelled_on": "2026-12-04"
    }
  ]
}
```

## Fields

| Field | Meaning |
|---|---|
| `schema_version` | Must be `"1.0"`. |
| `seed` | Integer used for the sample draw. |
| `sampling` | One line pointing to `docs/labels/SAMPLING.md`. |
| `cve_id` | `CVE-YYYY-NNNN` with four or more digits at the end. |
| `vendor` | A vendor slug from `catalog/vendors/*.json`. |
| `product` | A product slug listed under that vendor. |
| `version` | The version asked about; non-empty. |
| `expected` | `affected` or `not_affected` only. |
| `advisory_url` | `https://` URL of the vendor advisory. |
| `quote` | Non-empty text copied from the advisory that supports the label. |
| `version_range` | The affected range as the advisory states it. |
| `labelled_on` | `YYYY-MM-DD`. |

Each `(cve_id, product, version)` appears once. The file covers 30 to 40 distinct `cve_id` values and has at least one label.
