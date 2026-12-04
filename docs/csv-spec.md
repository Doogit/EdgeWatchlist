# Inventory CSV spec

Status: Draft for the owner's review (K-CSV)
Date: 2026-12-04
Spec version: 1.0
Follows: D-55 (columns and rules), D-38 (local-first), D-47 (versioning), D-66 (agent mode), D-35 (history needs a device key), D-34 (tags feed priority), D-48 (catalog aliases), D-56 (state files per client), CLAUDE.md rules 2 and 3.

Items marked "Proposed, the owner to confirm" are not fixed by any decision. Everything else traces to the decision named beside it.

## 1. Privacy

The CSV never leaves the user's machine (D-38, rule 3). The CLI reads it locally. It does not upload it, and it has no telemetry. In agent mode, client and device names are hidden behind stable local aliases by default (D-66). This is "name hiding", not privacy: vendors, products and versions still reach the user's AI assistant. In agent mode, row errors and warnings use the same aliases for client and device names. Also in agent mode, no message prints fetched free text (D-66): messages that would carry catalog text carry a fixed code instead (section 9). The last two sentences (aliases in error messages, fixed codes) are Proposed, the owner to confirm; the rest of this paragraph restates D-38 and D-66.

## 2. Columns (D-55)

| Column | Required | Meaning |
|---|---|---|
| `client` | yes | Client name. Groups devices. |
| `device` | yes | A name or serial. Unique within a client. Local history follows the device by this key (D-35). |
| `vendor` | yes | Vendor as the user writes it. |
| `product` | yes | Product as the user writes it. |
| `version` | yes | Firmware or software version, as text. |
| `model` | no | Hardware model. Informational only. |
| `internet_facing` | no | `yes`, `no`, `true`, `false`, `1` or `0`, in any letter case. Leaving it blank ranks the device as internet-facing (section 5). |
| `criticality` | no | `1`, `2` or `3`. See section 6. |

## 3. File format

- Encoding is UTF-8. A leading BOM is allowed and removed. Any other encoding, or invalid UTF-8, is a file error. D-55 says encoding is checked; making a failure a file error is Proposed, the owner to confirm.
- Line endings are CRLF (D-55) or LF (from the work order for this spec, not fixed by a decision; Proposed, the owner to confirm). A lone CR line ending (old Mac files) is not accepted: it is a file error, also inside a quoted field. Proposed, the owner to confirm.
- Header names are case-insensitive (D-55). Leading and trailing spaces around a header name are ignored. Proposed, the owner to confirm.
- Unknown columns are ignored (D-55).
- Column order does not matter.
- Blank optional cells are unset (D-55). A blank required cell is a row error.
- A header row is required. The CLI does not guess columns from position. Proposed, the owner to confirm.
- An empty file, or a file with a header and no rows, is an error, not a clean result. A silent "all clear" on no data would hide a mistake (rule 2). Proposed, the owner to confirm.
- Duplicate header names are a file error only when the name is one of the eight known columns (after lower-casing and trimming). Which column wins would be a guess. Duplicate unknown headers and blank header cells are ignored, like any unknown column, so Excel exports with empty trailing columns still work. Proposed, the owner to confirm.
- Quoting follows RFC 4180: fields may be wrapped in double quotes, a double quote inside is written as two, and a quoted field may hold commas and line breaks. An unterminated quote is a file error naming the line it began on. Proposed, the owner to confirm.
- Whitespace (spaces and tabs) outside the quotes of a field is ignored, so `a, "b"` is accepted. After unquoting, every value is trimmed of leading and trailing spaces and tabs, including spaces that were inside the quotes (`" FW-01 "` becomes `FW-01`). Proposed, the owner to confirm.
- A line that is empty, or holds only commas and spaces, is not a row. It is ignored, it still counts for line numbers, and it is not counted toward the row limit. This covers a trailing blank line and the empty rows Excel adds. The same applies before the header: the header is the first line that is not blank (after any BOM), and header messages give its real line number. Proposed, the owner to confirm.

## 4. Limits

Lengths, row count and encoding are checked (D-55). The numbers below are Proposed, the owner to confirm. Lengths count Unicode code points. "MB" means 10,000,000 bytes. Rows are data rows after the header, not counting ignored blank lines.

| Limit | Value | Reason |
|---|---|---|
| Max file size | 10 MB | Bounds memory. A normal row is under 200 bytes, so 10 MB holds at least 50,000 rows, well above the row limit. |
| Max rows | 20,000 | An MSP fleet is thousands of devices. A larger file is likely the wrong file. |
| `client`, `device` | 200 characters | Long enough for any name or serial. |
| `vendor`, `product` | 200 characters | Catalog product names are well under this (the longest are about 60 characters). |
| `model` | 200 characters | Informational only, so it gets the same bound as the other names. |
| `version` | 100 characters | Real version strings are short. Longer is likely pasted text. |
| `criticality` | 20 characters | Holds the fixed values only. |

A file over the file-size or row limit is a file error. The CLI stops and says so. It produces no results for any part of the file. A cell over its limit is a row error.

## 5. Row handling

Problems come in four levels, defined here and used in section 9:

- **File error.** The file cannot be read as an inventory. The run stops with a non-zero exit code and no results.
- **Row error.** One row cannot be used. The row is `unverified` with a reason. It is listed in the output and the run continues. The exit code is not changed by row errors alone.
- **Warning.** The row is usable but a value was odd. It is listed in the output. The row keeps its verdict.
- **Out-of-scope report.** The row's product is one the catalog says is out of scope. It is listed in the output as out of scope, with no verdict, and is not counted as "not affected". The run continues.

Whether row errors should change the exit code is not fixed by a decision. Proposed, the owner to confirm: they do not, because the output already marks those rows `unverified`.

- Every row error and warning names the line and is reported. Blank lines (section 3) are not rows. No row is skipped silently (D-55, rule 2).
- A row that fails becomes `unverified` with a reason. It is not dropped and never defaults to "not affected" (rule 2).
- Duplicate (`client`, `device`) rows: the first row is used and every later one is a row error naming both lines. The later rows are `unverified`. Two versions for one device is a conflict the CLI will not pick between. Proposed, the owner to confirm.
- `client` and `device` are compared case-insensitively after trimming. `Acme` and `ACME` are one client, and `FW-01` and `fw-01` are one device. The first spelling is kept for display. Whenever two spellings are merged, the CLI gives a warning naming both lines and both spellings, so the merge is never silent. Reason: a case-only difference is more likely a typo than a second device, and state files are named from a slug of the client name with a collision check (D-56). Proposed, the owner to confirm.
- `vendor` and `product` resolve through the catalog (ARCHITECTURE, D-48), case-insensitively, after trimming. Accepted vendor keys: the vendor `slug`, `name` and `vendor_strings`. Accepted product keys: the product `slug`, `name`, and the `product` side of an alias. So `fortinet,fortios` and `Fortinet,FortiOS` both resolve. The product must belong to the resolved vendor. An alias's `product` string is accepted only when the vendor cell resolves to that alias's vendor by any vendor key (so `fortinet` with an alias product of Fortinet resolves); the alias pair is matched as a pair on the resolved vendor, not on the raw vendor string (D-48). Proposed, the owner to confirm.
- If the strings do not resolve, the row is `unverified` with the reason "vendor/product not in catalog". If they match more than one product (for example a vendor string shared by two vendors), the row is `unverified` with the reason "ambiguous vendor/product". The CLI never picks the first match (rule 2). Proposed, the owner to confirm. D-48's link to the GitHub issue template for a missing product is shown by the CLI's output, not set by this spec; the link carries no values from the file (rule 3).
- If the pair matches a catalog alias marked out of scope (for example Cisco Webex), the row is an out-of-scope report. It is not `unverified` and not "not affected". Proposed, the owner to confirm.
- `version` is kept as text and never coerced to a number. `7.0` and `7.00` stay distinct strings, and `10.10` is not `10.1`. Parsing happens in the matcher, which reports `unverified` for a string it cannot compare.
- `model` is optional and informational. It never changes a verdict.
- `internet_facing` and `criticality` feed prioritisation only, never the verdict (D-34). An unset value means unknown, not "no". D-34 (c): a device with no `internet_facing` tag is treated as internet-facing, and `priority_reasons` says so (`internet_facing_assumed`). So a blank cell can raise priority. Fill it in with `no` for gear that is not exposed.
- An invalid `internet_facing` or `criticality` value is a warning, not a row error, and the verdict stands. What the priority code does with it (`packages/display/src/priority.ts`): an invalid `criticality` ranks the whole device as untagged (internet-facing assumed, no criticality) and adds the reason `device_tag_invalid`. A non-boolean `internet_facing` also ranks the device as untagged, but the code adds no `device_tag_invalid` reason for it. That gap is flagged for U4.5 and U4.18: the CLI should pass the raw invalid value to the priority code (not turn it into unset first), and the code should emit `device_tag_invalid` for both tags. Proposed, the owner to confirm.

## 6. Criticality values

Proposed, the owner to confirm: `1`, `2` or `3`, where 3 is high. This matches the merged priority code (`packages/display`, `criticality?: 1 | 2 | 3`) and ARCHITECTURE. The words `low`, `medium` and `high` (case-insensitive) are accepted as aliases for 1, 2 and 3. Blank is unset. Any other value is a warning (section 5).

## 7. CSV output

CLI CSV output prefixes any cell that starts with `=`, `+`, `-`, `@`, tab or carriage return with a single quote, so a hostile CVE title cannot become a spreadsheet formula (D-55, ARCHITECTURE). JSON output holds plain strings. The prefix character is Proposed, the owner to confirm.

## 8. Spec version

The spec has a version, `1.0`. It is in this file's header and in the CLI's `--help`. The CSV file itself carries no version field. Proposed, the owner to confirm.

Changes follow D-47: within 1.x, only optional columns may be added. Required columns, column meanings and allowed values do not change. Anything else is 2.0. The CLI ignores unknown columns, so a 1.x file works with an older CLI. Proposed, the owner to confirm.

## 9. Error cases

Messages name the line. The header is the first non-blank line, usually line 1, and header messages use its real line number (`Line H1` below stands for that number). A quoted multi-line field counts from the line where the record starts. In agent mode, client and device names in messages are replaced by their aliases (section 1), and no message prints fetched free text: the out-of-scope row below shows only the fixed code `out_of_scope`, with no catalog reason. Wording is Proposed, the owner to confirm. In the messages, `N` and `M` are line numbers, `C` is a cell count, `H` is the header's cell count and `B` is a byte offset.

| Case | Level | Message |
|---|---|---|
| Not valid UTF-8 | file | `Not valid UTF-8 (first bad byte at offset B). Save the file as UTF-8.` |
| Lone CR line endings | file | `Line endings must be CRLF or LF. Save the file with standard line endings.` |
| Empty file | file | `File is empty. Expected a header row.` |
| Header only | file | `No data rows after the header.` |
| Over file size | file | `File is larger than 10 MB. Split it by client.` |
| Over row limit | file | `More than 20000 rows. Split the file.` |
| Missing required column | file | `Line H1: missing required column "device".` |
| Duplicate known header | file | `Line H1: column "vendor" appears twice.` |
| Unterminated quote | file | `Line N: quoted field is never closed.` |
| Wrong cell count | row | `Line N: expected H cells (the header has H), found C.` |
| Blank required cell | row | `Line N: "version" is required and is blank.` |
| Cell too long | row | `Line N: "version" is longer than 100 characters.` |
| Duplicate device | row | `Line N: device "fw-01" for client "Acme" already on line M. This row is unverified.` |
| Unknown vendor or product | row | `Line N: vendor/product "Foo / Bar" is not in the catalog. Unverified.` |
| Ambiguous vendor or product | row | `Line N: vendor/product "Foo / Bar" matches more than one catalog product. Unverified.` |
| Out-of-scope product | report | `Line N: vendor/product "Cisco / Webex" is out of scope: <catalog reason>.` In agent mode: `Line N: out_of_scope.` |
| Client or device spelling merged | warning | `Line N: client "ACME" is treated as "Acme" from line M.` (for a device, the duplicate-device row error above is given instead, so one row gets one message) |
| Bad `internet_facing` | warning | `Line N: "internet_facing" must be yes, no, true, false, 1 or 0, not "maybe". The device ranks as untagged.` |
| Bad `criticality` | warning | `Line N: "criticality" must be 1, 2, 3, low, medium or high, not "urgent". The device ranks as untagged.` |

Levels are defined in section 5. File errors stop the run with a non-zero exit code and no results. Row errors are listed in the output, and each such row is `unverified` with its reason. Warnings are listed too, and the row keeps its verdict. Out-of-scope rows are listed as out of scope. The run continues for the other rows.

## 10. Example

```csv
client,device,vendor,product,version,model,internet_facing,criticality
Acme Ltd,fw-edge-01,Fortinet,FortiOS,7.2.5,60F,yes,3
Acme Ltd,vpn-gw,SonicWall,SonicOS,7.0.1-5035,NSa 2700,TRUE,high
Beta Dental,sw-core,Cisco,Cisco NX-OS Software,10.3(4a),,no,
Beta Dental,mystery-box,Acme Gizmos,Widget OS,1.0,,,
```

The last row is deliberate. The vendor and product are not in the catalog, so the row is `unverified` with a reason.
