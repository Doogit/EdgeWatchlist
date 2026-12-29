# Inventory CSV spec

Status: Draft for the owner's sign-off (K-CSV). The owner's answers of 2026-12-05 are applied.
Date: 2026-12-04, updated 2026-12-05
Spec version: 1.0
Follows: D-55 (columns and rules), D-38 (local-first), D-47 (versioning), D-66 (agent mode), D-35 (history needs a device key), D-34 (tags feed priority), D-48 (catalog aliases), D-56 (state files per client), D-22 (never drop silently).

Items marked "Proposed, the owner to confirm" are not fixed by any decision. Everything else traces to the decision named beside it.

## 0. What cannot change in 1.x

These five points are fixed once the owner signs off. Changing any of them is a 2.0. Everything else in this spec is changeable in 1.x (message wording, CLI flag names, summary lines, limits that rise, new optional columns, new accepted values).

1. **Device key.** The key is (`client`, `device`), as D-55 says. HA members and second components get their own rows with their own device names (section 2).
2. **Criticality.** `low`, `medium` and `high` are the main form. `1`, `2` and `3` are also accepted, and 3 means high (section 6).
3. **Conflicting duplicates.** Every row of a conflicting duplicate is `unverified`. A repeat that agrees on the columns that can change a verdict (in 1.0: vendor, product and version) only warns. If a later 1.x lets `model` affect a verdict, a differing `model` becomes a conflict at that point (section 5).
4. **Exit codes.** The default run exits 0 when some rows are `unverified` (it exits 1 when no row got a verdict, section 10), `--strict` gives a distinct non-zero code, and the codes in section 10 keep their meaning.
5. **Reserved names and comparison rules.** Headers starting `x_` are reserved for users. Values in unknown columns are never read into output, logs or state. Keys compare by the one rule in section 3. The `model` column may affect a verdict only in a later 1.x release, never in 1.0 (section 5).

Decisions 1 to 4 and 5 (a) to (d) are the owner's answers of 2026-12-05. Decision 3 and 5 follow the panel's recommendation. Decisions 1, 2 and 4 follow `docs/research/2026-12-05-gate-questions-research.md`.

## 1. Privacy

The CSV never leaves the user's machine (D-38). The CLI reads it locally. It does not upload it, and it has no telemetry. In agent mode, client and device names are hidden behind stable local aliases by default (D-66). This is "name hiding", not privacy: vendors, products and versions still reach the user's AI assistant.

Also in agent mode, row errors and warnings use the same aliases for client and device names. Messages that could repeat cell text (the vendor/product, `internet_facing` and `criticality` messages) print only the line number and a fixed code (section 9). No message prints fetched free text (D-66): messages that would carry catalog text carry a fixed code instead. Aliases in messages and fixed codes were accepted by the owner on 2026-12-05; the rest of this section restates D-38 and D-66.

Values in unknown columns are never read into output, logs or state files, in any mode. The CLI never stores or prints them (it still reads past them to find the row's end and to check the encoding). This is a promise within 1.x. The CLI does see where a record starts and ends, which is positional: a record that spans several lines gets a warning naming those lines (section 9), a header that spans lines is a file error, and a quoted cell with text after its closing quote is a row error, in any column. Neither repeats the cell's text.

## 2. Columns (D-55)

| Column | Required | Meaning |
|---|---|---|
| `client` | yes | Client name. Groups devices. |
| `device` | yes | A name or serial. Unique within a client. Local history follows the device by this key (D-35). |
| `vendor` | yes | Vendor as the user writes it. |
| `product` | yes | Product as the user writes it. |
| `version` | yes | Firmware or software version, as text. Format this column as Text in Excel (section 5). |
| `model` | no | Hardware model. Informational only in 1.0. |
| `internet_facing` | no | `yes`, `no`, `true`, `false`, `1` or `0`, in any letter case. **Blank means the device is ranked as internet-facing** (D-34 (c)), so a blank cell can raise priority. Write `no` for gear that is not exposed. |
| `criticality` | no | `low`, `medium` or `high` (main form), or `1`, `2` or `3` where **3 is high and 1 is low**. This is the opposite of ticket priority in many PSA tools, where P1 is most critical. See section 6. |

Headers starting with `x_` (any letter case) are reserved for the user's own columns. No later 1.x release will define a column with that prefix. Like all unknown columns, they are ignored and never read.

**Naming devices.** One device name is one row set for one product. The key is (`client`, `device`). Two products on one box, or two members of an HA pair, are separate rows with separate device names:

- HA pair: `fw-01-a` and `fw-01-b`.
- A second component on the same box: `fw-01-vpn`.
- Sites: `site1-fw-01`.

A repeated device name with a different vendor or product is a conflicting duplicate (section 5). All rows with that name are `unverified`. Rename them to fix it.

## 3. File format

- Encoding is UTF-8. A leading BOM is allowed and removed (only at the start of the first header cell; a U+FEFF anywhere else is part of the text). Any other encoding, or invalid UTF-8, is a file error. D-55 says encoding is checked; making a failure a file error is Proposed, the owner to confirm.
- The delimiter is a comma. Semicolons and tabs are not accepted. If the header line holds semicolons or tabs, the error says so (section 9).
- Line endings are CRLF (D-55) or LF (from the work order for this spec, not fixed by a decision; Proposed, the owner to confirm). A lone CR used as a line ending (old Mac files) is a file error that names the line. A lone CR inside a quoted field is kept as text, so a notes column the CLI ignores cannot fail the whole file; it gives a warning that names the line (section 9, r3 S1). The lone-CR rules were accepted by the owner on 2026-12-05.
- Header names are case-insensitive (D-55). Leading and trailing spaces around a header name are ignored. Proposed, the owner to confirm.
- Unknown columns are ignored (D-55) and their values are never read (section 1).
- Column order does not matter.
- Blank optional cells are unset (D-55). A blank required cell is a row error.
- A header row is required. The CLI does not guess columns from position. Proposed, the owner to confirm.
- An empty file, or a file with a header and no rows, is an error, not a clean result. A silent "all clear" on no data would hide a mistake (D-22). Proposed, the owner to confirm.
- Duplicate header names are a file error only when the name is one of the eight known columns (compared by the key rule below: trimmed, NFC, case folded). Which column wins would be a guess. Duplicate unknown headers and blank header cells are ignored, like any unknown column, so Excel exports with empty trailing columns still work. Proposed, the owner to confirm.
- Quoting follows RFC 4180: fields may be wrapped in double quotes, a double quote inside is written as two, and a quoted field may hold commas and line breaks. An unterminated quote is a file error naming the line it began on. Proposed, the owner to confirm.
- Whitespace (spaces, tabs and non-breaking spaces) outside the quotes of a field is ignored, so `a, "b"` is accepted. After unquoting, every value is trimmed of leading and trailing spaces, tabs and non-breaking spaces (U+00A0), including ones that were inside the quotes (`" FW-01 "` becomes `FW-01`). Proposed, the owner to confirm.
- A line that is empty, or holds only commas and whitespace (spaces, tabs and non-breaking spaces, unquoted), is not a row. It is ignored, it still counts for line numbers, and it is not counted toward the row limit. This covers a trailing blank line and the empty rows Excel adds. The same applies before the header: the header is the first line that is not blank (after any BOM), and header messages give its real line number. Proposed, the owner to confirm.
- **How keys are compared.** Header names, `client`, `device`, `vendor` and `product` are compared after trimming, after Unicode normalisation to NFC, and without regard to letter case. Case is folded with the Unicode default case folding, which does not depend on the machine's locale (so a Turkish locale does not change how `I` and `i` compare). The same rule applies in every locale and every mode. The first spelling is kept for display. In 1.0 the fold is lower case, then upper case, then lower case again, so `ß` and `ẞ` both fold to `ss`. This differs from the default case folding in one safe-side way: dotless `ı` (U+0131) also folds to `i`. It can only merge two keys, never split them, and merged rows with different versions become a conflicting duplicate (section 5).

## 4. Limits

Lengths, row count and encoding are checked (D-55). The numbers below are Proposed, the owner to confirm. Lengths count Unicode code points. "MB" means 10,000,000 bytes. Rows are data rows after the header, not counting ignored blank lines. Limits may rise in 1.x. They never fall.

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

- **File error.** The file cannot be read as an inventory. The run stops with exit code 1 (section 10) and no results.
- **Row error.** One row cannot be used. The row is `unverified` with a reason. It is listed in the output and the run continues. Row errors alone do not change the exit code, unless no row got a verdict or `--strict` is set (section 10).
- **Warning.** The row is usable but a value was odd. It is listed in the output. The row keeps its verdict.
- **Out-of-scope report.** The row's product is one the catalog says is out of scope. It is listed in the output as out of scope, with no verdict, and is not counted as "not affected". The run continues.

Rules:

- Every row error and warning names the line and is reported. Blank lines (section 3) are not rows. No row is skipped silently (D-55, D-22).
- A row that fails becomes `unverified` with a reason. It is not dropped and never defaults to "not affected" (D-22).
- **Conflicting duplicates (the owner, 2026-12-05).** Rows with the same `client` and `device` (compared by the key rule in section 3) are duplicates. Only the columns that can change a verdict decide a conflict. In 1.0 these are `vendor`, `product` and `version`. If a later 1.x lets `model` affect a verdict, a differing `model` becomes a conflict too. If all of them agree (`vendor` and `product` by key comparison, `version` as trimmed text), the rows are the same device. The first row is used, and each later one gets a warning naming both lines. If any of them differs, the rows conflict, and **every row of the device is `unverified`**, including the first. Each such row gets a row error naming the other lines. This holds when the difference is the vendor or product (two products under one name) or the version (two versions for one device). The CLI never picks one row, because picking the old version could show an affected device as "not affected" (D-22). To fix a conflict, give each row its own device name (section 2). Rows that agree on those columns but differ in `model`, `internet_facing` or `criticality` do not conflict (in 1.0). Tags are compared by parsed value, not by text (`yes` and `TRUE` agree). `model` has no parsed form, so it is compared as exact trimmed text (`60F` and `60f` differ). A differing `model`, `internet_facing` or `criticality` is dropped (treated as unset) for that device, and each later row gets a warning naming the column and both lines, saying the value was dropped; the verdict stands (panel consensus, 2026-12-05). Two non-blank values differ if they parse to different values, or if either is invalid (an invalid value differs from every valid value). **Blank against set:** a blank cell adds nothing, so it is not a difference and the set value stands. The warning is the quieter kind (`duplicate_tag_blank`): it names both lines and says one row was blank. When the later row is the blank one, the other line named is the row the set value came from. Note that a set `internet_facing=no` next to a blank lowers priority from the assumed-internet-facing default, and the warning says so. The owner's 2026-12-05 answer covered different vendor, product or version only.
- **Client spelling.** `Acme` and `ACME` are one client (key rule, section 3). Whenever two spellings are merged, the CLI gives a warning naming both lines and both spellings, so the merge is never silent. The warning is given once per new spelling, on the first line that uses it; later lines with a spelling already warned about are merged without another warning. Spellings that are equal after NFC normalisation are one spelling and give no warning. Reason: a case-only difference is more likely a typo than a second client, and state files are named from a slug of the client name with a collision check (D-56). A device that differs only in case is a duplicate under the rule above. Proposed, the owner to confirm.
- `vendor` and `product` resolve through the catalog (ARCHITECTURE, D-48), by the key rule in section 3. Accepted vendor keys: the vendor `slug`, `name`, and the `vendor` side of every alias and out-of-scope entry of that vendor. Accepted product keys: the product `slug`, `name`, and the `product` side of an alias. So `fortinet,fortios` and `Fortinet,FortiOS` both resolve. The product must belong to the resolved vendor. An alias's `product` string is accepted only when the vendor cell resolves to that alias's vendor by any vendor key (so `fortinet` with an alias product of Fortinet resolves); the alias pair is matched as a pair on the resolved vendor, not on the raw vendor string (D-48). Proposed, the owner to confirm.
- If the strings do not resolve, the row is `unverified` with the reason "vendor/product not in catalog". If they match more than one product (for example a vendor string shared by two vendors), the row is `unverified` with the reason "ambiguous vendor/product". The CLI never picks the first match (D-22). Proposed, the owner to confirm.
- **Missing-product link.** D-48's link for a missing product is shown by the CLI's output, not set by this spec. In 1.0 it is the product-not-in-catalog issue template, `https://github.com/Doogit/EdgeWatchlist/issues/new?template=product-not-in-catalog.md`, a fixed string. The link carries no values from the file (D-38) and is printed, never fetched. The run summary prints it after the unmatched pairs line, and each `vendor_product_unknown` input row in the JSON output carries it as `issue_url`. The CLI prints next to it: "This goes to a public issue. Use the vendor's product name, not your client's."
- If the pair matches a catalog alias marked out of scope (for example Cisco Webex), the row is an out-of-scope report. It is not `unverified` and not "not affected". Proposed, the owner to confirm.
- `version` is kept as text and never coerced to a number. `7.0` and `7.00` stay distinct strings, and `10.10` is not `10.1`. Parsing happens in the matcher, which reports `unverified` for a string it cannot compare. **Excel warning:** Excel turns `10.10` into `10.1` before the CLI reads the file, and the CLI cannot tell. Format the `version` column as Text before typing or pasting versions.
- `model` is optional and informational. In 1.0 it never changes a verdict. A later 1.x release may let it affect a verdict (for example where a CVE names hardware models), because that adds behaviour without changing a column or its meaning. Until a release says so, treat it as text for people.
- `internet_facing` and `criticality` feed prioritisation only, never the verdict (D-34). An unset value means unknown, not "no". D-34 (c): a device with no `internet_facing` tag is treated as internet-facing, and `priority_reasons` says so (`internet_facing_assumed`).
- **Each tag stands alone.** An invalid `internet_facing` or `criticality` value is a warning, not a row error, and the verdict stands. Only the invalid tag is dropped. A valid `internet_facing=no` is kept when `criticality` is bad, and a valid `criticality` is kept when `internet_facing` is bad. The reason `device_tag_invalid` is added for either bad tag. This needs a change in `packages/display/src/priority.ts` (slice P1's file). U4.18 owns it: see the U4.18 row of `docs/plans/2026-11-25-v1-execution-plan.md` ("U4.18 edits P1's `priority.ts` so each device tag stands alone"). Today an invalid `criticality` ranks the whole device as untagged, which throws away a valid `internet_facing=no` and raises priority, and a non-boolean `internet_facing` adds no `device_tag_invalid` reason. The CLI passes the raw invalid value (not unset) to the priority code, which adds `device_tag_invalid` and then ignores that tag. Until U4.18 lands, the CLI must not claim this behaviour. Accepted by the owner on 2026-12-05.
**Run summary.** Every run that produces results prints a summary after them, in every mode, even when all counts are zero. A run that stops before any result (a file error, section 9, or no usable synced data) prints its one message and no summary:

- rows read, and rows with a verdict;
- unverified rows;
- warnings;
- out-of-scope rows;
- devices assumed internet-facing (blank or invalid `internet_facing`, or a tag dropped by a differing repeat);
- merged client spellings;
- the top unmatched vendor/product pairs (up to 5, with counts). In agent mode this line shows only the count of unmatched pairs, because the pairs are cell text.

If any used row got its `criticality` from a number (section 9 notes), the summary also prints: "criticality 1 read as low, 3 as high; use low/medium/high to avoid doubt." Wording and the exact summary layout can change in 1.x. That the summary exists, and that it holds these counts, is part of the spec.

## 6. Criticality values

`low`, `medium` and `high` (case-insensitive) are the main form. `1`, `2` and `3` are also accepted, where **3 is high and 1 is low**. This matches the merged priority code (`packages/display`, `criticality?: 1 | 2 | 3`) and ARCHITECTURE. Many PSA tools put 1 at the top (P1 is most critical), so a `1` from such a tool would rank a core firewall lowest. For that reason the words come first, the column table states the direction, and the run summary prints a one-line note on every run that uses numbers (section 5). Blank is unset. Any other value is a warning (section 5).

Decided by the owner on 2026-12-05 from the research record. No change to D-34 or D-55 is needed.

## 7. CSV output

CLI CSV output prefixes any cell that starts with `=`, `+`, `-`, `@`, tab or carriage return with a single quote, so a hostile CVE title cannot become a spreadsheet formula (D-55, ARCHITECTURE). JSON output holds plain strings. The prefix character is Proposed, the owner to confirm.

The `check` command writes one CSV file per client next to its JSON file (ARCHITECTURE 4.3). The file is UTF-8 with a BOM, so spreadsheet tools read it as UTF-8, and has CRLF line ends. Every cell is quoted, with `"` doubled and a backslash doubled (so a typed `‮` never reads the same as the real character). Control characters, DEL, line and paragraph separators, bidi controls and isolates, U+061C, zero-width marks U+200B to U+200F, U+2060 to U+206F, the soft hyphen, U+034F, U+17B4 and U+17B5, variation selectors (including U+180B to U+180F), Hangul fillers, interlinear annotation characters U+FFF9 to U+FFFB, lone surrogates, tag characters and U+FEFF are written as `\uXXXX` (four hex digits; a code point above U+FFFF has five or six, and a typed backslash is doubled, so the two never read alike), so every row is one line and these characters cannot hide a difference (a few other default-ignorable characters and a non-breaking space inside a cell still pass as they are). The columns, in order: `schema_version`, `generated_at`, `data_seq`, `data_as_of` (the time of the last ingest, `data.last_ingest_at` in the JSON, not the index's `generated_at`), `line`, `client`, `device`, `vendor`, `product`, `version`, `model`, `cve`, `verdict`, `code`, `reason`, `note`, `fix`, `priority`, `priority_reasons`, `change`, `first_seen`, `acknowledged_at`, `ack_note`, `condition`, `upgrade_url`. Two additive trailing columns have header names `coverage_since=<date>` and `coverage_plus_kev=<true|false>`, with matching values in each data row. A report with no findings still carries the window in its header. Readers should match these columns by their fixed prefixes because the date and flag can change between runs. `condition` is the neutral condition line from the CVE's CVSS vectors and `upgrade_url` the vendor's upgrade-tool link from the catalog (ARCHITECTURE 4.3); both are display only and blank on whole-device, change and input rows. One row per affected or unverified CVE item, one per whole-device `unverified` result (blank `cve`) and one per input row (section 5 levels: row errors, unresolved and out-of-scope rows), in input line order. `fix` is the fix hint as text; `priority_reasons` is space-separated; `reason` of an out-of-scope row is the fixed wording, then `: `, then the catalog's text. `change`, `first_seen`, `acknowledged_at` and `ack_note` come from the local history (ARCHITECTURE 4.3, 7.2): `change` is blank when nothing changed, and `first_seen` is the time the CVE was first reported for the device (an ISO time; only when no history is kept is it the UTC date of the run). A CVE that was withdrawn since the last run, or whose verdict moved to `not_affected` or `not_listed`, has one row in the run it changed, with `verdict` `withdrawn` or the new verdict, `change` `withdrawn` or `verdict_changed`, and `priority` `none` (`priority_label` in the JSON file is `none` too); it is not counted as a finding. `priority` holds the level only, and the label (`priority_label`, which tells the kinds of `unknown` apart) is in the JSON file only; on input-row lines (row errors, unresolved, ambiguous and out-of-scope rows) `note`, `fix`, `priority`, `priority_reasons`, `change`, `first_seen`, `acknowledged_at` and `ack_note` are blank. Two exceptions. One is a CVE that was withdrawn since the last run on a line that is an input row now: it has a change row there (`cve` set, `verdict` and `change` `withdrawn`, `priority` `none`, `first_seen` set). The other is a CVE that vanished from the vendor's file on such a line: it keeps its `record_vanished` row (`unverified`, with `priority` and `priority_reasons` as on any item and `change`, `first_seen`, `acknowledged_at` and `ack_note` set as on any row), so the move is shown; a cleared acknowledgement has no field of its own: the row reads like one that was never acknowledged (only the local history records the clearing). Columns may be added at the end in 1.x (D-47).

## 8. Spec version

The spec has a version, `1.0`. It is in this file's header and in the CLI's `--help`. The CSV file itself carries no version field. Proposed, the owner to confirm.

Changes follow D-47: within 1.x, only optional columns and new accepted values may be added. Required columns, column meanings, the device key and existing values do not change. The one carve-out is `model`: a later 1.x may let it affect a verdict (section 5), which adds behaviour without changing the column's meaning. Anything else is 2.0. The CLI ignores unknown columns, so a 1.x file works with an older CLI. Proposed, the owner to confirm.

## 9. Error cases

Messages name the line. The header is the first non-blank line, usually line 1, and header messages use its real line number (`Line H1` below stands for that number). A quoted multi-line field counts from the line where the record starts. Wording is Proposed, the owner to confirm. In the messages, `N` and `M` are line numbers, `C` is a cell count, `H` is the header's cell count and `B` is a byte offset.

The Code column is the `code` field the parser returns, so callers need not read the message. Codes are fixed within 1.x; wording is not.

| Case | Level | Code | Message |
|---|---|---|---|
| Not valid UTF-8 | file | `invalid_utf8` | `Not valid UTF-8 (first bad byte at offset B). In Excel choose CSV UTF-8 (Comma delimited).` |
| Lone CR line endings | file | `lone_cr` | `Line N: this line ends with a lone CR. Use CRLF or LF line endings. In Excel choose CSV UTF-8 (Comma delimited).` |
| Empty file | file | `empty_file` | `File is empty. Expected a header row.` |
| Header only | file | `header_only` | `No data rows after the header.` |
| Over file size | file | `file_too_large` | `File is larger than 10 MB. Split it by client.` |
| Over row limit | file | `too_many_rows` | `More than 20000 rows. Split the file.` |
| Header uses semicolons or tabs | file | `header_delimiter` | `Line H1: the header uses semicolons or tabs. Only commas are accepted. In Excel choose CSV UTF-8 (Comma delimited).` |
| Missing required column | file | `missing_column` | `Line H1: missing required column "device". Found: client, vendor, product, version, customer.` |
| Duplicate known header | file | `duplicate_header` | `Line H1: column "vendor" appears twice.` |
| Unterminated quote | file | `unterminated_quote` | `Line N: quoted field is never closed.` |
| Text after a closing quote in the header | file | `header_malformed_quote` | `Line H1: a quoted header cell has text after its closing quote.` |
| Line break in a header cell | file | `header_line_break` | `Line H1: a header cell holds a line break (the header spans lines H1 to M); check for a stray quote.` The part in brackets is left out when the break is a lone CR inside quotes, which does not end a line. A header cell has no reason to hold a line break, and a stray quote there would turn device lines into a header name. |
| Wrong cell count | row | `wrong_cell_count` | `Line N: expected H cells (the header has H), found C.` |
| Text after a closing quote | row | `malformed_quote` | `Line N: a quoted cell has text after its closing quote.` Any column, known or not. |
| Blank required cell | row | `required_blank` | `Line N: "version" is required and is blank.` |
| Line break in a known cell | row | `line_break_in_cell` | `Line N: "version" holds a line break; check for a stray quote.` Any of the eight known columns (`model`, `internet_facing` and `criticality` too). A lone CR inside quotes counts as a line break here. |
| Record spans several lines | warning | `row_spans_lines` | `Line N: this row spans lines N to M; check for a stray quote.` Given for any record that spans lines, with or without a row error, so a stray quote cannot swallow the next row without the swallowed lines being named. The warning's `endLine` field holds M. A record whose only break is a lone CR inside quotes gets `Line N: a quoted cell holds a lone CR, which many editors show as a line break; check for a stray quote.` instead, unless it already has the `line_break_in_cell` error. |
| Cell too long | row | `cell_too_long` | `Line N: "version" is longer than 100 characters.` |
| Conflicting duplicate | row | `conflicting_duplicate` | `Line N: device "fw-01" for client "Acme" conflicts with line M. All rows of this device are unverified.` |
| Repeat of a device | warning | `duplicate_repeat` | `Line N: device "fw-01" for client "Acme" repeats line M. This row is ignored.` The row's tags are still compared with the first row's: if they differ, `duplicate_tag_differs` or `duplicate_tag_blank` applies and the device's tag can be dropped. |
| Repeat differs in a tag or model | warning | `duplicate_tag_differs` | `Line N: device "fw-01" for client "Acme" repeats line M but "criticality" differs. The value is ignored for this device.` Agent mode: `Line N: duplicate_tag_differs.` |
| Repeat is blank where another row is set | warning | `duplicate_tag_blank` | `Line N: device "fw-01" for client "Acme" repeats line M; "internet_facing" is blank on one row. The set value is used.` When the set value is `internet_facing=no`, it adds ` This lowers priority: a blank would be treated as internet-facing.` Line M is the row the set value came from when line N is blank, and the used row when line N fills a blank. Agent mode: `Line N: duplicate_tag_blank.` |
| Another row of the device failed | warning | `duplicate_row_failed` | `Line N: device "fw-01" for client "Acme" also appears on line M, which failed. Check that line.` Added to the row that is used, once per failed line. |
| Unknown vendor or product | row | `vendor_product_unknown` | `Line N: vendor/product "Foo / Bar" is not in the catalog. Unverified.` Agent mode: `Line N: vendor_product_unknown.` (U4.4b) |
| Ambiguous vendor or product | row | `vendor_product_ambiguous` | `Line N: vendor/product "Foo / Bar" matches more than one catalog product. Unverified.` Agent mode: `Line N: vendor_product_ambiguous.` (U4.4b) |
| Out-of-scope product | report | `out_of_scope` | `Line N: vendor/product "Cisco / Webex" is out of scope: <catalog reason>.` Agent mode: `Line N: out_of_scope.` (U4.4b). In the result model (U4.5) the device has code `out_of_scope`, a fixed `reason`, and the catalog's text apart in `catalogReason` (human mode only) |
| Catalog or data cannot be used for a row | row | `version_pattern_missing`, `version_pattern_invalid`, `version_pattern_failed`, `data_out_of_sync`, `data_unavailable`, `data_unreadable`, `rules_format_newer` | Fixed wording with no catalog text: the product has no version pattern, the pattern cannot be used, the version does not match it, the vendor's data (its rules file or part set) is out of sync, there is no usable synced data (`data_unavailable` covers every refusal by the shared loader: missing, stale, not matching the local index, not UTF-8 JSON, or a newer schema), the catalog or the missing-records list is not in the expected shape (`data_unreadable`), or the published rules need a newer CLI ("update the CLI"). Every one leaves the row `unverified` (U4.4b). For `data_out_of_sync` the device also lists the vendor's `record_missing` items (U4.5). Agent mode: `Line N: <code>.` |
| Vendor rules file or part set cannot be used for a device; a reported CVE has left the vendor files | row, item | `vendor_file_missing`, `vendor_file_mismatch`, `vendor_file_invalid`, `record_vanished` | Fixed wording with no vendor text: the vendor's rules file or part set is not held locally, a file of it is missing or does not match the local index, or it is not in the expected form (a part set that does not name every part 1 to `parts` once with one `parts` value, is named beside a rules file, or has a part whose `vendor` or `part` does not match its entry; the parts are then read as one file, so the rules below apply to them together; a CVE with no readable id, or an id or an `unmapped_products` CVE that is not in the form `CVE-YYYY-NNNN`, a CVE that is not an object, a published (not withdrawn) CVE whose `entries` is not a list, an entry that is not an object or has no text `product` (an entry with unreadable rules or an unknown `default_status` is not invalid: the matcher gives an `unverified` item), a repeated CVE id, a `vendor` that is not the file's slug, no `unmapped_products` list, or an `unmapped_products` item with no `product_raw` or with a `cves` that is not a list of strings, such as null); run sync. A file with a newer major `schema_version` gets the wording "update the CLI" instead. The device is `unverified` and has no verdict items (U4.5); it counts once in `unverified`, or once per `record_missing` item when the next sentence adds any. The file is also invalid when its `schema_version` is not a major.minor string, or an `unmapped_products` `cves` is not a list. A later 1.x `schema_version` is read. A CVE named in `missing-records.json` for the vendor is an `unverified` item with code `record_missing`, also when the file cannot be used (the vendor may have left the published data). A CVE that the device's local history holds as `affected` or `unverified` and that is in no file of the device's own vendor any more, or is still there but with no entry that names a product the history entry was last seen for (and is not withdrawn; a CVE still in another vendor's file does not count as present; an older history entry with no stored products uses the device's current product; a history entry first seen as an `unmapped_product` item counts for any product of the vendor, and one that already has products keeps them when it is later seen as an `unmapped_product` item) is an `unverified` item with code `record_vanished` and the fixed reason "this CVE was reported for this device before and is no longer listed for this device's product in the local data; check the vendor's advisory"; it counts in `unverified` (U4.6, D-59; the same case as D-59's "record missing from published data"). Agent mode: the same fixed reason, which names no client, device or fetched text. |
| Unmapped product string in the vendor's file (D-13) | item, row | `unmapped_product` | Fixed wording with no vendor text: a product string in the vendor's data is not mapped to the catalog, so the CVE may apply to the device. An unmapped string with no CVE list, or an empty one, leaves every device of the vendor `unverified` with this code, since nothing narrows it; the device's items are kept. When every unmapped string of the vendor has a non-empty CVE list, the device stays `checked` (D-13, 2026-12-14). Each CVE under `unmapped_products[]` is also an `unverified` item with this code on every device of the vendor, but one item per device and CVE: a mapped `affected` or `unverified` item for that CVE stays as it is, and a mapped `not_affected` or `not_listed` one is replaced, since the unmapped string may be this very product. A device's own `unverified` count is added only when none of its items is `unverified` (U4.5). A withdrawn CVE gets no item. |
| Client spelling merged | warning | `client_spelling_merged` | `Line N: client "ACME" is treated as "Acme" from line M.` Agent mode: `Line N: client_spelling_merged.` (both spellings merge into one alias, so the alias would be named twice) |
| Bad `internet_facing` | warning | `internet_facing_invalid` | `Line N: "internet_facing" must be yes, no, true, false, 1 or 0, not "maybe". This tag is ignored.` Agent mode: `Line N: internet_facing_invalid.` |
| Bad `criticality` | warning | `criticality_invalid` | `Line N: "criticality" must be low, medium, high, 1, 2 or 3, not "urgent". This tag is ignored.` Agent mode: `Line N: criticality_invalid.` |

Notes:

- **Missing column.** The message lists the headers that were found, so a user who wrote `customer` for `client` sees why. A `--map customer=client` option is possible CLI work and is not part of this contract. In agent mode the list holds only the known column names that were found, plus a count of the other columns (for example `and 2 other columns`), because other header cells are user text.
- **Duplicate-device and spelling messages in agent mode** show the client and device aliases (section 1), not the names.
- **Header with semicolons or tabs.** This message replaces "missing required column" when the header line holds a semicolon or a tab and fewer than the required columns were found.
- **A row's own error wins over a conflict.** Rows of one device that fail on their own (blank required cell, line break, too long) are not compared. They keep their own error. Only rows whose `client` and `device` can be read take part: a row with the wrong cell count or a bad quote has no mapped cells, so it joins no device and gives no `duplicate_row_failed` warning (it is still `unverified` with its own reason). A conflict is judged only among the rows that have no error of their own. If the rows without errors agree, the first is used and gets a `duplicate_row_failed` warning for each failed line. A blank required cell in a repeat is that row's own error, not a difference.
- **Invalid tags.** Two invalid `internet_facing` or `criticality` values with the same trimmed text (the whole text, not a shortened copy) do not differ. An invalid value still differs from every valid value and from an invalid value with other text. The full trimmed text is passed on; only the copy echoed in a message is cut to 100 characters.
- **After a dropped tag.** Each later repeat with a set value gets a `duplicate_tag_differs` warning naming a line whose value differs from its own.
- **Echoed cell text is escaped.** Any cell text printed in a message or reason has control characters, DEL, line and paragraph separators, bidi controls (including U+200E, U+200F and U+061C), zero-width marks U+200B to U+200D and U+FEFF written as `\uXXXX`, and `"` and `\` get a backslash. A cell cannot clear the screen, forge a message line or hide a difference.
- **Criticality note.** The run summary's criticality note is printed only when a number in `criticality` reaches a row that is used, not for a number on an `unverified` row or one dropped by a differing repeat.
- **Structured fields.** The parser's warnings carry `client`, `device` and (for spelling merges) both spellings as fields, raw and not escaped, so callers need not read the message. The JSON output's `warnings[]` keeps only `line`, `code` and `message`. Agent mode still prints only the aliases.
- **Lone CR.** A lone CR inside a quoted field is text and does not end the line, but many editors show it as a line break, so it gives the `row_spans_lines` warning (or `line_break_in_cell` in a known column, or `header_line_break` in the header). Only a lone CR that ends a line outside quotes is an error, and the message names the line where it was found, counting CRLF and LF line ends.

Levels are defined in section 5. File errors stop the run with exit code 1 and no results. Row errors are listed in the output, and each such row is `unverified` with its reason. Warnings are listed too, and the row keeps its verdict. Out-of-scope rows are listed as out of scope. The run continues for the other rows.

## 10. Exit codes (the owner, 2026-12-05)

Chosen from `docs/research/2026-12-05-gate-questions-research.md` (decision 4, option B). Every exit code the CLI uses for this file is here.

| Code | When |
|---|---|
| 0 | The run finished. Some rows may be `unverified`, listed in the output and counted in the summary. Findings do not change the code. |
| 1 | Hard failure: any file error (section 9), bad usage, an inventory file that cannot be read, no usable synced data (run `sync`), a local history file that cannot be read or saved, or a run that could not finish (for example an output file that could not be written). Also: **no data row got a verdict**, with or without `--strict`. Unverified rows and out-of-scope rows both count as "no verdict", so a file of only out-of-scope products exits 1 and a file of 3 unverified rows and 1 out-of-scope row exits 1. The rows and reasons are still printed. |
| 2 | `--strict` was set, the run finished, and anything is `unverified`: a row, a device, or a CVE item on a device that got a verdict. |
| 3 | Reserved. A later 1.x release may use it for "findings at or above a chosen level". It is not used in 1.0. |

Rules:

- The summary line (section 5) is printed on every run that produces results (not on a usage error, an unreadable inventory, a file error or when there is no usable synced data, which print one message), so a scheduled job that exits 0 still shows the unverified count.
- If both code 1 and code 2 could apply, the code is 1.
- A device whose whole result is `unverified` (for example an unmapped product string that makes a vendor's devices unverified, D-13) has no verdict, even when its mapped CVE items are written as rows; a file where every device is like that exits 1.
- A local history file that cannot be read from the disk (an I/O or permission error, even when a `.bak` is good), is corrupt with no usable `.bak`, is from a newer CLI, or cannot be saved (for example because another run changed it) is a hard failure: `check` and `ack` exit 1 and leave the file as it is (the maintainer, 2026-12-14).
- Exit code 0 with unverified rows is deliberate: some rows are nearly always unverified in a real fleet, and a non-zero default would teach people to ignore the code. The unverified rows stay visible in the output and the summary (D-22).
- "Got a verdict" means the device was checked against its vendor's rules, not that every CVE item gave a verdict: a device whose items are all `unverified` (for example a version a rule cannot compare) counts as having a verdict, so a file of only such devices exits 0. A device that is `unverified` as a whole (for example a product with no version pattern, `version_pattern_missing`) has no verdict, so a file of only such devices exits 1. The summary's "unverified rows" counts input rows and whole-device results, not CVE items. With `--strict`, the CVE items that are `unverified` still give code 2.
- The flag name `--strict` can change in 1.x. The meaning of each code cannot.

## 11. Example

```csv
client,device,vendor,product,version,model,internet_facing,criticality
Acme Ltd,fw-edge-01,Fortinet,FortiOS,7.2.5,60F,yes,high
Acme Ltd,fw-branch-02,Fortinet,FortiOS,7.2.2,100F,yes,high
Acme Ltd,vpn-gw,SonicWall,SonicOS,7.0.1-5035,NSa 2700,TRUE,3
Beta Dental,sw-core,Cisco,Cisco NX-OS Software,10.3(4a),,no,
Beta Dental,mystery-box,Acme Gizmos,Widget OS,1.0,,,
```

The last row is deliberate. The vendor and product are not in the catalog, so the row is `unverified` with a reason. The second row shows a second component on the same box as its own device name. The `vpn-gw` row uses `3`, which is read as high, so the run prints the criticality note.
