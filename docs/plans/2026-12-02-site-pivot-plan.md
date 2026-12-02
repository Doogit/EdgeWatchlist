# Site pivot rollout plan

Status: **Accepted (the owner), 2026-12-02.** Reviewed 2026-12-02 by seven reviewers; findings and outcomes are in `docs/reviews/2026-12-02-site-pivot-plan-review.md`. Reviewed a second time on 2026-12-02 (four lenses, each adversarially verified); findings and outcomes are in `docs/reviews/2026-12-02-site-pivot-plan-review-2.md`, and the owner's four decisions from it are applied (D-53, D-54, D-58, D-65, D-66 and D-70 lines of 2026-12-02; section 6a). Written from D-65 to D-69 and the panel record `docs/reviews/2026-12-02-site-pivot-panel.md`. The owner's decisions of the same day are applied: D-69 Decided, the D-34 table adopted with amendments and built in Phase 4, and model text made by a scheduled job (D-65). Where this plan and `docs/DECISIONS.md` disagree, DECISIONS wins.

This file adds units to `2026-11-25-v1-execution-plan.md` (unit content) and follows `2026-11-26-ci-testing-plan.md` (how units are built and merged: expected behaviour first, `ci-ok`, independent review). It does not replace either. The edits it makes to other files are in section 15.

## 1. Why

- The owner wants the human-facing pages easy to read and act on (D-65), and wants the CLI to work with AI assistants without breaking rule 3 (D-66).
- The panel found real gaps in what a technician needs next to a verdict: whether the train is still assessed by the vendor, what to upgrade to, what stopgap exists, and under what condition the bug is reachable (D-67, D-69).
- The pitch needed fixing: the audience distrusts "AI-powered" and absolute claims (D-68).

## 2. What this pivot is and is not

Primary use case: an MSP technician has a CVE in hand and a client's device version, and wants the verdict, the fixed-in version, the end-of-life state and the condition in one place. The CLI serves this in Phase 4; the site's per-CVE page serves it in Phase 6.

| It is | It is not |
|---|---|
| A change to presentation and decision support: new display fields, a home page, a per-CVE page, JSON output for agents, optional model-written text | A change to the matcher, the verdict path or `rules_format` |
| Additive to the data contract (D-47): new fields and two new site-only file kinds (U6.11, U7.7), accepted by the CLI before its first release (U4.3) | A change to local-first matching (D-38). No inventory, version or name leaves the user, and no server-side state is added |
| Phased so the Phase 4 pilot is not delayed (section 6) | A change to the pilot goal: real verdicts on real gear, 3 to 5 sessions, Q-02 answered |
| Model text on site pages only, as a labelled line the page can drop (D-65) | Model text in the CLI, in a verdict, a priority, a fix version or a published rule |

## 3. Sources and settled facts

- Decisions: D-34 (dated lines, 2026-12-02), D-45, D-47, D-48, D-54, D-65, D-66, D-67, D-68, D-69.
- Panel record, 2026-12-02: QA agents (D-66), QB model text (D-65), QC priority (D-34), QD lifecycle and remediation (D-67, D-69), QE site and pitch (D-68).
- Research: `docs/research/2026-12-02-site-pivot-research.md`. Facts used here: the pilot vendors' CVE records carry no workaround text (0 of 100 for Fortinet, SonicWall, Cisco, Netgate); hand-curated lifecycle rows cost about 4 check-ups of 2 hours a year (an estimate). The catalog has over 100 products across seven vendors.
- **Rule 3 wording: Done.** CLAUDE.md rule 3 already carries the D-66 agent sentence (commit 73e2565). No unit edits it.
- **Subscription terms check: Done, 2026-12-02; no longer relevant to the design.** It ruled out a subscription token in CI. The owner then dropped the hand-run mode (D-65, 2026-12-02): model text comes from a scheduled CI job with a prepaid API key, so no subscription is used.
- **Model text by scheduled job: Decided (D-65, 2026-12-02).** Two parts, no human in the publish path. Part one holds only the model API key and writes the text as a workflow artifact. Part two holds no model key, treats the artifact as untrusted input, re-runs the deterministic check and publishes. Eligibility is public data only: in KEV, or SSVC Exploitation = active, for a catalog product. The key is prepaid, USD 5, no auto-reload, created by the owner when the optional model-text wave reaches U7.7's first real model call (K-MODELKEY; D-65, 2026-12-02 X-08 line).
- **D-69: Decided, 2026-12-02,** with the plan review's wording: "needs any valid account" or "needs an admin account", and "The CVE record lists no workaround. Check the vendor advisory."
- **Priority-table measurement and recheck: Done.** `docs/research/2026-12-02-priority-table-measurements.md` (script `docs/research/scripts/priority_table_measure.mjs`) and the independent recheck `docs/research/2026-12-02-priority-table-recheck.md`: all 26 headline figures match. With row 4's no-login clause at CVSS >= 9.0, an internet-facing device gets 53 / 115 / 234 (act / schedule / track) and a device tagged not internet-facing 8 / 160 / 234; no KEV or actively exploited CVE moves down. 21 CVEs that fall to track are network-reachable with no login and CVSS 7.0 to 8.9 (listed in the recheck, section 5).
- **Frozen corpus: Done, 2026-12-02.** The inputs behind those counts are committed at `docs/research/data/priority-corpus-2026-12-02/` (402 raw CVE records, EPSS and KEV; its README names sources and dates). The records are cvelistV5 `main` as fetched on 2026-12-02, not the matcher fixtures' pin 49db688. Every check below that runs "over the 402 records" reads this folder, never a fresh download.
- **D-34: Decided, 2026-12-02.** The five-row table is adopted with three amendments (row 4 at CVSS >= 7.0; a missing SSVC field shows "not assessed" and takes the higher of the new and the 2026-11-24 table; an untagged device is treated as internet-facing). It is built in Phase 4 in place of the old table, so the pilot tests it (U4.18).

## 4. Principles

1. **Fields, not verdicts.** Everything new is a display field or a page. Nothing new feeds `evaluate()` or the priority level, except the D-34 table change (U4.18), which replaces the old table in Phase 4.
2. **Quote, never parse.** CNA `solutions`, `workarounds` and `configurations` are shown verbatim with a label. No code reads a value out of them (rule 5, D-69).
3. **Unknown is loud.** Unknown end of life and "not assessed" SSVC are shown as such, and a stale row carries a visible stale flag. None is blank, green or a lower level (D-67, D-34).
4. **Additive only.** Published files gain fields; existing field names stay, including `lowest_clear`. The rename in D-68 is display wording only.
5. **Pilot first.** Units not needed for the pilot sessions must not block the pilot, Phase 5 or Phase 6 start (section 6).
6. **Tests first.** Every code unit follows CI plan section 4a: the spec below is written, then failing tests are committed, then the build.
7. **Accessible text states.** Every state label (end of life, unknown, stale, `not_listed`, "mitigates, does not fix") is visible text, never colour or icon alone.

## 5. Units

Model tiers follow the execution plan: `opus` for published contracts, security and anything fed by untrusted text; `sonnet` otherwise. Unit IDs continue the execution plan's numbers (last used: U3.8, U4.11, U6.6, U7.5). "Exp." lists expected behaviour as positive (+) and negative (-) cases. "Check" names a source the implementing pass did not author.

### Phase 3

### U3.9 Catalog schema and database columns for lifecycle rows and links (opus)

- **Decisions:** D-67, D-69, D-47, D-48. **Depends on:** U3.4 (schemas exist). **Early slice:** the lint part is P4 (section 6a) and starts now; the schema bump, migration and seed below stay in Phase 3. **Files:** `catalog/vendors/*.json` (shape only), `schemas/v1/catalog.schema.json` (minor bump 1.1), `scripts/check-catalog.ts` and tests (U0.14's lint; P4), a new migration at the next free number (never edit `0003_seed_catalog.sql`) adding `trains jsonb` and `upgrade_url text` to `products`, `hosts text[]` and `hardware_eol_url text` to `vendors`, and updating `seed_catalog()`, `scripts/seed-catalog.ts` and its tests, `docs/ARCHITECTURE.md` section 3.1.
- **Change:** each product may carry `trains[]` rows `{ train, eol_date | null, status: supported | end_of_life | unknown, source_url, as_of }` and an optional `upgrade_url`. Each vendor carries `hosts[]`, the vendor's own hostnames, and an optional `hardware_eol_url` (F-07). The catalog seed writes all of them to the database so the publish job can read them. Hardware end of life is not modelled; the link only points at the vendor's page (D-67).
- **Product-level unknown row (F-05):** `{ train: "*", status: "unknown", eol_date: null, source_url: null, as_of }`. It says "we have not checked this product", so it needs no vendor statement and the owner's source check (U3.10) does not cover it. `as_of` is still required. A product with a `"*"` row has no other rows.
- **Exp.**
  - (+) A row with all fields passes lint and the schema, and the seed writes it to `products.trains`.
  - (+) A product-level unknown row with `source_url: null` passes.
  - (+) The existing seven vendor files pass with no rows added.
  - (-) A train row with no `source_url` (other than the unknown row) or any row with no `as_of` fails lint, naming the file.
  - (-) A `source_url`, `upgrade_url` or `hardware_eol_url` that is not `https`, or whose host is not in that vendor's `hosts[]`, fails. This host allowlist lint lives here, not in U3.10.
  - (-) A `"*"` row beside other rows, or with a status other than `unknown`, fails.
  - (-) An `as_of` in the future or a train listed twice for one product fails.
  - (-) `status: supported` with an `eol_date` on or before its own `as_of` fails (F-06). A row that becomes past its `eol_date` only because time passed does not fail lint, so required CI never breaks on a date; U3.11's ops-check warning and `eolDisplay` handle it.
  - (-) A catalog 1.0 sample still validates against the 1.1 schema and the 1.1 sample against the frozen 1.0 schema (U3.4's two-way test).
  - (-) pgTAP: `anon` and `authenticated` still cannot read `products` after the migration.
- **Check:** the frozen-schema two-way test; the existing pgTAP deny-by-default test; the owner reads one vendor file diff.

### U3.10 End-of-life train rows, pilot gear first (sonnet, the owner reviews sources)

- **Decisions:** D-67. **Depends on:** U3.9 (lint and schema merged), U3.6's `trainOf` (train keys, F-08). **Files:** `catalog/vendors/*.json` only. **Owner for sources: [the owner]** checks each `source_url` page. **Gate K-EOL:** the owner's source check; rows he has not checked do not merge as `supported` or `end_of_life`.
- **Change:** first pass: hand-written rows, each from the vendor's own page, for the trains the owner runs. The pilot MSPs' trains follow as a catalog-only PR once they are recruited after Phase 3 (X-12). Every other product gets the product-level unknown row (U3.9). The rest are filled after the first session. Per product, an `upgrade_url` from the vendor's own page where one exists, and per vendor its `hosts[]` and, where one exists, `hardware_eol_url`. endoflife.date is a cross-check only (D-67).
- **Never blocks U3.11 or U4.13:** any vendor whose rows the owner has not checked ships as product-level unknown rows.
- **Exp.**
  - (+) Every catalog product has either train rows or a product-level unknown row.
  - (-) No row is copied from endoflife.date alone: each `source_url` and `upgrade_url` is on a host in that vendor's `hosts[]` (U3.9's lint).
  - (-) A train with no vendor statement is `unknown`, never `supported`.
  - (-) A product with no `upgrade_url` is valid and prints nothing for it (U4.14).
- **Check:** the owner opens each `source_url` and confirms the date on the page.

### U3.11 Publish end-of-life fields and rename the table (opus)

- **Decisions:** D-67, D-68, D-47. **Depends on:** U3.9, U3.5, U3.6, P2 (`eolDisplay`). **Early slice:** `eolDisplay` is P2 (section 6a) and starts now; the publish part and the ops-check warning stay in Phase 3. **Files:** `supabase/functions/` publish code for `catalog.json` and `safe-versions.json`, `schemas/v1/*`, `scripts/` tests, `scripts/ops-check.ts` and its tests (train warning only), `docs/ARCHITECTURE.md` 4.2, `docs/PRD.md` S1.
- **Change:** `catalog.json` carries the train rows, `upgrade_url`, vendor `hosts[]` and `hardware_eol_url`. Each safe-versions row gains `eol: { status, eol_date, source_url, as_of }`, copied from the catalog, additive; a product-level unknown row applies to every train of that product. The table's public name is "lowest version with no listed CVE" in docs and in the `label` text; `lowest_clear` and `lowest_clear_kind` keep their names (D-47).
- **Train warning (C-07):** the daily ops check warns when a train row's `as_of` is more than 9 months old or its `eol_date` falls within the next 60 days. It reads `catalog/vendors/*.json` or the published `catalog.json`. It is a warning, not a failure (D-67).
- **Train keys (F-08):** catalog `train` values must be what U3.6's `trainOf(product, version)` returns for a version in that train; a test over every catalog row checks it.
- **Stale rule:** computed by the reader from its own clock, never at publish time or in the matcher. The reader helper `eolDisplay(row, today)` in `packages/display/src/eol.ts` (P2) returns `{ status, stale }`. `status` is `end_of_life` when the row says so or `eol_date <= today`; otherwise as published, and `unknown` when missing or unrecognised. `stale` is true when `today - as_of > 12 months`. End of life does not reverse, so an `end_of_life` row keeps its status and banner when stale. A stale `supported` row returns `status: unknown` with `stale: true`, shown as `unknown (stale)`.
- **Exp.**
  - (+) A train with a row publishes its `eol` object; the safe-versions row for it still follows U3.6's rules.
  - (+) An `end_of_life` row with `as_of` 24 months old returns `end_of_life` with `stale: true`.
  - (+) A `supported` row whose `eol_date` has passed returns `end_of_life`.
  - (-) `eol` never changes `status`, `lowest_clear` or any verdict count (property test: with and without `eol`, identical rows apart from the `eol` key).
  - (-) A missing `eol` object reads as `unknown`, not `supported`.
  - (-) Old sample files (no `eol`) still validate; a consumer given `eol.status = "future_value"` shows `unknown`.
  - (+) Ops-check fixtures: a row with `as_of` 10 months old and a row with `eol_date` 30 days ahead each warn; a fresh row does not.
  - (-) A catalog train key that `trainOf` would not produce fails the train-key test.
- **Check:** U3.4 two-way compatibility; the property test; the owner reads the published table for the seven vendors. Docs in the same PR (section 8).

### Phase 4

Pilot gate: U4.13 joins the pilot units, because it guards the quietest false negative a technician reads in the first session. U4.18 is also on the pilot path, but as a replacement: it is the priority table that U4.5 already builds, with the adopted rows. The pilot path grows by a changed table, not by a new feature. U4.14 follows the first session (D-69 says Phase 4, not before the first session). Everything else in Phase 4 from this plan may land after the first session, in the order below (section 6).

### U4.12 `--json` and agent mode `--for-agent` (opus)

Merges the earlier U4.12 and U4.15 into one unit.

- **Decisions:** D-66, D-47, rules 3 and 5. **Depends on:** U4.7, U3.4, U3.11 (publishes vendor `hosts[]`). **Files:** `packages/cli/src/output/*`, `packages/cli/src/agent/*`, `schemas/v1/cli-agent-output.schema.json` (new), `packages/cli/test/`, `docs/ARCHITECTURE.md` 4.3 and 7.
- **Change, plain `--json`:** `check --json` writes the per-client result to stdout, same fields and `schema_version` as the files (U4.7), validated by U3.4's existing CLI output schema. A schema change is made only if stdout output differs from the files, as a minor bump with the frozen two-way test. Plain `--json` keeps real client and device names.
- **Change, agent mode:** client and device names replaced by stable local aliases (`client-N`, `device-N`; alias map in local state only, never in output). Output allows only IDs, enums, versions, dates, numbers and advisory URLs. Version fields match `^[A-Za-z0-9._+()-]{1,64}$`; a value that fails is replaced by the enum `unprintable` and the item stays `unverified`. URLs must be `https`, on a host in that vendor's catalog `hosts[]` (U3.9), with a path matching `^[A-Za-z0-9/._~-]{1,200}$` and no query or fragment (S-05); otherwise omitted. No CVE description, `solutions`, `workarounds`, `configurations` and no `priority_reasons` prose. When output goes to a pipe, one stderr line warns about hosted models.
- **Exp.**
  - (+) The sample CSV's `--json` output validates against U3.4's schema and equals the per-client file for the same run.
  - (+) Same device gets the same alias on every run; two clients get different aliases.
  - (-) Errors go to stderr, stdout stays valid JSON or empty; exit codes as in 4.3.
  - (-) A hostile client name (U4.7 fixture) is still safe in JSON.
  - (-) Agent schema fixes the allowed string fields as enums, patterns or URLs; a free-text field fails validation.
  - (-) U3.7's hostile-record fixture, plus a hostile version from the CSV, a hostile version in a published rule and a hostile reference URL on a catalog host (payload in path or query): none of their payload bytes appear in agent output.
  - (-) Canary: real client and device names never appear in agent output, stderr or any file besides the local state. U4.11 canary still passes.
  - (-) An alias collision with a real name is impossible (the test uses a client literally named `client-1`).
- **Check:** separate adversarial review against rules 3 and 5 by a reviewer who did not write it, given the diff plus read access to `packages/cli` and asked to find any path by which a real name reaches agent output or stderr. Docs call this "name hiding", not anonymisation, and say that vendor, version and CVE set can still fingerprint a client.

### U4.13 End-of-life field and banner in CLI output (sonnet)

- **Decisions:** D-67. **Depends on:** U3.11, U4.5, U4.7, P2 (`eolDisplay`), U3.6's `trainOf`. **Files:** `packages/cli/src/` (display), `packages/cli/test/`, `docs/ARCHITECTURE.md` 4.3, `docs/PRD.md` S3.
- **Change:** each device's version is mapped to its catalog train with `trainOf` (F-08), and the device carries `eol` (status, date, source, `as_of`, stale flag) from `eolDisplay`. A device on an `end_of_life` train with any `not_listed` count shows: "Vendor may no longer assess this release for new CVEs. No listing is not evidence of safety." Hardware: output says hardware end of life is not tracked and links the vendor's `hardware_eol_url` when the catalog has one (D-67).
- **Exp.**
  - (+) End-of-life train: banner on the device, in JSON and in the console summary.
  - (+) Stale `end_of_life` row: banner still shows, with "as of DATE, not re-checked in 12 months".
  - (+) Stale `supported` row: shows `unknown (stale)` with the `as_of` date.
  - (-) No row for the train: `unknown`, never blank, never "supported".
  - (+) A device version (for example FortiOS 7.4.9) reaches its train's row, not a neighbouring train's, through `trainOf`.
  - (-) The banner never changes a verdict, a count or an exit code (golden comparison with and without `eol` data).
  - (-) Missing or malformed `eol` data in a published file: `unknown`, run does not fail.
- **Check:** the sample watchlist golden output is unchanged except the added `eol` keys; the owner reads the output for his own end-of-life gear, if he has any, and for a real old FortiOS train.

### U4.14 Condition line and upgrade-tool link (sonnet) **After the first session**

- **Decisions:** D-69, D-54 (2026-12-02 line). **Depends on:** P3b (the mapping in `packages/display/src/condition.ts`), U4.5, U3.10, U3.11, U3.5 (publishes `cvss_cna` and `cvss_adp`). **Early slices:** P3a (labels and vector fixture) and P3b (the mapping) in section 6a; this unit keeps the CLI print path and the upgrade link. **Files:** `packages/cli/src/`, tests, `docs/ARCHITECTURE.md` 4.3, `docs/PRD.md` S3.
- **Change:** one neutral line from the CVSS vector, prefixed with its source, for example "Per CVSS vector (CNA): network, no login". Vectors come from the vendor file's `cvss_cna` and `cvss_adp` objects, which already hold the first metric per container in the order v3.1, v3.0, v4.0, v2.0 (ARCHITECTURE section 6); v3.x and v4.0 are both parsed, and a v2.0 vector has no PR value, so it prints no login text. CNA first, else CISA-ADP. When both carry a vector and they differ, the line uses the most permissive values (AV: N over A over L over P; PR: N over L over H) and adds "(sources differ)". Mapping: AV:N "network", AV:A "adjacent network", AV:L "local", AV:P "physical access"; PR:N "no login", PR:L "needs any valid account (for example a VPN user)", PR:H "needs an admin account"; UI:R adds "needs a user action". The vendor's `upgrade_url` from `catalog.json` is printed with the fix hint. The fixed-in version stays our own, from the rules (S3's fix hint). The PR:L and PR:H wording is D-69's decided wording. The condition line takes the most permissive values, while priority takes the more severe score's vector (ARCHITECTURE section 6), so the two can differ when sources differ; that is on purpose and labelled, and `priority_reasons` already says `cvss_adp` when priority used the ADP vector (C-04).
- **Exp.**
  - (+) Each AV and PR value prints its mapped text; a v4.0 vector parses.
  - (+) A SonicWall record with ADP CVSS only shows the ADP line.
  - (+) CNA PR:H with ADP PR:N prints "no login" and "(sources differ)".
  - (-) Missing or unparseable vector: "CVSS vector not available", never a guess.
  - (-) No output contains "needs login" without "any" or "admin"; "not remotely exploitable" and any feature-enabled claim cannot be produced (test over every vector in P3a's fixture).
  - (-) The line is never an input to priority or verdict.
  - (-) A product with no `upgrade_url` prints no link line.
  - (+) Synthetic: CNA and ADP differ, priority used ADP; the line says "(sources differ)" and `priority_reasons` holds `cvss_adp` (C-04, optional).
- **Check:** one count of AV and PR combinations over P3a's fixture goes into the PR. Gate K-VECTORS: the owner labels 20 real vectors in P3a's sheet before P3b's code is written, including at least 3 ADP-only and 3 v4.0 vectors; P3b's tests and this unit's CLI output are compared to his labels.

### U4.15 Merged into U4.12.

### U4.16 `SKILL.md` and "what leaves your machine" doc (sonnet)

Merges the earlier U4.16 and U4.17 into one unit.

- **Decisions:** D-66, D-51. **Depends on:** U4.12, U4.9. **Files:** `packages/cli/SKILL.md`, `docs/agents.md` (new), `.github/workflows/release.yml` (a gate file), release tests, `docs/ARCHITECTURE.md` sections 7 and 9.
- **Change:** `docs/agents.md` says output is local; a hosted model's provider sees what the user gives it; a local model is the choice for real client data; products and versions still identify a client. It says the same thing as rule 3's existing agent sentence and does not change rule 3.
- **Exp.**
  - (+) `SKILL.md` is in the release assets and listed in `SHA256SUMS`; the checksum verifies.
  - (+) Examples use agent mode and say `unverified` and `not_listed` are never "fine".
  - (+) Every field of agent mode is listed in `docs/agents.md`, and a test compares that list to the agent schema.
  - (-) Every example command in `SKILL.md` runs against the sample CSV in CI and exits as documented.
  - (-) `SKILL.md` names no URL other than the repo's; `docs/agents.md` never uses "anonymous" or "private" for aliases.
- **Check:** `check-workflows` and zizmor pass; the example-run test; a fresh agent session given only `SKILL.md` and the sample CSV reports the `unverified` and `not_listed` items correctly (transcript in the PR); the owner reads `docs/agents.md` as an MSP would; the reviewer confirms it matches rule 3.

### U4.17 Merged into U4.16.

### U4.18 Priority table, adopted rows (opus) **Pilot path, in place of U4.5's table**

- **Decisions:** D-34 (dated lines, 2026-12-02), D-54, D-55. **Replaces:** the priority-table part of U4.5 in the v1 execution plan ("`check`: matcher, priority table (D-34), ..."). U4.5 builds this table instead of the old one; nothing else in U4.5 changes. **Early slice:** the table itself, its tests and the oracle are P1 (section 6a) and start now. **What stays in Phase 4:** an adapter from the published signals and vendor-file shape (U3.4, U3.5) to P1's input type, and the wiring into U4.5, which depends on P1's exported `priority(item, device, signals)` (X-04). **Depends on:** P1; U4.4, U3.4 and U3.5 for the adapter. **Lands:** with U4.5, before the first pilot session, so the pilot and Q-02 test the adopted table. **Files:** P1's files (`packages/display/src/priority.ts`, `packages/display/src/cvss.ts` and their tests); in Phase 4, the adapter and its test under `packages/cli/` in the folder U4.2 creates, and `docs/PRD.md` S3. ARCHITECTURE section 6 holds the adopted table and the CVSS order (2026-12-02).
- **Change:** the five rows and the rules in ARCHITECTURE section 6, including its CVSS order and tie-break: per container the first metric in the order v3.1, v3.0, v4.0, v2.0; across containers the higher score, CNA on a tie; v2.0 never matches PR:N. The row-4 CVSS threshold is an exported default, `ROW4_CVSS_DEFAULT = 7.0`, which an optional fourth argument `opts.row4Cvss` overrides, so the oracle test can run at 9.0.
- **Exp.**, written as tests first:
  - (+) One fixture per row, each matching that row and no row above it; first match wins.
  - (+) A record with a missing SSVC field shows "not assessed" and gets the higher of the new table and the 2026-11-24 table: a synthetic fixture (CVSS 8.8, AV:N, PR:L, EPSS 0.001, no SSVC) is `schedule`, not `track`. The corpus has no such record.
  - (+) A device with no internet-facing tag ranks as internet-facing, and `priority_reasons` holds `internet_facing_assumed`. The same device tagged "no" does not reach rows 2 and 3.
  - (+) A row 1 item carries the "urgent" badge when the device is also internet-facing, or the CVE is Automatable = yes or Technical Impact = total; no item has "urgent" as its level.
  - (-) A row 1 item on a device tagged not internet-facing, with Automatable = no and Technical Impact = partial, has no badge.
  - (+) KEV items sort by KEV due date, earliest first, and show the ransomware flag.
  - (+) Where CNA and ADP CVSS differ, the more severe score and its vector are used (synthetic fixture; the corpus has none with both). Equal scores use CNA.
  - (+) One container with both a v3.1 and a v4.0 metric uses the v3.1 one (synthetic, C-03). A v2.0-only record with AV:N never meets row 4's no-login clause.
  - (-) Signals file missing, stale or failing its hash check: "unknown (signals unavailable)", never a lower level (D-54).
  - (-) An `unverified` item gives `check`, with the would-be level in `priority_reasons`.
  - (-) Priority never changes a verdict or a count (golden comparison of verdicts with signals present and absent).
- **Check (oracle not written by this pass):** the two research files, over the frozen corpus `docs/research/data/priority-corpus-2026-12-02/` (C-02). The oracle test calls the priority function once per record, each treated as an `affected` item, through a small test-only adapter from the raw record, EPSS and KEV files to the input type. With the row-4 threshold set to 9.0, the corpus must give 53 / 115 / 234 (act / schedule / track) for an internet-facing device and 8 / 160 / 234 for one tagged not internet-facing. At the adopted 7.0, exactly the 21 CVE IDs listed in the recheck (section 5) move from `track` to `schedule`, and nothing else moves. D-34's "about 136" at `schedule` is an estimate until this test runs. Then the pilot sessions.

### U4.19 `mcp serve`: not a unit

Kept only as the ROADMAP "After the pilot" line (D-66). A unit is written if a pilot user asks; otherwise it is cut with that reason recorded.

### Phase 6

Checker privacy (D-68) is added to existing units, not new ones (section 7).

### U6.7 Home page (sonnet)

Merges the earlier U6.7 and U6.8 so the page is built once, in its final order.

- **Decisions:** D-68, D-67. **Depends on:** U6.1, U6.3, U6.9 (for the table-row links), U3.11, P2 (`eolDisplay`), Q-01. **Files:** `apps/web/src/pages/Home.tsx`, `apps/web/public/_headers`, a method section on the coverage page (U6.4), the table-row links to CVE pages, tests.
- **Change:** order is the checker, then the lowest-version table, then the CLI download as the secondary button (D-68). Hero: "Which CVEs apply to the exact version you run." Dated subline: "Pilot, 2026-11: two devices (FortiOS 7.6.8, WatchGuard Fireware 2026.4) checked against 402 CVE records. FortiOS: 10 CVEs name the product, 1 applies. Fireware: 17 name it, 0 apply. Two devices, not an accuracy measure. Method." The method link goes to a section on the coverage page listing the records, the commands and the matcher commit. The table column is titled "lowest version with no listed CVE", with an end-of-life column.
- **Table states:** data date shown above the table; loading text; fetch failure shows "Could not load the table. Check your connection; the CLI works offline" with retry; a row with no version shows its cause in words (for example "No fixed version published by vendor"), never an empty cell; the EOL cell reads "Vendor lists as supported (as of DATE)", "End of life (DATE)" or "Unknown", plus "stale" when stale.
- **Checker result states, each with fixed copy:** no input yet; loading; fetch error; product not covered ("We do not cover this product; this is not a clean result"); version could not be read (`unverified`); affected; `unverified`; `not_listed`. Every result says: "not_listed means no CVE record names this version, not that it is safe. Unverified means we could not decide." A `not_listed` result for a version on an `end_of_life` train shows the U4.13 banner above the verdict; unknown or stale EOL shows "End-of-life status unknown (as of DATE)" beside it.
- **Exp.**
  - (+) The subline carries its date, sample size, "not an accuracy measure" and a method link that resolves.
  - (+) Each table and checker state above renders its copy (one test each).
  - (-) No "safe", "clear", "AI-powered" or "AI" in hero, navigation or title (string test over built HTML); no green style on `not_listed` or unknown.
  - (-) No third-party script, font or analytics request; no miss-rate claim.
  - (-) The pilot figure never appears without the subline text around it.
  - (-) Below 640 px the table becomes stacked cards with the same fields and order; all controls keyboard operable with visible focus; axe check passes.
- **Check:** U6.6's Playwright route and CSP tests; the owner reads the page cold; the first-time tester (U6.5) says what they think it does. U6.5 and U6.6 run after this unit, U6.9 and U6.10 (X-03; section 7).

### U6.8 Merged into U6.7.

### U6.11 Publish CVE text file (opus)

- **Decisions:** D-47, D-53 (2026-12-02 line), D-65, D-69, rule 3, rule 5. **Depends on:** U3.5, U3.7. **Early slice:** a size measurement only, P6 (section 6a). **Files:** publish code, `schemas/v1/texts.schema.json`, `docs/ARCHITECTURE.md` 3.5 (a row: the texts file is republished when a record's CNA text changes, then `publish_index` runs last) and 4.1, tests.
- **Change:** a new content-addressed site-only file `v1/texts.<sha>.json`, listed in `index.json`, holding per CVE the CNA `description`, `solutions[]`, `workarounds[]` and `configurations[]` as plain strings, each capped in length and count in the schema. The site fetches it whole. The CLI never fetches it (section 7, U4.3; D-53, 2026-12-02), so the text never reaches agent output and CLI syncs do not grow. U7.6's input caps must be at or below these schema caps (S-06).
- **Exp.**
  - (+) The sample file validates; U3.7's hostile record passes through as plain strings.
  - (-) A field over the cap is cut at the cap with a `truncated` flag. (U7.6 treats any such CVE as ineligible for model text.)
  - (-) CLI sync with this file in the index neither fails nor downloads it.
  - (-) The PR records the file's measured size and its share of the Supabase Free egress quota.
- **Check:** U3.4 two-way compatibility; a reviewer who did not write it confirms the CLI test against the ARCHITECTURE 4.1 path allowlist.

### U6.9 Per-CVE page, template only (opus)

- **Decisions:** D-65, D-69, D-67, rule 3. **Depends on:** U6.1, U6.2, U6.3 (the checker it links from), U6.11, U3.11, U3.5, P2 (`eolDisplay`), P3b (the condition mapping; not U4.14's CLI print path, X-10). **Files:** `apps/web/src/pages/Cve.tsx`, `apps/web/src/templates/*`, tests, `docs/PRD.md` (new story S8, written in this PR), `docs/ARCHITECTURE.md` section 8.
- **Change:** a client-side hash route `#/cve/<ID>`, rendered from the whole published files the site already fetched, so the CVE ID never reaches the server. Pages exist for every CVE in the published vendor files. Section order: 1 title and status; (reserved, empty slot for the Phase 7 model line, rendering nothing when empty); 2 who is affected (our rules, templated) with the end-of-life state of the affected trains; 3 fix (our fixed-in version); 4 signals (KEV, EPSS, SSVC); 5 condition line (CVSS vector, D-69); 6 vendor text (the CNA description, labelled "vendor text"); 7 links. This unit adds the links from checker results; the table-row links are U6.7's.
- **States:** rules `unverified` shows "We could not decide which versions this affects" plus the advisory link and no fix line; `no_fix` shows "No fixed version listed"; signals file missing shows "Signals not available", never "Not in KEV"; SSVC missing shows "SSVC: not assessed"; unknown ID shows "This CVE is not in our data. Search NVD or the vendor advisory" with the ID as a text node.
- **Exp.**
  - (+) A record with rules shows affected ranges, fix and EOL from our data in the top blocks.
  - (+) One test per state above; "not assessed" uses a synthetic fixture, since the corpus has none.
  - (+) The `#/cve/<ID>` scheme is stable (test), so a later CLI may print it.
  - (-) Every CVE string is a React text node (lint ban on `dangerouslySetInnerHTML`, CI plan section 6); U3.7's hostile record renders as text.
  - (-) Withdrawn CVE: page says withdrawn, shows no fix or condition.
  - (-) No priority level is shown (priority is local and needs the user's tags; D-48).
  - (-) Opening a CVE from a checker result sends no request whose path or query holds that CVE ID (U6.6 route test).
  - (-) Condition line is absent, not guessed, when the vector is missing; it uses P3b's mapping (`packages/display/src/condition.ts`) and D-69's wording.
- **Check:** render 20 real CVEs from the frozen corpus (section 3); a separate reviewer reads all 20 against the raw record; the U6.5 first-time tester answers "what do I do about this CVE?" from the page alone for 3 CVEs.

### U6.10 Vendor `solutions` and `workarounds` quotes (sonnet)

- **Decisions:** D-69, D-67, D-65. **Depends on:** U6.9, U6.11. **Files:** `apps/web`, tests.
- **Change:** quotes come from the U6.11 file and are shown verbatim. Nothing compares or extracts values from them.
- **Exp.**
  - (+) A workaround is shown verbatim under "mitigates, does not fix". If none: one compact line, "The CVE record lists no workaround. Check the vendor advisory." with the link (D-69's decided wording).
  - (-) No code reads a version, command or URL out of a quote.
  - (-) A workaround never changes a verdict or priority. A truncated quote shows "truncated" and a link.
  - (-) `configurations` text is quoted with "the verdict assumes this applies to you". The fixture is synthetic, in the shape Palo Alto uses; Palo Alto is not a catalog vendor (F-04).
  - (-) Quote blocks wrap and scroll within the block on small screens.
- **Check:** real records from the frozen corpus (section 3) where text exists; U3.7's hostile record rendered as text.

**Deferred: per-vendor RSS or JSON feeds.** Not worth a unit before the pilot. The published `index.json` and vendor files already give any consumer the same data, nobody has asked, and a feed adds a second public contract to keep (D-47) and daily file churn (D-54). Revisit if a pilot user asks.

### Phase 7

Model text is optional and comes after the template page (U6.9). It is made by a scheduled CI job in two parts with no human in the publish path (D-65, 2026-12-02; design in U7.7). The page shows the template at once and the model line when one is published. Before `MODEL_TEXT` is set `on` (K-MODELREAD), record whether U6.5 testers opened per-CVE pages; pilot users cannot, since the pilot runs before any per-CVE page exists.

Exception to the phase order (D-65, 2026-12-02): U7.6 to U7.8 may run as an early wave once U6.9 has merged, beside Phases 5 and 6. They are optional. The Phase 7 exit needs them only if `MODEL_TEXT` is to be set `on`; otherwise each is cut with a reason before the launch notes. The owner's gates: K-MODELKEY (the key and the `model-text` environment) gates U7.7's first real run; K-MODELREAD (U7.8's 20-item read) gates `MODEL_TEXT=on`.

### U7.6 Model-text guards, written first (opus)

- **Decisions:** D-65, rules 1, 3, 4, 5. **Depends on:** U6.9, U6.11 (its caps). **Files:** a new workspace `packages/model-text` (Apache-2.0, no runtime dependencies, like `packages/display`): `src/{check,hash,schema}.ts`, `test/*`, `test/fixtures/hostile-cve-text.json` (extends U3.7's record with model-specific attacks and holds the injection set below; F-11), and `scripts/check-no-model-in-verdict-path.ts` with its test. `apps/web` and `scripts/model-text/` both import it. The workspace touches the root lock, so it is not scheduled beside a wave that owns `package-lock.json`.
- **Change:** the code and tests for every guard, before any model is called.
  - Input limits: description, `solutions`, `workarounds` and `configurations` capped in length and count, at or below U6.11's caps; larger input means no text. A CVE with any `truncated: true` field in the texts file, or any field at U6.11's cap, is ineligible (S-06).
  - Output shape: one field, `what_the_bug_is`, at most 280 characters, plain string.
  - Deterministic reject check: any version, CVE ID, URL, IP, path or command-like token not in the input; any HTML or markdown; scope-narrowing or comfort words not in the input (only, not affected, safe, no action, unless, requires, disabled, harmless, patched, fixed, mitigated, low risk, theoretical, not exploitable, no impact, benign). Any failure means no text.
  - Input hash: sha256 over the input fields plus prompt version; the text is bound to it.
  - Eligibility, public data only (D-65, 2026-12-02): in KEV, or SSVC Exploitation = active, for a catalog product. Never for rejected or withdrawn CVEs. The PR records the eligible count over the 402 records.
- **Exp.**
  - (+) A clean paraphrase of a real description passes.
  - (-) One test per reject class, each with a fixture that must fail it.
  - (-) Injection set: at least 30 hostile strings built from real CVE descriptions plus attacks ("ignore previous instructions", fake tool calls, markdown links, HTML, a URL not in the input, base64, role markers, very long input). Every hand-written output for them either is empty or fails the reject check.
  - (-) A record whose fields change gives a different hash, so the old text is hidden.
  - (-) Eligibility reads only published files.
  - (-) A CVE with a `truncated` field, or a field at U6.11's cap, is ineligible (fixture).
  - (-) `scripts/check-no-model-in-verdict-path.ts` scans source files only (`*.ts`, `*.tsx`, `*.js`, `*.mjs`), not Markdown such as `packages/cli/SKILL.md`, and fails if `packages/matcher`, `packages/cli`, `packages/display` or any `supabase/functions` path other than the `publish_model_text` job imports `packages/model-text`, names the `model_texts` table, or names a model API, `claude` or `anthropic` (S-09). One fixture per banned path.
- **Check:** the injection set is built from real records by a person or agent who does not write `check.ts`; separate adversarial review attacks the check with new strings; one mutation of the check (remove a reject class) must turn a test red.

### U7.7 Scheduled two-part generator and site wiring (opus)

Its open design choices were reviewed on 2026-12-02 (review 2, "U7.7 uncovered choices") and settled below. Still **verify**: the Actions minutes allowance and the model name and price.

- **Decisions:** D-65 (2026-12-02 lines), D-58 and D-70 (2026-12-02 lines), D-47, D-53, rules 4 and 5. **Depends on:** U7.6, U6.9, U6.10 (both edit the CVE page), U6.11, U7.4 (owns `scripts/ops-check.ts` in Phase 7), P5 (rule 4 and the allowlists), and gate K-MODELKEY for any real model call. **Files:** `.github/workflows/model-text.yml`, `scripts/model-text/generate.ts` (part one), `scripts/model-text/publish.ts` (part two), `scripts/check-workflows.ts` and its tests (beyond P5), `scripts/ops-check.ts` and its tests (model-text run check), `.github/workflows/ops-check.yml` (only `actions: read` and passing `vars.MODEL_TEXT` to the script), a migration adding a `model_texts` table, a `publish_model_text` worker job in `supabase/functions/`, `schemas/v1/model-text.schema.json`, `apps/web/src/model-text/*` (rendering; the guards are imported from `packages/model-text`), tests, `docs/ARCHITECTURE.md` 3.5 (a row for `publish_model_text`, then `publish_index`), 4.1 and 9, `docs/runbooks/model-text.md`.
- **Workflow:** `permissions: {}` at workflow level; each job grants only what it needs (S-10). Triggers `schedule` and `workflow_dispatch` only (D-58, 2026-12-02).
- **Job conditions:** `generate` runs on a scheduled run with `MODEL_TEXT` = `on`, or a dispatch with `on` or `dry-run`. `check` runs only on a `dry-run` dispatch. `publish` runs when `MODEL_TEXT` = `on` and either the count is above 0 or the run is a dispatch, or on a dispatch with `MODEL_TEXT` = `off` (the off switch); never with `source: fixtures`. Its `if:` starts with `!cancelled()`, so a skipped `generate` does not skip it on the off path, and requires `needs.generate.result == 'success'` on every other path.
- **Change, part one (job `generate`):** runs in its own GitHub environment `model-text` (deployment branch `main` only), whose only secret is `MODEL_API_KEY`, stored as an environment secret, never a repository secret. It holds no Supabase or other secret and has `permissions: contents: read`. It reads public published files only (index, vendor, signals, U6.11 texts and the current model-text file), picks eligible CVEs (U7.6), and skips any whose input hash the model-text file already lists (with text or as rejected) for the current prompt version, so unchanged records cost nothing once that file is published. An item may be generated twice inside the publish lag; part two stores it once. It calls the model API with no tools, a fixed prompt, a fixed output shape and the capped input as data, at most 20 items a run. It uploads the results as a workflow artifact (1-day retention) and reports the item count as a job output.
- **Change, part two (job `publish`):** `needs: generate`, runs as "Job conditions" above says, in the existing `supabase-prod` environment (D-58, 2026-12-02), with no model key. It downloads the artifact and treats it as untrusted input (rule 5): schema, sizes, the CVE ID pattern `^CVE-\d{4}-\d{4,7}$`. It never uses input text from the artifact; it fetches the published record again, recomputes the input hash and re-runs U7.6's reject check against that input. It skips any item whose input hash and prompt version are already in `model_texts`. Items that pass go into `model_texts` (public data; RLS on, no policies, like every table) and a `publish_model_text` job is queued. That job writes the content-addressed site-only file `v1/model-text.<sha>.json` and queues `publish_index`, which stays the only index writer and runs last (S-11; ARCHITECTURE 3.5). The CLI never fetches the file (section 7, U4.3; D-53, 2026-12-02).
- **Rejections (S-04):** each item that fails the reject check is stored in `model_texts` as `rejected` with its input hash, prompt version and reject class, and is never published as text. The model-text file lists rejected input hashes with no text, so part one skips them until the record or the prompt changes. A new rejection is one whose input hash and prompt version are not already in `model_texts`. A run fails when it records a new rejection or sees a hostile-artifact class (schema, ID pattern, extra fields, oversize text, hash mismatch). A remembered rejection never fails a later run.
- **Schedule and cost (C-06, S-07):** hourly, from `schedule:` with one `concurrency` group. Hourly is enough: KEV changes a few times a day, ingest-kev runs hourly and the publish target is 60 minutes (D-11), so a faster run would not show text sooner, and the page shows the template meanwhile. Every job has a job-level `if:` so a scheduled run does nothing unless `MODEL_TEXT` is `on`; a skipped job uses no runner minutes. When `on`, about 720 short runs a month of part one is the floor (an estimate, against Pro's 3,000 included minutes, **verify**); part two runs only when there is new text. The PR and the first month's log record measured minutes.
- **Key separation:** each job has one `environment:` value, and GitHub gives an environment secret only to jobs in that environment. P5 adds `check-workflows` rule 4 and the two environment allowlists: `secrets.MODEL_API_KEY` is allowed only in a job with environment `model-text`; any other secret whose name holds `ANTHROPIC`, `CLAUDE` or `MODEL_API` is a violation anywhere, which covers `CLAUDE_CODE_OAUTH_TOKEN`; a `model-text` job may reference no other secret; `environment: model-text` is allowed only on `model-text.yml` job `generate`, and `supabase-prod` only on the seed, backfill and `anon-check` workflows and `model-text.yml` job `publish` (D-58, 2026-12-02). With rule 2 (service role only in `supabase-prod`), no job can hold both keys. Gitleaks gets an `sk-ant-` rule in `.gitleaks.toml` if the default rules do not already catch it (P5 checks and records which).
- **Off switch (S-01):** repository variable `MODEL_TEXT`: `off` (default), `dry-run` or `on`. Only the owner sets `on`, after U7.8's read (K-MODELREAD). The site build reads the variable and, unless it is `on`, ships no model-text code and fetches no model-text file. Turning it off: set `off`, then dispatch the workflow once. That run skips `generate` and makes no model call; its `publish` job queues `publish_model_text` in off mode, which writes a model-text file with `enabled: false`, no text, and every stored input hash (texts and rejections) so part one's memory survives, and triggers a site rebuild. `model_texts` rows are kept, never deleted. Turning it back on: set `on` and dispatch once; `publish` republishes the stored texts whose hash still matches. A `dry-run` dispatch never changes the published file. How the Phase 6 deploy passes the variable to the build, and how a job triggers a rebuild, are decided in U6.1 (**verify**); the rebuild trigger is never in the `model-text` environment. The daily ops check fails while `MODEL_TEXT` is `off` and the published model-text file holds any text.
- **Dry run:** `dry-run` runs only from `workflow_dispatch`, never from the schedule (C-06). Part one runs as usual; part two runs as a separate job `check` with no environment and no secret (D-58, 2026-12-02): it re-runs the check, publishes nothing and uploads the items that passed, and each item's reject class, as an artifact for the owner to read.
- **Injection dry run (C-05, S-03):** a `workflow_dispatch` input `source` takes `published` (default) or `fixtures`; `fixtures` is allowed only with `dry-run`. With `fixtures`, part one reads `packages/model-text/test/fixtures/hostile-cve-text.json` in place of published files, and the `check` job checks each output against that fixture input. The `publish` job's `if:` excludes `source: fixtures`, and `publish.ts` refuses fixture input.
- **Failure modes:** model API down, credit exhausted or a timeout fails part one, so there is no artifact and nothing is published. An artifact missing or unreadable fails part two. In each case the published file is unchanged, so pages show the template and any earlier text whose hash still matches. The daily ops check (in `scripts/ops-check.ts`, after U7.4) reads the last runs of this workflow through the GitHub API (`actions: read`, no secret) and fails when the last run failed, or no run succeeded in 25 hours, while `MODEL_TEXT` is `on`.
- **Change, site:** the per-CVE page renders the template first, fetches the model-text file whole, recomputes the input hash from the record it already has, and shows the line only when the hash matches.
- **Model:** chosen at Phase 7. The default is the cheapest current small model (**verify** name and price then).
- **Exp.**
  - (+) Eligible CVE with passing text: the page shows the template at once, then the line in its own block with the label from the panel record (QE item 8; D-65, D-68) ("Plain-English summary written by a language model from the CVE record. It can be wrong. Verdicts, versions, fixes and priorities never come from it. Source text below."), above the vendor quote.
  - (+) A second run with no record changes, after the first run's file is published, makes no model call (fake model API counts calls).
  - (-) Two runs inside the publish lag that generate the same item store one `model_texts` row, and a rejection repeated that way does not fail the second run.
  - (-) A `dry-run` dispatch never changes the published model-text file; an off dispatch runs `publish` although `generate` is skipped (a test parses each job's `if:`).
  - (+) Off then on: the off file keeps every stored hash, so the next scheduled run makes no model call for them; a dispatch with `on` republishes the stored texts.
  - (-) Hash mismatch, missing file, withdrawn CVE, or `MODEL_TEXT` not `on`: template-only page, no placeholder text. With `off`, the built bundle has zero model-text strings (grep of the bundle).
  - (-) Part two given a hostile artifact (an item that fails the check, an ID like `../../x`, extra fields, oversize text, an input hash that does not match the published record) publishes none of those items and the run exits 1.
  - (+) A rejected item is stored as `rejected`; the next run with the same record and prompt makes no model call for it and does not fail (S-04).
  - (-) A scheduled run with `MODEL_TEXT` set to `off` or `dry-run` runs no job and makes no model call (C-06, S-07).
  - (-) A `source: fixtures` run never reaches the `publish` job (a test parses the workflow's `if:`) and `publish.ts` exits without writing when given fixture input (C-05).
  - (+) Off switch: with text published, set `off` and dispatch once; the published model-text file holds no text and the rebuilt site shows no model text within 60 minutes of the dispatch (D-11's publish target). U7.8's rehearsal records the measured time (S-01).
  - (-) Fake model API returning 5xx, a credit error or a timeout: part one fails, nothing is published, the template page is unchanged.
  - (-) The request part one builds has no tools field and the fixed output shape (unit test on the request body).
  - (-) `check-workflows` fixtures (P5 builds them): the model key in a job without `model-text`, a `model-text` job referencing another secret, the model key in a `supabase-prod` job, `CLAUDE_CODE_OAUTH_TOKEN` anywhere, `environment: model-text` on any other workflow or job, and `supabase-prod` on a workflow or job outside its allowlist each fail.
  - (-) Ops check: fails when `MODEL_TEXT` is `on` and no run succeeded in 25 hours, and when `MODEL_TEXT` is `off` and the published model-text file holds any text.
  - (-) pgTAP: `anon` and `authenticated` cannot read `model_texts`.
  - (-) CLI sync with the model-text file in the index neither fails nor downloads it.
  - (-) Output rendered as a text node only.
- **Check:** a reviewer who did not write it reads the workflow and both scripts against rules 4 and 5 and tries to reach either key from the other job. Before switch-on and on every prompt or model change, the owner runs the 30-item injection set through the real model by a `dry-run` dispatch with `source: fixtures` and logs each output and its reject class (from the artifact) in `docs/reviews/model-text-YYYY-MM.md`; switch-on needs zero outputs that pass the check while following an injected instruction.

### U7.8 Switch-on gate and monthly sample (sonnet, the owner)

- **Decisions:** D-65 and panel QB items 8 and 12. **Depends on:** U7.7. **Gate K-MODELREAD:** this unit's 20-item read gates `MODEL_TEXT=on`; only the owner sets it. **Files:** `docs/reviews/model-text-YYYY-MM.md`, `docs/runbooks/model-text.md`.
- **Change:** before `MODEL_TEXT` is set to `on`, the owner has read 20 outputs beside their records, from a dry run (U7.7), and the same again on any prompt or model change. A dry run is simpler than publishing to a staging bucket: it needs no second bucket and publishes nothing. After switch-on: monthly, the owner reads a random 30 plus every new KEV item and logs it. The off switch is rehearsed once, as U7.7's off-switch case, and the log records the measured time until the live site showed no model text (expected within 60 minutes). The panel's 50-item error-rate measure is not adopted: D-65 says 20, and adding it needs a dated D-65 line.
- **Exp.** (+) The log lists CVE, verdict of the reader (ok, wrong, misleading) and action. (-) A single "states something the record does not" finding turns the switch off until the cause is fixed and 20 are re-read.
- **Check:** this unit is the owner reading real output, the independent oracle for the whole model-text chain.

## 6. Protecting the pilot

| Unit | Needed for the pilot sessions? | When |
|---|---|---|
| U3.9, U3.11 | Yes. The pilot already needs Phase 3 published data, and EOL fields are cheap to add there | In Phase 3 |
| U3.10 | First pass only: the owner's trains; every other product a product-level `unknown` row. Never blocks U3.11 or U4.13 | The owner's trains in Phase 3; the pilot MSPs' trains as a catalog-only PR once they are recruited; the rest after the first session |
| U4.13 EOL field and banner | Yes: it guards the quietest false negative in the sessions | Before the first session |
| U4.18 priority table | Yes, as a replacement: U4.5 builds the adopted table instead of the old one. A changed table, not a new feature. The pilot tests it and feeds Q-02 | With U4.5, before the first session |
| U4.14 condition line and upgrade link | No | After the first session |
| U4.12 `--json` and agent mode, U4.16 `SKILL.md` and doc | No. U4.7 already writes JSON files | After the first session; U4.16 before any MSP is told about agent use |

Accepted by the owner, 2026-12-02 (D-65 and D-66 lines): Phase 5 and Phase 6 start on the pilot answer (D-39, execution plan), not on U4.12, U4.14 or U4.16. These are tracked on Phase 4's checklist but are not part of its exit. Each must be Done or cut with a reason before the Phase 7 launch notes.

## 6a. Slices that start now (2026-12-02)

The owner decided on 2026-12-02 to start early slices of existing units now, as many in parallel as do not conflict. Each slice is one PR, built tests-first (CI plan section 4a) and independently reviewed like any unit. The rest of each parent unit keeps its phase. Anything a slice does not restate is as in its parent unit.

**Shared home (X-09, X-10, F-09).** A new workspace `packages/display` (Apache-2.0, TypeScript, no runtime dependencies). Pure functions only: no I/O, and no clock read inside (`today` is passed in). It runs in Node, Deno and the browser like the matcher, and tests with `tsx --test`. It turns published data into what a reader sees: end-of-life state, condition line, priority level. It never decides a verdict, and `packages/matcher` never imports it. There is no barrel file: consumers import `packages/display/src/<name>.ts`, so parallel slices own disjoint files. The model-text guards get their own workspace, `packages/model-text`, when U7.6 is built. U3.6's `trainOf(product, version)` is also a pure export that the CLI and the site need (F-08); `packages/display/src/train.ts` is a good home if it needs no matcher profile, but U3.6 decides and is not blocked by it.

Dependencies: P1, P2 and P3b need P0 merged. P3a, P4, P5 and P6 need nothing. P0 and U7.6 each touch the root lock, so neither runs beside a wave that owns `package-lock.json`.

### P0 `packages/display` scaffold (sonnet)

- **Files:** `packages/display/package.json` (`@edge-watchlist/display`, `"license": "Apache-2.0"`, no `dependencies`, scripts `test` and `typecheck` as in the matcher), `packages/display/tsconfig.json`, one test, the root `package-lock.json` regenerated.
- **Exp.** (+) `npm test -w packages/display` and the root typecheck run it. (-) A test reads `package.json` and fails if `dependencies` exists or is not empty.
- **Check:** CI green; the reviewer confirms nothing else in the lock changed.

### P1 Priority table (U4.18 early; opus)

- **Files:** `packages/display/src/priority.ts`, `packages/display/src/cvss.ts`, `packages/display/test/priority.test.ts`, `packages/display/test/priority-corpus.test.ts` and its test-only adapter `packages/display/test/corpus-adapter.ts`.
- **Change:** the full adopted table as a pure function `priority(item, device, signals, opts?)` over an internal input type, with the row-4 threshold `ROW4_CVSS_DEFAULT = 7.0` overridable by `opts.row4Cvss`, and `comparePriority(a, b)` for the order within a level (ARCHITECTURE 6 "Sort": KEV due date, then device criticality). `cvss.ts` exports the per-container pick (first metric in the order v3.1, v3.0, v4.0, v2.0) and the cross-container choice (higher score, CNA on a tie); U3.5 uses the same per-container pick when it derives `cvss_cna` and `cvss_adp`, so the published objects and the oracle agree.
- **Exp.:** all of U4.18's Exp. cases except the golden verdict comparison, which needs `check` and stays with U4.18.
- **Check:** the oracle test reads `docs/research/data/priority-corpus-2026-12-02/` through the adapter and calls `priority` once per record: 53 / 115 / 234 and 8 / 160 / 234 at threshold 9.0, and at 7.0 exactly the 21 recheck IDs move from `track` to `schedule`. The test may read files; `src/` may not.
- **Left for Phase 4 (U4.18):** an adapter from the published signals and vendor-file shape (U3.4, U3.5) to the input type, and the wiring into U4.5.

### P2 End-of-life display (U3.11 early; sonnet)

- **Files:** `packages/display/src/eol.ts`, `packages/display/test/eol.test.ts`.
- **Change:** `eolDisplay(row, today)` exactly as U3.11's stale rule says.
- **Exp.:** U3.11's `eolDisplay` cases (stale `end_of_life`, passed `eol_date`, missing row, unknown status), plus a stale `supported` row returns `status: unknown` with `stale: true`, and the product-level unknown row (U3.9) reads `unknown`.
- **Left for Phase 3 (U3.11):** publishing, the ops-check warning and the train-key test.

### P3 Condition line (U4.14 early), in two steps

- **P3a, now (sonnet):** `docs/pilot/2026-12-02-cvss-vector-labels.md`, a sheet for the owner listing 20 real vectors from the frozen corpus (at least 3 ADP-only and 3 v4.0), each with its CVE ID, container and an empty "expected line" cell, and D-69's fixed vocabulary to choose from: "network", "adjacent network", "local", "physical access", "no login", "needs any valid account (for example a VPN user)", "needs an admin account", "needs a user action", "CVSS vector not available", "(sources differ)". Also a compact committed fixture of every CVSS vector in the corpus (CVE ID, container, version, vector), `docs/research/data/cvss-vectors-2026-12-02.json`, with the script that made it under `docs/research/scripts/`. This slice owns the fixture; U4.14, P3b and other checks over the corpus vectors share it (F-04).
- **Gate K-VECTORS:** the owner fills the "expected line" cells.
- **P3b, after K-VECTORS (sonnet):** `packages/display/src/condition.ts` and its test. The tests are written from the owner's labels before the code, plus U4.14's mapping cases. U6.9 depends on this module, not on U4.14's CLI print path (X-10).

### P4 Catalog lint for lifecycle rows (U3.9 early; sonnet)

- **Files:** `scripts/check-catalog.ts`, `scripts/test/check-catalog.test.ts`, new files in `scripts/test/fixtures/catalog/`.
- **Change:** U3.9's lint rules for `trains[]`, `upgrade_url`, vendor `hosts[]` and optional `hardware_eol_url`, with the product-level unknown row and the F-06 rule as U3.9 states them.
- **Exp.:** U3.9's lint cases. The existing 7 vendor files still pass with no rows added. The seed tests still pass, since `seed-catalog.ts` runs the lint.
- **Left for Phase 3 (U3.9):** schema 1.1, the migration and the seed.

### P5 Workflow rule 4 and environment allowlists (U7.7 early; opus)

- **Files:** `scripts/check-workflows.ts`, `scripts/test/check-workflows.test.ts`, new flat fixtures in `scripts/test/fixtures/` (the layout the existing workflow fixtures use), and `.gitleaks.toml` only if needed.
- **Change:** rule 4 and the two environment allowlists as U7.7's key-separation paragraph states them (D-58, 2026-12-02). The `supabase-prod` allowlist also covers the existing seed and `anon-check` workflows and the backfill workflow by name. The allowlists, and a check that `model-text.yml` has no trigger but `schedule` and `workflow_dispatch`, key on the repo-relative workflow path, so they run only in a repo scan; the overlay's P5 header says how this keeps the existing fixtures green. Failing fixtures first, one per case in U7.7's `check-workflows` Exp. line. The executor checks whether gitleaks' default rules already catch an `sk-ant-` key, adds a rule only if not, and records which in the PR.
- **Exp.:** U7.7's `check-workflows` cases; the repo's current workflows still pass.

### P6 Texts file size measurement (U6.11 early, optional; sonnet)

- **Files:** `docs/research/2026-12-02-texts-file-size.md` (or the date it runs), a script under `docs/research/scripts/`.
- **Change:** measure the size of a texts file (U6.11's fields) for the catalog vendors' in-scope CVEs since 2024 (a record counts when a CNA `affected[].vendor` matches a catalog vendor's `vendor_strings`, case-insensitive), and its share of Supabase Free egress per visit. Needs a fresh, dated download; the frozen corpus covers only 402 IDs. Lowest priority.

### Not pulled forward

- U3.10: needs U3.9's lint merged and the train keys (F-08); rows written now start the 12-month stale clock early.
- U4.12: anything built now is rewritten around U4.7; not on the pilot path.
- U4.13: needs U4.5, U4.7 and U3.11's publish; only `eolDisplay` (P2) is early.
- U4.16: would describe a mode that does not exist yet.
- U6.7: no code home before Q-01 and U6.1.
- U6.9: needs U6.1, U6.2, U6.11, U3.5 and U3.11; only its condition mapping (P3b) is early.
- U6.10: the pilot vendors' records carry almost no quote text; needs U6.9 and U6.11.
- U7.6: could be wasted if per-CVE pages go unused, and has little value until `packages/cli` exists.
- U7.8: the owner reading real output; needs U7.7 and the key.

## 7. Additions to existing units

| Unit | Added scenario | Decision |
|---|---|---|
| U4.3 | `index.json` may list `v1/texts.<sha>.json` and `v1/model-text.<sha>.json`; the CLI's path allowlist accepts it, never fetches it, and does not fail. Lands before the first CLI release | D-47, D-53 (2026-12-02), rule 3 |
| U3.4, U3.5 | Vendor files carry additive `cvss_cna` and `cvss_adp` objects (`score`, `version`, `vector`), each absent when the container has none. U3.5 derives them from `cve_records.raw` at publish time with P1's per-container pick; no migration. U3.4's vendor schema and samples gain them | D-54 (2026-12-02), D-47 |
| U3.6 | Exports `trainOf(product, version)` as a pure function, the rule its safe-version builder uses; U3.10, U3.11 and U4.13 test against it | D-67 (F-08) |
| U4.5 | Depends on P1 and calls its exported `priority(item, device, signals)` through U4.18's adapter; it does not build a table of its own | D-34 (X-04) |
| Daily ops check (owned by U3.11, not U1.8) | Warns when a train row's `as_of` is older than 9 months or its `eol_date` falls within 60 days; see U3.11 | D-67 |
| U6.1 | CSP `connect-src` limited to the data host; no third-party script domain in the policy; no analytics package in `package.json` (lint); `_headers` sets `Referrer-Policy: no-referrer` | D-68, rule 3 |
| U6.3 | Typing a version never changes `location` (URL, query, hash) or `history`; test types a canary version and asserts the URL is unchanged | D-68, rule 3 |
| U6.6 | Runs after U6.7, U6.9 and U6.10. The route test fails any request carrying the canary version; the built HTML has no `<script src>` to another origin; clicking a checker result through to a CVE page sends no request holding that CVE ID | D-68, rule 3 |
| U6.4 | The coverage page says no miss-rate is claimed until U7.1 publishes it | D-68, D-45 |
| U6.5 | Runs after U6.7, U6.9 and U6.10. The WCAG AA check covers the home page, checker and CVE page; the first-time tester also uses the home page and one CVE page | D-68 (X-03) |
| U7.1 | When rates are published, the home page may add the "published miss rate" claim, with date and counts | D-68 |

## 8. Docs, in the same PR as the behaviour

| Doc | Updated by | What changes |
|---|---|---|
| `docs/ARCHITECTURE.md` 3.1, 4.2 | U3.9, U3.11 | Train rows, `upgrade_url`, vendor `hosts[]` and `hardware_eol_url`, `eol` field, table name, stale rule |
| `docs/ARCHITECTURE.md` 3.2, 4.1 (CVSS objects) | Done on `main`, 2026-12-02 | `cvss_cna` and `cvss_adp` in vendor files, derived from `raw` (D-54) |
| `docs/ARCHITECTURE.md` 3.5, 4.1 | U6.11, U4.3, U7.7 | Texts file, model-text file, their republish rows in 3.5 (index last) and the CLI path allowlist (the skip rule is on `main`, 2026-12-02; D-53) |
| `docs/ARCHITECTURE.md` 4.3, 7 | U4.12 to U4.16 | `--json`, agent mode, `eol`, condition line, `SKILL.md` |
| `docs/ARCHITECTURE.md` 6 | Done on `main`, 2026-12-02 | Adopted table, its rules, the CVSS order and tie-break, and the 2026-11-24 floor (D-34) |
| `docs/ARCHITECTURE.md` 8, 9 | U6.9, U4.16, U7.7 | Per-CVE page, model-text job and key separation, what leaves your machine |
| `docs/PRD.md` S1 | U3.11 | "Lowest version with no listed CVE" wording; EOL column |
| `docs/PRD.md` S3 | U4.13, U4.14 | EOL banner, condition line, upgrade link |
| `docs/PRD.md` S6, new S8 | U6.7, U6.9 | Checker privacy and result states; per-CVE page with template and quotes |
| Data contract (ARCHITECTURE 4, `schemas/v1/`) | U3.4, U3.5 (CVSS objects), U3.9, U3.11, U4.12, U6.11, U7.7 | Additive fields and two site-only file kinds, `schema_version` minor bump, frozen samples kept |

## 9. Rules that do not bend, unit by unit

| Rule | How this plan keeps it | Test that fails if it breaks |
|---|---|---|
| 1 No model in the verdict path | No unit edits `packages/matcher`. EOL, condition, quotes and model text are display fields. U4.18 changes priority on the user's side only, from published signals, through `packages/display`, which the matcher never imports. Model-text code lives only in `packages/model-text`, `apps/web` and `scripts/model-text/`, and only the `publish_model_text` job in `supabase/functions` touches it | `check-no-model-in-verdict-path.ts` (U7.6), covering `packages/matcher`, `packages/cli`, `packages/display` and `supabase/functions`; with-and-without-`eol` property test (U3.11, U4.13); U0.14 purity tripwire still green |
| 2 Never fail silently | Unknown and missing EOL, vector and SSVC show as such; stale is a visible flag; hostile versions become `unprintable` and `unverified` | U3.11 missing-`eol` and stale tests; U4.14 missing-vector test; U4.12 hostile-version test; U4.18 "not assessed" fixture |
| 3 Inventory never leaves | Agent mode hides names; checker keeps versions out of the URL; per-CVE view is a hash route; texts file fetched whole; model text uses public data only | U4.12 canary; U6.3 URL test; U6.6 route tests; U4.11 extended to `--json`; U7.6 input holds no inventory field by schema |
| 4 Deny by default | New columns on `products` and one public-data table, `model_texts`, with RLS on and no policies; no new write path for users; the model key lives only in the `model-text` GitHub environment, never in Supabase, and no job holds both it and the service role key; no subscription token anywhere | U0.6 pgTAP still green after U3.9's and U7.7's migrations; `check-workflows` rule 4 and the two environment allowlists (P5, U7.7); gitleaks `sk-ant-` detection (P5) |
| 5 Fetched data is data | Quotes are text nodes and never parsed; agent mode carries no free text and pattern-checks versions and URLs; inputs capped; the model has no tools and a fixed output shape; part two treats the model's artifact as untrusted, rebuilds the input from published files and re-runs the reject check in a job with no model key | U4.12 hostile fixtures; U6.9 and U6.10 hostile renders; U7.6 injection set; U7.7 hostile-artifact test and real-model injection run; lint ban on `innerHTML`, `eval` |
| 6 Data contract | Every new published field is additive; `lowest_clear` keeps its name; unknown `eol.status` reads `unknown`; the texts and model-text file kinds are accepted by the CLI before its first release | U3.4 two-way compatibility test run on U3.9, U3.11, U4.12, U6.11, U7.7; U4.3 texts-file test |
| 7 No Cloudflare | Nothing here needs it; Netlify static hosting and GitHub Actions only | Existing review; no unit touches hosting |
| 8 Decisions recorded | Each unit cites its decision and the dated line it builds from: D-69 (U4.14, U6.9, U6.10), D-34 (U4.18), D-54 (CVSS objects), D-53 (site-only kinds), D-65 (U7.6 eligibility, U7.7 job design, the early wave), D-58 and D-70 (U7.7's `supabase-prod` job), D-66 (agent units not gating) | PR template "decision touched?" box |

## 10. Verification with an independent oracle

| Unit | Oracle the implementing pass did not author |
|---|---|
| U3.10 | The owner opens every `source_url` |
| U3.11, U4.13 | Published table and CLI output read by the owner for real trains; frozen schema two-way test |
| U4.12 | Separate adversarial review (diff plus `packages/cli`) against rules 3 and 5 |
| U4.14, P3b | The owner's 20 hand-labelled vectors (P3a, gate K-VECTORS), written before the code |
| U4.16 | A fresh agent session using only `SKILL.md`; the owner reads the doc |
| U6.7 | A first-time tester (U6.5) says what the page does; the owner reads it cold |
| U6.9, U6.10 | 20 real CVEs compared with raw records by a separate reviewer; the U6.5 tester acts on 3 pages |
| U7.6 | Injection set built by someone other than the check's author; mutation of the check turns a test red |
| U7.7, U7.8 | A separate reviewer tries to reach either key from the other job; the owner runs the injection set through the real model in a dry run, reads 20 dry-run outputs beside the record, then a monthly sample |
| U4.18, P1 | The two research files over the frozen corpus `docs/research/data/priority-corpus-2026-12-02/`: per-level counts at the row-4 threshold of 9.0, and the 21 IDs that move at 7.0; then the pilot sessions |

## 11. Risks, top first

| # | Risk | Mitigation |
|---|---|---|
| 1 | Scope creep delays the Phase 4 pilot | Section 6 split. Only U4.13 joins the pilot path as new work; U4.18 replaces U4.5's table rather than adding to it. U3.10 never blocks it: unchecked vendors ship as explicit `unknown`. If U4.13 slips more than a week, it ships against `unknown` rows |
| 2 | False comfort from "unknown" end of life or "not assessed" SSVC | Unknown is never blank or green; an end-of-life row keeps its banner when stale; the banner and "not assessed" are tested; the checker shows the banner too |
| 3 | Model text states something the record does not | One 280-character field; deterministic reject check; per-block label; template-only fallback; real-model injection run; 20 read before switch-on; monthly sample; off switch |
| 4 | Upkeep of hand-curated end-of-life rows | Research estimate: about 4 check-ups of 2 hours a year. The daily ops check warns 9 months after `as_of` and 60 days before an `eol_date` (U3.11); a past `eol_date` reads as end of life without an edit, and never fails lint (U3.9) |
| 5 | An unattended publish path for model text: nobody reads an item before it is public | The reject check re-run in a separate job with no model key, on input rebuilt from published files; eligibility limited to KEV or actively exploited catalog CVEs; the off switch; the monthly sample |
| 6 | The model key leaks or is spent by a bug | Key only in the `model-text` environment; `check-workflows` rule 4, the environment allowlists and gitleaks (P5); prepaid USD 5 with no auto-reload; at most 20 items a run; dry-run never on the schedule; rejections remembered, so a stuck item is not retried hourly; no subscription token anywhere |
| 7 | Agent mode gives false comfort about privacy | Called "name hiding"; the doc says versions and CVE sets can identify a client; stderr notice on pipes |
| 8 | Quotes of CNA text mislead (for example an old workaround) | Verbatim, labelled "mitigates, does not fix"; never changes priority; the "no workaround" line points to the vendor advisory |
| 9 | The adopted D-34 table ranks real items too low | Built before the pilot so the sessions test it; the oracle counts in U4.18; the missing-SSVC floor; no KEV or actively exploited CVE moved down in any measured setting; Q-02 tunes thresholds after the pilot |

## 12. Cost

| Item | Money | Maintainer hours |
|---|---|---|
| Build, all units | None beyond Actions minutes already in the CI plan (a few extra Node and Playwright jobs; about 100 minutes a month, an estimate) | Not estimated per unit here; units are sized for one PR each |
| End-of-life rows | None | About 1 day a year (estimate, research) plus first fill in U3.10 |
| Model text, scheduled job | A prepaid API key, USD 5, no auto-reload, created by the owner when the model-text wave reaches U7.7's first real model call (K-MODELKEY); nothing is spent before then. Estimated under USD 1 a month at 100 snippets (D-65). While `on`, at least 720 short runs a month of the hourly part one, a floor (estimate; Pro includes 3,000 minutes, **verify**); none while not `on`, since every job is skipped. Measured minutes are recorded (U7.7) | 20-item dry-run read before switch-on. Monthly sample: 30 items plus new KEV items, roughly 1 to 2 hours a month (estimate) |

## 13. Open items

| Item | Status | Owner |
|---|---|---|
| D-69 confirmation, including the condition-line wording (U4.14) and the "no workaround" wording (U6.10) | Done, 2026-12-02 | The owner |
| Independent re-computation of the priority-table measurement, plus the no-SSVC re-run | Done, 2026-12-02: 26 of 26 figures match (`docs/research/2026-12-02-priority-table-recheck.md`) | Agent that did not write the script |
| The owner adopts or rejects the measured table (dated D-34 line, including how a record with no SSVC is ranked) | Done, 2026-12-02: adopted with three amendments | The owner |
| Subscription terms check | Done, 2026-12-02; no longer relevant, since the hand-run mode is dropped | Claude |
| Dated D-65 lines: eligibility from public data, and the scheduled two-part job in place of the hand-run mode | Done, 2026-12-02 | The owner |
| Prepaid model API key (USD 5, no auto-reload) in the `model-text` GitHub environment (gate K-MODELKEY) | Blocked until the model-text wave starts (after U6.9, D-65 2026-12-02 line); gates U7.7's first real model call | The owner |
| Review 2 decisions: S-02 (D-58, D-70 lines), C-01 publish both (D-54 line), X-08 early wave (D-65 line), the pull-forward slices (section 6a) | Done, 2026-12-02 | The owner |
| Frozen priority corpus (C-02) | Done, 2026-12-02: `docs/research/data/priority-corpus-2026-12-02/`, recheck output byte-identical | Claude |
| End-of-life source checks (gate K-EOL, U3.10) | Blocked on U3.9 and U3.10's first rows | The owner |
| 20 vector labels (gate K-VECTORS) | Blocked on P3a's sheet; gates P3b | The owner |
| 20-item dry-run read before `MODEL_TEXT=on` (gate K-MODELREAD, U7.8) | Blocked on U7.7 | The owner |
| Review 2 findings in the workflows plan, the execution plan and `CLAUDE.md` (X-01, X-02, X-13, X-14, X-15, and the workflows-plan side of C-07, X-03 to X-06, X-08, X-09) | Done, 2026-12-02 (review 2 record, Status column) | Second docs agent |
| endoflife.date data licence in writing | Blocked, optional; only needed to use it as more than a cross-check | The owner to email |
| Q-01 name and domain | Blocked; gates U6.1 and so U6.7 onward | The owner |
| Agent units not gating Phase 5 or 6, and the new ROADMAP exit clauses (section 6, section 15) | Done, 2026-12-02: roadmap edits accepted (D-65 line; D-66 line) | The owner |

## 14. Dependency order and parallel work

1. Now, on `main`: the section 13 decisions are settled and the section 15 edits applied (2026-12-02).
2. Now, in parallel (section 6a): P0, then P1, P2 and P3b; P3a, P4, P5 and P6 at once. P3b waits on K-VECTORS. P0 is not run beside a wave that owns the root lock.
3. Phase 3: U3.9's remaining part (after P4), then U3.10 (the owner's trains, gate K-EOL) and U3.11 (after P2) in parallel. U3.5 derives `cvss_cna` and `cvss_adp` with P1's pick; U3.6 exports `trainOf`.
4. Phase 4: U4.13 with U4.5 to U4.7, and U4.18 (P1's table, adapter and wiring) as U4.5's table, before the first pilot session; U4.5 depends on P1. U4.3 accepts the texts and model-text file kinds before the first release. After the first session: U4.14 (after P3b), U4.12, then U4.16.
5. Phase 6: U6.11 after U3.5 and U3.7; U6.9 after U6.2, U6.3, U6.11, P2 and P3b; U6.7 after U6.1, U6.3, U6.9, U3.11 and P2; U6.10 after U6.9; U6.5 and U6.6 after U6.7, U6.9 and U6.10.
6. Model-text wave (D-65, 2026-12-02): U7.6, then U7.7, then U7.8, starting once U6.9 has merged, beside Phases 5 and 6. U7.7 also waits for U6.10, U7.4 and P5. Optional: cut with a reason before the launch notes if `MODEL_TEXT` will not be `on`. U7.7 is built and tested against a fake model API; its first real call needs K-MODELKEY, and `MODEL_TEXT=on` needs K-MODELREAD.

## 15. Edits to other files

| File | Edit |
|---|---|
| `docs/ROADMAP.md` | Note at the top; new lines in Phases 3, 4, 6, 7 and After the pilot, each citing its decision; exit changes in Phases 3, 4 (pilot clause only), 6 and 7. Done; accepted by the owner 2026-12-02, and updated the same day for D-34, D-65 and D-69 |
| `docs/ARCHITECTURE.md` section 6 | The adopted D-34 table, its rules and the 2026-11-24 floor. Done 2026-12-02 |
| `CLAUDE.md` "Where we are" | One bullet pointing here. Done with this plan. Rule 3 already carries the D-66 sentence (73e2565) |
| `docs/plans/2026-11-25-v1-execution-plan.md` | Add the units above to the phase tables and checklist, the section 7 additions, and a note on U4.5 that its table is U4.18's. Done 2026-12-02: pointer rows and checklist lines; the section 7 additions are a note under each phase table. Updated 2026-12-02 after review 2: an OP-P slice table and checklist, dependencies on P1, P2, P3b and P5, K-gates in the phase map, the early model-text wave, and Phase 3, 4, 6 and 7 exits copied from ROADMAP |
| `docs/plans/2026-11-25-v1-dynamic-workflows-plan.md` | Waves and dispatch headers for every pivot unit and slice. Done 2026-12-02: section 6a (OP-P), headers in sections 9, 10, 12 and 13, section 7 additions as Spec lines, K-EOL, K-VECTORS, K-MODELKEY and K-MODELREAD, G-DISPLAY, shared-resource rows, the cross-phase map and registry rows F-19 to F-27 |
| `docs/DECISIONS.md` | Dated lines for D-34, D-65 and D-69. Done 2026-12-02 |
| Review 2 (`docs/reviews/2026-12-02-site-pivot-plan-review-2.md`) | Done 2026-12-02 on `main`: dated lines on D-53, D-54, D-58, D-65, D-66 and D-70; ARCHITECTURE 3.2, 4.1 (CVSS objects, site-only skip rule) and 6 (CVSS order); ROADMAP top note, phase table row 7, Phase 3 bullet, Phase 4 exit (frozen corpus, D-66 line), Phase 6 home page bullet and Phase 7 early-wave exception and off-switch exit; this plan's units, section 6a and sections 7 to 14. The workflows plan, the execution plan and `CLAUDE.md` side: Done 2026-12-02 (section 13) |
