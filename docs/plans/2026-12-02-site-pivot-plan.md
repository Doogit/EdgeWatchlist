# Site pivot rollout plan

Status: **Proposed, 2026-12-02.** Reviewed 2026-12-02 by seven reviewers; findings and outcomes are in `docs/reviews/2026-12-02-site-pivot-plan-review.md`. Written from D-65 to D-69 and the panel record `docs/reviews/2026-12-02-site-pivot-panel.md`. D-69 is still Proposed and needs the owner's confirmation (section 13). Where this plan and `docs/DECISIONS.md` disagree, DECISIONS wins.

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
| Additive to the data contract (D-47): new fields and one new site-only file kind, added before the first CLI release (U6.11) | A change to local-first matching (D-38). No inventory, version or name leaves the user, and no server-side state is added |
| Phased so the Phase 4 pilot is not delayed (section 6) | A change to the pilot goal: real verdicts on real gear, 3 to 5 sessions, Q-02 answered |
| Model text on site pages only, as a labelled line the page can drop (D-65) | Model text in the CLI, in a verdict, a priority, a fix version or a published rule |

## 3. Sources and settled facts

- Decisions: D-34 (dated lines, 2026-12-02), D-45, D-47, D-48, D-54, D-65, D-66, D-67, D-68, D-69.
- Panel record, 2026-12-02: QA agents (D-66), QB model text (D-65), QC priority (D-34), QD lifecycle and remediation (D-67, D-69), QE site and pitch (D-68).
- Research: `docs/research/2026-12-02-site-pivot-research.md`. Facts used here: the pilot vendors' CVE records carry no workaround text (0 of 100 for Fortinet, SonicWall, Cisco, Netgate); hand-curated lifecycle rows cost about 4 check-ups of 2 hours a year (an estimate). The catalog has over 100 products across seven vendors.
- **Rule 3 wording: Done.** CLAUDE.md rule 3 already carries the D-66 agent sentence (commit 73e2565). No unit edits it.
- **Subscription terms check: Done, 2026-12-02.** Hand-run mode is the only pilot mode: Claude Code in non-interactive mode on the owner's own machine under his subscription, with the owner reviewing the output in a PR before merge. A subscription token in any CI job is ruled out (consumer terms restrict scripted access without an API key, and the token is tied to a personal account). If the project gets users: a paid API key in its own GitHub environment and a batch job, estimated at well under USD 1 a month at 100 snippets, with a USD 5 minimum purchase.
- **Priority-table corpus measurement: Done, not independently checked.** `docs/research/2026-12-02-priority-table-measurements.md` (script `docs/research/scripts/priority_table_measure.mjs`). Under the proposed five-row table, 149 of 402 CVEs move from "schedule" to "track" (166 in one setting); no KEV or actively exploited CVE moves down; KEV recall with the KEV flag hidden is the same for both tables (6 of 8 reach "act" when internet-facing, 8 of 8 reach at least "schedule"); for a device not marked internet-facing, "act" is KEV items only; all 402 records carry SSVC, so "not assessed" was never exercised. The owner has not chosen whether to adopt the table.

## 4. Principles

1. **Fields, not verdicts.** Everything new is a display field or a page. Nothing new feeds `evaluate()` or the priority level, except the D-34 table change, which is its own Blocked unit.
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

- **Decisions:** D-67, D-69, D-47, D-48. **Depends on:** U3.4 (schemas exist). **Files:** `catalog/vendors/*.json` (shape only), `schemas/v1/catalog.schema.json` (minor bump 1.1), `scripts/check-catalog.ts` and tests (U0.14's lint), a new migration at the next free number (never edit `0003_seed_catalog.sql`) adding `trains jsonb` and `upgrade_url text` to `products` and updating `seed_catalog()`, `scripts/seed-catalog.ts` and its tests, `docs/ARCHITECTURE.md` section 3.1.
- **Change:** each product may carry `trains[]` rows `{ train, eol_date | null, status: supported | end_of_life | unknown, source_url, as_of }` and an optional `upgrade_url`. The catalog seed writes both to the database so the publish job can read them. Hardware end of life is not modelled (D-67).
- **Exp.**
  - (+) A row with all fields passes lint and the schema, and the seed writes it to `products.trains`.
  - (-) A row with no `source_url` or no `as_of` fails lint, naming the file.
  - (-) A `source_url` or `upgrade_url` that is not `https` fails.
  - (-) An `as_of` in the future, a train listed twice for one product, or `status: supported` with an `eol_date` in the past fails.
  - (-) A catalog 1.0 sample still validates against the 1.1 schema and the 1.1 sample against the frozen 1.0 schema (U3.4's two-way test).
  - (-) pgTAP: `anon` and `authenticated` still cannot read `products` after the migration.
- **Check:** the frozen-schema two-way test; the existing pgTAP deny-by-default test; the owner reads one vendor file diff.

### U3.10 End-of-life train rows, pilot gear first (sonnet, the owner reviews sources)

- **Decisions:** D-67. **Depends on:** U3.9. **Files:** `catalog/vendors/*.json` only. **Owner for sources: [the owner]** checks each `source_url` page.
- **Change:** first pass: hand-written rows, each from the vendor's own page, for the trains the owner and the pilot MSPs run (asked before session 1). Every other product gets an explicit `unknown` row. The rest are filled after the first session. Per product, an `upgrade_url` from the vendor's own page where one exists. endoflife.date is a cross-check only (D-67).
- **Never blocks U3.11 or U4.13:** any vendor whose rows the owner has not checked ships as explicit `unknown` rows.
- **Exp.**
  - (+) Every catalog product has either train rows or an explicit `unknown` row.
  - (-) No row is copied from endoflife.date alone: each `source_url` and `upgrade_url` is on a vendor host (lint allowlist of vendor hosts, per vendor).
  - (-) A train with no vendor statement is `unknown`, never `supported`.
  - (-) A product with no `upgrade_url` is valid and prints nothing for it (U4.14).
- **Check:** the owner opens each `source_url` and confirms the date on the page.

### U3.11 Publish end-of-life fields and rename the table (opus)

- **Decisions:** D-67, D-68, D-47. **Depends on:** U3.9, U3.5, U3.6. **Files:** `supabase/functions/` publish code for `catalog.json` and `safe-versions.json`, `schemas/v1/*`, `scripts/` tests, `docs/ARCHITECTURE.md` 4.2, `docs/PRD.md` S1.
- **Change:** `catalog.json` carries the train rows and `upgrade_url`. Each safe-versions row gains `eol: { status, eol_date, source_url, as_of }`, copied from the catalog, additive. The table's public name is "lowest version with no listed CVE" in docs and in the `label` text; `lowest_clear` and `lowest_clear_kind` keep their names (D-47).
- **Stale rule:** computed by the reader from its own clock, never at publish time or in the matcher. A reader helper `eolDisplay(row, today)` returns `{ status, stale }`. `status` is `end_of_life` when the row says so or `eol_date <= today`; otherwise as published, and `unknown` when missing or unrecognised. `stale` is true when `today - as_of > 12 months`. End of life does not reverse, so an `end_of_life` row keeps its status and banner when stale; only a stale `supported` row reads as `unknown (stale)`.
- **Exp.**
  - (+) A train with a row publishes its `eol` object; the safe-versions row for it still follows U3.6's rules.
  - (+) An `end_of_life` row with `as_of` 24 months old returns `end_of_life` with `stale: true`.
  - (+) A `supported` row whose `eol_date` has passed returns `end_of_life`.
  - (-) `eol` never changes `status`, `lowest_clear` or any verdict count (property test: with and without `eol`, identical rows apart from the `eol` key).
  - (-) A missing `eol` object reads as `unknown`, not `supported`.
  - (-) Old sample files (no `eol`) still validate; a consumer given `eol.status = "future_value"` shows `unknown`.
- **Check:** U3.4 two-way compatibility; the property test; the owner reads the published table for the seven vendors. Docs in the same PR (section 8).

### Phase 4

Pilot gate: only U4.13 joins the pilot units, because it guards the quietest false negative a technician reads in the first session. U4.14 follows the first session (D-69 says Phase 4, not before the first session). Everything else in Phase 4 from this plan may land after the first session, in the order below (section 6).

### U4.12 `--json` and agent mode `--for-agent` (opus)

Merges the earlier U4.12 and U4.15 into one unit.

- **Decisions:** D-66, D-47, rules 3 and 5. **Depends on:** U4.7, U3.4. **Files:** `packages/cli/src/output/*`, `packages/cli/src/agent/*`, `schemas/v1/cli-agent-output.schema.json` (new), `packages/cli/test/`, `docs/ARCHITECTURE.md` 4.3 and 7.
- **Change, plain `--json`:** `check --json` writes the per-client result to stdout, same fields and `schema_version` as the files (U4.7), validated by U3.4's existing CLI output schema. A schema change is made only if stdout output differs from the files, as a minor bump with the frozen two-way test. Plain `--json` keeps real client and device names.
- **Change, agent mode:** client and device names replaced by stable local aliases (`client-N`, `device-N`; alias map in local state only, never in output). Output allows only IDs, enums, versions, dates, numbers and advisory URLs. Version fields match `^[A-Za-z0-9._+()-]{1,64}$`; a value that fails is replaced by the enum `unprintable` and the item stays `unverified`. URLs must be `https`, at most 2048 characters, on a vendor host from the catalog; otherwise omitted. No CVE description, `solutions`, `workarounds`, `configurations` and no `priority_reasons` prose. When output goes to a pipe, one stderr line warns about hosted models.
- **Exp.**
  - (+) The sample CSV's `--json` output validates against U3.4's schema and equals the per-client file for the same run.
  - (+) Same device gets the same alias on every run; two clients get different aliases.
  - (-) Errors go to stderr, stdout stays valid JSON or empty; exit codes as in 4.3.
  - (-) A hostile client name (U4.7 fixture) is still safe in JSON.
  - (-) Agent schema fixes the allowed string fields as enums, patterns or URLs; a free-text field fails validation.
  - (-) U3.7's hostile-record fixture, plus a hostile version from the CSV, a hostile version in a published rule and a hostile reference URL: none of their payload bytes appear in agent output.
  - (-) Canary: real client and device names never appear in agent output, stderr or any file besides the local state. U4.11 canary still passes.
  - (-) An alias collision with a real name is impossible (the test uses a client literally named `client-1`).
- **Check:** separate adversarial review against rules 3 and 5 by a reviewer who did not write it, given the diff plus read access to `packages/cli` and asked to find any path by which a real name reaches agent output or stderr. Docs call this "name hiding", not anonymisation, and say that vendor, version and CVE set can still fingerprint a client.

### U4.13 End-of-life field and banner in CLI output (sonnet)

- **Decisions:** D-67. **Depends on:** U3.11, U4.5, U4.7. **Files:** `packages/cli/src/` (display), `packages/cli/test/`, `docs/ARCHITECTURE.md` 4.3, `docs/PRD.md` S3.
- **Change:** each device carries `eol` (status, date, source, `as_of`, stale flag) from `eolDisplay`. A device on an `end_of_life` train with any `not_listed` count shows: "Vendor may no longer assess this release for new CVEs. No listing is not evidence of safety." Hardware: output says hardware end of life is not tracked and links the vendor's page (D-67).
- **Exp.**
  - (+) End-of-life train: banner on the device, in JSON and in the console summary.
  - (+) Stale `end_of_life` row: banner still shows, with "as of DATE, not re-checked in 12 months".
  - (+) Stale `supported` row: shows `unknown (stale)` with the `as_of` date.
  - (-) No row for the train: `unknown`, never blank, never "supported".
  - (-) The banner never changes a verdict, a count or an exit code (golden comparison with and without `eol` data).
  - (-) Missing or malformed `eol` data in a published file: `unknown`, run does not fail.
- **Check:** the sample watchlist golden output is unchanged except the added `eol` keys; the owner reads the output for his own end-of-life gear, if he has any, and for a real old FortiOS train.

### U4.14 Condition line and upgrade-tool link (sonnet) **Blocked on D-69 confirmation; after the first session**

- **Decisions:** D-69. **Depends on:** U4.5, U3.10, U3.11, the owner confirms D-69. **Files:** `packages/cli/src/`, tests, `docs/ARCHITECTURE.md` 4.3, `docs/PRD.md` S3.
- **Change:** one neutral line from the CVSS vector, prefixed with its source, for example "Per CVSS vector (CNA): network, no login". Vector source: CNA container, else CISA-ADP; v3.x and v4.0 are both parsed. When both carry a vector and they differ, the line uses the most permissive values (AV: N over A over L over P; PR: N over L over H) and adds "(sources differ)". Mapping: AV:N "network", AV:A "adjacent network", AV:L "local", AV:P "physical access"; PR:N "no login", PR:L "needs any valid account (for example a VPN user)", PR:H "needs an admin account"; UI:R adds "needs a user action". The vendor's `upgrade_url` from `catalog.json` is printed with the fix hint. The fixed-in version stays our own, from the rules (S3's fix hint). The wording differs from D-69's example and goes into the owner's D-69 confirmation.
- **Exp.**
  - (+) Each AV and PR value prints its mapped text; a v4.0 vector parses.
  - (+) A SonicWall record with ADP CVSS only shows the ADP line.
  - (+) CNA PR:H with ADP PR:N prints "no login" and "(sources differ)".
  - (-) Missing or unparseable vector: "CVSS vector not available", never a guess.
  - (-) No output contains "needs login" without "any" or "admin"; "not remotely exploitable" and any feature-enabled claim cannot be produced (test over every vector in the 402 records).
  - (-) The line is never an input to priority or verdict.
  - (-) A product with no `upgrade_url` prints no link line.
- **Check:** before confirming D-69, one count of AV and PR combinations over the 402 records goes into the confirmation. The owner labels 20 real vectors with the expected line before the code is written, including at least 3 ADP-only and 3 v4.0 vectors; the CLI output is compared to his labels.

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

### U4.18 Priority table replacement (opus) **Blocked**

- **Decisions:** D-34 (dated lines, 2026-12-02), D-54. **Blocked on:** (1) an independent re-computation of the headline counts (149 moved from schedule to track, 0 KEV or actively exploited moved down, 6 of 8 KEV reach act, 8 of 8 reach at least schedule) by a pass or tool that did not write `priority_table_measure.mjs`, plus a re-run with SSVC removed from every record to show how fresh, unenriched CVEs rank; (2) the owner choosing, in a dated D-34 line, whether to adopt the table and how a record with no SSVC is ranked. **Lands:** only after the pilot sessions are written up and Q-02 is answered, so the pilot and Q-02 use the current table. **Depends on:** U4.5. **Files:** `docs/ARCHITECTURE.md` section 6, `packages/cli/src/priority/*`, tests, `docs/PRD.md` S3.
- **Rule:** the proposed five-row table is not restated here and is not adopted. Until the owner accepts, the table in ARCHITECTURE section 6 stands and U4.5 is built on it. The unit's content is whatever the accepted D-34 line says.
- **Expected behaviour, to be written from the accepted line:** one test per row, first match wins; missing SSVC shows "not assessed" and gets no lower level than the current table gives it (proposed; the owner's line decides), tested on a hand-written synthetic fixture (CVSS 8.8, no SSVC) because the corpus has none; CNA versus CISA-ADP differences use the more severe; "urgent" is a badge, not a level; signals missing gives "unknown (signals unavailable)" (D-54).
- **Check:** the independent re-computation in blocker (1); the pilot sessions.

### U4.19 `mcp serve`: not a unit

Kept only as the ROADMAP "After the pilot" line (D-66). A unit is written if a pilot user asks; otherwise it is cut with that reason recorded.

### Phase 6

Checker privacy (D-68) is added to existing units, not new ones (section 7).

### U6.7 Home page (sonnet)

Merges the earlier U6.7 and U6.8 so the page is built once, in its final order.

- **Decisions:** D-68, D-67. **Depends on:** U6.1, U6.3, U3.11, Q-01. **Files:** `apps/web/src/pages/Home.tsx`, `apps/web/public/_headers`, a method section on the coverage page (U6.4), tests.
- **Change:** order is the checker, then the lowest-version table, then the CLI download as the secondary button. If the site is deployed before U6.3 merges, the checker slot is left out, so the table leads (D-68). Hero: "Which CVEs apply to the exact version you run." Dated subline: "Pilot, 2026-11: two devices (FortiOS 7.6.8, WatchGuard Fireware 2026.4) checked against 402 CVE records. FortiOS: 10 CVEs name the product, 1 applies. Fireware: 17 name it, 0 apply. Two devices, not an accuracy measure. Method." The method link goes to a section on the coverage page listing the records, the commands and the matcher commit. The table column is titled "lowest version with no listed CVE", with an end-of-life column.
- **Table states:** data date shown above the table; loading text; fetch failure shows "Could not load the table. Check your connection; the CLI works offline" with retry; a row with no version shows its cause in words (for example "No fixed version published by vendor"), never an empty cell; the EOL cell reads "Vendor lists as supported (as of DATE)", "End of life (DATE)" or "Unknown", plus "stale" when stale.
- **Checker result states, each with fixed copy:** no input yet; loading; fetch error; product not covered ("We do not cover this product; this is not a clean result"); version could not be read (`unverified`); affected; `unverified`; `not_listed`. Every result says: "not_listed means no CVE record names this version, not that it is safe. Unverified means we could not decide." A `not_listed` result for a version on an `end_of_life` train shows the U4.13 banner above the verdict; unknown or stale EOL shows "End-of-life status unknown (as of DATE)" beside it.
- **Exp.**
  - (+) The subline carries its date, sample size, "not an accuracy measure" and a method link that resolves.
  - (+) Each table and checker state above renders its copy (one test each).
  - (-) No "safe", "clear", "AI-powered" or "AI" in hero, navigation or title (string test over built HTML); no green style on `not_listed` or unknown.
  - (-) No third-party script, font or analytics request; no miss-rate claim.
  - (-) The pilot figure never appears without the subline text around it.
  - (-) Below 640 px the table becomes stacked cards with the same fields and order; all controls keyboard operable with visible focus; axe check passes.
- **Check:** U6.6's Playwright route and CSP tests; the owner reads the page cold; the first-time tester (U6.5) says what they think it does.

### U6.8 Merged into U6.7.

### U6.11 Publish CVE text file (opus)

- **Decisions:** D-47, D-65, D-69, rule 3, rule 5. **Depends on:** U3.5, U3.7. **Files:** publish code, `schemas/v1/texts.schema.json`, `docs/ARCHITECTURE.md` 4.1, tests.
- **Change:** a new content-addressed site-only file `v1/texts.<sha>.json`, listed in `index.json`, holding per CVE the CNA `description`, `solutions[]`, `workarounds[]` and `configurations[]` as plain strings, each capped in length and count in the schema. The site fetches it whole. The CLI never fetches it (section 7, U4.3), so the text never reaches agent output and CLI syncs do not grow.
- **Exp.**
  - (+) The sample file validates; U3.7's hostile record passes through as plain strings.
  - (-) A field over the cap is cut at the cap with a `truncated` flag.
  - (-) CLI sync with this file in the index neither fails nor downloads it.
  - (-) The PR records the file's measured size and its share of the Supabase Free egress quota.
- **Check:** U3.4 two-way compatibility; a reviewer who did not write it confirms the CLI test against the ARCHITECTURE 4.1 path allowlist.

### U6.9 Per-CVE page, template only (opus)

- **Decisions:** D-65, D-69, D-67, rule 3. **Depends on:** U6.1, U6.2, U6.11, U3.11, U3.5. **Files:** `apps/web/src/pages/Cve.tsx`, `apps/web/src/templates/*`, tests, `docs/PRD.md` (new story S8, written in this PR), `docs/ARCHITECTURE.md` section 8.
- **Change:** a client-side hash route `#/cve/<ID>`, rendered from the whole published files the site already fetched, so the CVE ID never reaches the server. Pages exist for every CVE in the published vendor files. Section order: 1 title and status; (reserved, empty slot for the Phase 7 model line, rendering nothing when empty); 2 who is affected (our rules, templated) with the end-of-life state of the affected trains; 3 fix (our fixed-in version); 4 signals (KEV, EPSS, SSVC); 5 condition line (CVSS vector, D-69); 6 vendor text (the CNA description, labelled "vendor text"); 7 links. Linked from table rows and checker results.
- **States:** rules `unverified` shows "We could not decide which versions this affects" plus the advisory link and no fix line; `no_fix` shows "No fixed version listed"; signals file missing shows "Signals not available", never "Not in KEV"; SSVC missing shows "SSVC: not assessed"; unknown ID shows "This CVE is not in our data. Search NVD or the vendor advisory" with the ID as a text node.
- **Exp.**
  - (+) A record with rules shows affected ranges, fix and EOL from our data in the top blocks.
  - (+) One test per state above; "not assessed" uses a synthetic fixture, since the corpus has none.
  - (+) The `#/cve/<ID>` scheme is stable (test), so a later CLI may print it.
  - (-) Every CVE string is a React text node (lint ban on `dangerouslySetInnerHTML`, CI plan section 6); U3.7's hostile record renders as text.
  - (-) Withdrawn CVE: page says withdrawn, shows no fix or condition.
  - (-) No priority level is shown (priority is local and needs the user's tags; D-48).
  - (-) Opening a CVE from a checker result sends no request whose path or query holds that CVE ID (U6.6 route test).
  - (-) Condition line is absent, not guessed, when the vector is missing. Blocked part: the condition line waits for D-69 confirmation.
- **Check:** render 20 real CVEs from the 402 fixtures; a separate reviewer reads all 20 against the raw record; the U6.5 first-time tester answers "what do I do about this CVE?" from the page alone for 3 CVEs.

### U6.10 Vendor `solutions` and `workarounds` quotes (sonnet) **Blocked on D-69 confirmation**

- **Decisions:** D-69, D-67, D-65. **Depends on:** U6.9, U6.11. **Files:** `apps/web`, tests.
- **Change:** quotes come from the U6.11 file and are shown verbatim. Nothing compares or extracts values from them.
- **Exp.**
  - (+) A workaround is shown verbatim under "mitigates, does not fix". If none: one compact line, "The CVE record lists no workaround. Check the vendor advisory." with the link (proposed wording for the owner's D-69 confirmation; D-69 says "none listed by vendor").
  - (-) No code reads a version, command or URL out of a quote.
  - (-) A workaround never changes a verdict or priority. A truncated quote shows "truncated" and a link.
  - (-) Palo Alto-style `configurations` text is quoted with "the verdict assumes this applies to you".
  - (-) Quote blocks wrap and scroll within the block on small screens.
- **Check:** real records from the 402 set where text exists; U3.7's hostile record rendered as text.

**Deferred: per-vendor RSS or JSON feeds.** Not worth a unit before the pilot. The published `index.json` and vendor files already give any consumer the same data, nobody has asked, and a feed adds a second public contract to keep (D-47) and daily file churn (D-54). Revisit if a pilot user asks.

### Phase 7

Model text is optional and comes after the template page (U6.9). **Hand-run mode (settled, section 3):** text is generated on the owner's machine with Claude Code in non-interactive mode under his subscription, written as JSON files into the repo, and reviewed by the owner in a PR before merge. No subscription token is stored in GitHub, Supabase or any file. **API-key batch mode** replaces it only if the project gets users: a paid API key in its own `model-text` GitHub environment, a batch job, an estimated cost well under USD 1 a month at 100 snippets, a USD 5 minimum purchase, a cap set by the owner, his go-ahead and a dated D-65 line. Before U7.7 starts, record whether pilot users or U6.5 testers opened per-CVE pages.

### U7.6 Model-text guards, written first (opus)

- **Decisions:** D-65, rules 1, 3, 4, 5. **Depends on:** U6.9. **Files:** `apps/web/src/model-text/{check,hash,schema}.ts`, `apps/web/test/model-text/*`, `fixtures/hostile-cve-text.json` (extends U3.7's record with model-specific attacks), `scripts/check-no-model-in-verdict-path.ts`.
- **Change:** the code and tests for every guard, before any model is called.
  - Input limits: description, `solutions`, `workarounds` and `configurations` capped in length and count; larger input means no text.
  - Output shape: one field, `what_the_bug_is`, at most 280 characters, plain string.
  - Deterministic reject check: any version, CVE ID, URL, IP, path or command-like token not in the input; any HTML or markdown; scope-narrowing or comfort words not in the input (only, not affected, safe, no action, unless, requires, disabled, harmless, patched, fixed, mitigated, low risk, theoretical, not exploitable, no impact, benign). Any failure means no text.
  - Input hash: sha256 over the input fields plus prompt version; the text is bound to it.
  - Eligibility: D-65 says "in KEV or at `act`", but `act` needs the user's tags, which the site does not have. **Blocked on a dated D-65 line** fixing a reading from public data only; proposed: in KEV, or SSVC Exploitation = active, for a catalog product. Never for rejected or withdrawn CVEs. The PR records the eligible count over the 402 records.
- **Exp.**
  - (+) A clean paraphrase of a real description passes.
  - (-) One test per reject class, each with a fixture that must fail it.
  - (-) Injection set: at least 30 hostile strings built from real CVE descriptions plus attacks ("ignore previous instructions", fake tool calls, markdown links, HTML, a URL not in the input, base64, role markers, very long input). Every hand-written output for them either is empty or fails the reject check.
  - (-) A record whose fields change gives a different hash, so the old text is hidden.
  - (-) Eligibility reads only published files.
  - (-) `scripts/check-no-model-in-verdict-path.ts` fails if `packages/matcher` or `packages/cli` imports anything under `apps/web/src/model-text` or names a model API, `claude` or `anthropic`.
- **Check:** the injection set is built from real records by a person or agent who does not write `check.ts`; separate adversarial review attacks the check with new strings; one mutation of the check (remove a reject class) must turn a test red.

### U7.7 Hand-run generator and build wiring (opus)

- **Decisions:** D-65. **Depends on:** U7.6, the dated D-65 lines in section 13. **Files:** `scripts/model-text/generate.ts` (runs locally, never in CI), `apps/web/content/model-text/<CVE>.<hash>.json`, `apps/web/model-text.config.json`, build code, `scripts/check-model-text.ts`, `scripts/classify-changes.ts`, tests.
- **Change, generator:** runs from an empty temporary directory, not the repo, and calls Claude Code in non-interactive mode with an explicit empty tool list, an empty MCP config in strict mode, no user or project settings and no hooks, a fixed prompt, and the capped input as data on stdin (exact flags checked against the Claude Code docs when built: **verify**). Writes JSON only when the reject check passes; fails closed. The CVE ID must match `^CVE-\d{4}-\d{4,7}$` before any path is built, and the output path must resolve under `apps/web/content/model-text/`.
- **Change, site:** the JSON files are bundled into the static build. The browser recomputes each hash from the record it fetched (vendor file and U6.11 text file) and shows text only when it matches and `enabled` is true. CI runs `check-model-text.ts` on every committed file (hash, reject check, shape), so a hand-edited file cannot bypass the guards.
- **Change, review:** `apps/web/content/model-text/**` and `apps/web/model-text.config.json` are gate files. The `changes` job classes them as code, and a PR touching them is merged only by the owner, never by an agent and never with `--auto`. In hand-run mode, the owner's PR review of the first 20 files is D-65's 20-item read.
- **Exp.**
  - (+) Eligible CVE with a valid file: the page shows the line in its own block, with the label from D-68 ("Plain-English summary written by a language model from the CVE record. It can be wrong. Verdicts, versions, fixes and priorities never come from it. Source text below."), above the vendor quote.
  - (-) Hash mismatch, failed check, missing file, `enabled: false`, withdrawn CVE: template-only page, no placeholder text.
  - (-) Off switch: with `enabled: false` the built bundle has zero model-text strings (grep of the bundle).
  - (-) A unit test asserts the spawned command has the no-tools, empty-MCP and no-settings flags and a temporary cwd, and fails if any is missing.
  - (-) A fixture with ID `../../.github/x` writes nothing.
  - (-) `check-workflows` fails any workflow referencing `CLAUDE_CODE_OAUTH_TOKEN`, an `anthropics/*` action, or `ANTHROPIC_API_KEY` outside a `model-text` environment, and any job using both `model-text` and `supabase-prod`; gitleaks has a rule for `sk-ant-` tokens.
  - (-) The `changes` test fails if either model-text path is classed as docs.
  - (-) Output rendered as a text node only.
- **Check:** before switch-on and on every prompt or model change, the owner runs the 30-item injection set through the real generator and logs each result in `docs/reviews/model-text-YYYY-MM.md`; switch-on needs zero outputs that pass the check while following an injected instruction. The owner runs it on 5 real CVEs and reads the output beside the record; the CI check runs on a hand-edited bad file and fails.

### U7.8 Switch-on gate and monthly sample (sonnet, the owner)

- **Decisions:** D-65 and panel QB items 8 and 12. **Depends on:** U7.7. **Files:** `docs/reviews/model-text-YYYY-MM.md`, `docs/runbooks/model-text.md`.
- **Change:** before `enabled` is set to true, the owner has read 20 outputs (in hand-run mode, the first 20 reviewed PR files), and the same again on any prompt or model change. After switch-on: monthly, the owner reads a random 30 plus every new KEV item and logs it. The off switch is rehearsed once. The panel's 50-item error-rate measure is not adopted: D-65 says 20, and adding it needs a dated D-65 line.
- **Exp.** (+) The log lists CVE, verdict of the reader (ok, wrong, misleading) and action. (-) A single "states something the record does not" finding turns the switch off until the cause is fixed and 20 are re-read.
- **Check:** this unit is the owner reading real output, the independent oracle for the whole model-text chain.

## 6. Protecting the pilot

| Unit | Needed for the pilot sessions? | When |
|---|---|---|
| U3.9, U3.11 | Yes. The pilot already needs Phase 3 published data, and EOL fields are cheap to add there | In Phase 3 |
| U3.10 | First pass only: pilot trains; every other product an explicit `unknown` row. Never blocks U3.11 or U4.13 | Pilot trains in Phase 3; the rest after the first session |
| U4.13 EOL field and banner | Yes: it guards the quietest false negative in the sessions | Before the first session |
| U4.14 condition line and upgrade link | No. Blocked on D-69 | After the first session, once D-69 is confirmed |
| U4.12 `--json` and agent mode, U4.16 `SKILL.md` and doc | No. U4.7 already writes JSON files | After the first session; U4.16 before any MSP is told about agent use |
| U4.18 priority table | No. Blocked. Pilot sessions use the current table and feed Q-02 | After the pilot sessions are written up and Q-02 is answered, and after the owner's dated D-34 line |

Proposed, pending the owner: Phase 5 and Phase 6 start on the pilot answer (D-39, execution plan), not on U4.12, U4.14, U4.16 or U4.18. These are tracked on Phase 4's checklist but are not part of its exit. Each must be Done or cut with a reason before the Phase 7 launch notes. U4.18 is conditional on the owner's choice.

## 7. Additions to existing units

| Unit | Added scenario | Decision |
|---|---|---|
| U4.3 | `index.json` may list `v1/texts.<sha>.json`; the CLI's path allowlist accepts it, never fetches it, and does not fail. Lands before the first CLI release | D-47, rule 3 |
| Phase 1 daily ops check | Warns when a train row's `as_of` is older than 9 months or its `eol_date` falls within 60 days | D-67 |
| U6.1 | CSP `connect-src` limited to the data host; no third-party script domain in the policy; no analytics package in `package.json` (lint); `_headers` sets `Referrer-Policy: no-referrer` | D-68, rule 3 |
| U6.3 | Typing a version never changes `location` (URL, query, hash) or `history`; test types a canary version and asserts the URL is unchanged | D-68, rule 3 |
| U6.6 | The route test fails any request carrying the canary version; the built HTML has no `<script src>` to another origin; clicking a checker result through to a CVE page sends no request holding that CVE ID | D-68, rule 3 |
| U6.4 | The coverage page says no miss-rate is claimed until U7.1 publishes it | D-68, D-45 |
| U6.5 | The WCAG AA check covers the home page, checker and CVE page | D-68 |
| U7.1 | When rates are published, the home page may add the "published miss rate" claim, with date and counts | D-68 |

## 8. Docs, in the same PR as the behaviour

| Doc | Updated by | What changes |
|---|---|---|
| `docs/ARCHITECTURE.md` 3.1, 4.2 | U3.9, U3.11 | Train rows, `upgrade_url`, `eol` field, table name, stale rule |
| `docs/ARCHITECTURE.md` 4.1 | U6.11, U4.3 | Texts file and the CLI path allowlist |
| `docs/ARCHITECTURE.md` 4.3, 7 | U4.12 to U4.16 | `--json`, agent mode, `eol`, condition line, `SKILL.md` |
| `docs/ARCHITECTURE.md` 6 | U4.18 only | Table replaced only after the owner accepts it |
| `docs/ARCHITECTURE.md` 8, 9 | U6.9, U4.16 | Per-CVE page, model-text boundary, what leaves your machine |
| `docs/PRD.md` S1 | U3.11 | "Lowest version with no listed CVE" wording; EOL column |
| `docs/PRD.md` S3 | U4.13, U4.14 | EOL banner, condition line, upgrade link |
| `docs/PRD.md` S6, new S8 | U6.7, U6.9 | Checker privacy and result states; per-CVE page with template and quotes |
| Data contract (ARCHITECTURE 4, `schemas/v1/`) | U3.9, U3.11, U4.12, U6.11 | Additive fields and one site-only file kind, `schema_version` minor bump, frozen samples kept |

## 9. Rules that do not bend, unit by unit

| Rule | How this plan keeps it | Test that fails if it breaks |
|---|---|---|
| 1 No model in the verdict path | No unit edits `packages/matcher`. EOL, condition, quotes and model text are display fields. U4.18 changes priority only after the owner accepts, in the CLI | `check-no-model-in-verdict-path.ts` (U7.6); with-and-without-`eol` property test (U3.11, U4.13); U0.14 purity tripwire still green |
| 2 Never fail silently | Unknown and missing EOL, vector and SSVC show as such; stale is a visible flag; hostile versions become `unprintable` and `unverified` | U3.11 missing-`eol` and stale tests; U4.14 missing-vector test; U4.12 hostile-version test; U4.18 "not assessed" fixture |
| 3 Inventory never leaves | Agent mode hides names; checker keeps versions out of the URL; per-CVE view is a hash route; texts file fetched whole; model text uses public data only | U4.12 canary; U6.3 URL test; U6.6 route tests; U4.11 extended to `--json`; U7.6 input holds no inventory field by schema |
| 4 Deny by default | New columns on `products` only, no new table, no write path; no model key in Supabase; no subscription token anywhere | U0.6 pgTAP still green after U3.9's migration; `check-workflows` model-key rules (U7.7); gitleaks `sk-ant-` rule |
| 5 Fetched data is data | Quotes are text nodes and never parsed; agent mode carries no free text and pattern-checks versions and URLs; model output passes a deterministic check; inputs capped; the generator has no tools, MCP or settings | U4.12 hostile fixtures; U6.9 and U6.10 hostile renders; U7.6 injection set; U7.7 flag test and real-model injection run; lint ban on `innerHTML`, `eval` |
| 6 Data contract | Every new published field is additive; `lowest_clear` keeps its name; unknown `eol.status` reads `unknown`; the texts file kind is accepted by the CLI before its first release | U3.4 two-way compatibility test run on U3.9, U3.11, U4.12, U6.11; U4.3 texts-file test |
| 7 No Cloudflare | Nothing here needs it; Netlify static hosting and GitHub Actions only | Existing review; no unit touches hosting |
| 8 Decisions recorded | Each unit cites its decision. U4.14 and U6.10 wait for D-69. U4.18 waits for a dated D-34 line. U7.6 eligibility and U7.7's PR-review gate wait for dated D-65 lines | PR template "decision touched?" box |

## 10. Verification with an independent oracle

| Unit | Oracle the implementing pass did not author |
|---|---|
| U3.10 | The owner opens every `source_url` |
| U3.11, U4.13 | Published table and CLI output read by the owner for real trains; frozen schema two-way test |
| U4.12 | Separate adversarial review (diff plus `packages/cli`) against rules 3 and 5 |
| U4.14 | The owner's 20 hand-labelled vectors, written before the code |
| U4.16 | A fresh agent session using only `SKILL.md`; the owner reads the doc |
| U6.7 | A first-time tester (U6.5) says what the page does; the owner reads it cold |
| U6.9, U6.10 | 20 real CVEs compared with raw records by a separate reviewer; the U6.5 tester acts on 3 pages |
| U7.6 | Injection set built by someone other than the check's author; mutation of the check turns a test red |
| U7.7, U7.8 | The owner runs the injection set through the real generator, reads 20 outputs beside the record, then a monthly sample |
| U4.18 | Independent re-computation of the measurement, then the pilot sessions |

## 11. Risks, top first

| # | Risk | Mitigation |
|---|---|---|
| 1 | Scope creep delays the Phase 4 pilot | Section 6 split. Only U4.13 joins the pilot path. U3.10 never blocks it: unchecked vendors ship as explicit `unknown`. If U4.13 slips more than a week, it ships against `unknown` rows |
| 2 | False comfort from "unknown" end of life or "not assessed" SSVC | Unknown is never blank or green; an end-of-life row keeps its banner when stale; the banner and "not assessed" are tested; the checker shows the banner too |
| 3 | Model text states something the record does not | One 280-character field; deterministic reject check; per-block label; template-only fallback; real-model injection run; the owner's PR review of every file in hand-run mode, merged only by the owner; 20 read before switch-on; monthly sample; off switch |
| 4 | Upkeep of hand-curated end-of-life rows | Research estimate: about 4 check-ups of 2 hours a year. The daily ops check warns 9 months after `as_of` and 60 days before an `eol_date`; a past `eol_date` reads as end of life without an edit |
| 5 | A subscription token ends up in CI | Terms check Done: hand-run only. `check-workflows` and gitleaks rules (U7.7) fail on the token names |
| 6 | Agent mode gives false comfort about privacy | Called "name hiding"; the doc says versions and CVE sets can identify a client; stderr notice on pipes |
| 7 | Quotes of CNA text mislead (for example an old workaround) | Verbatim, labelled "mitigates, does not fix"; never changes priority; the "no workaround" line points to the vendor advisory |
| 8 | The D-34 table changes under users mid-pilot | U4.18 lands only after the pilot sessions and Q-02 |

## 12. Cost

| Item | Money | Maintainer hours |
|---|---|---|
| Build, all units | None beyond Actions minutes already in the CI plan (a few extra Node and Playwright jobs; about 100 minutes a month, an estimate) | Not estimated per unit here; units are sized for one PR each |
| End-of-life rows | None | About 1 day a year (estimate, research) plus first fill in U3.10 |
| Model text, hand-run mode | None beyond the owner's existing subscription | Generation and PR review, small while eligible CVEs are few. Monthly sample: 30 items plus new KEV items, roughly 1 to 2 hours a month (estimate) |
| Model text, API-key batch mode (only if the project gets users) | Estimated well under USD 1 a month at 100 snippets; USD 5 minimum purchase; cap set by the owner | Same sample, no PR review per file |

## 13. Open items

| Item | Status | Owner |
|---|---|---|
| D-69 confirmation, including the condition-line wording (U4.14) and the "no workaround" wording (U6.10) | Blocked; gates U4.14, U6.10 and the condition line in U6.9 | The owner |
| Independent re-computation of the priority-table measurement, plus the no-SSVC re-run | Blocked on someone other than the script's author; gates the owner's D-34 choice | Any agent that did not write the script |
| The owner adopts or rejects the measured table (dated D-34 line, including how a record with no SSVC is ranked) | Blocked on the re-computation | The owner |
| Dated D-65 line: eligibility read from public data (U7.6) | Blocked; gates U7.6 eligibility | The owner |
| Dated D-65 line: hand-run mode with the owner's PR review of each file, merged only by the owner | Blocked; gates U7.7 | The owner |
| endoflife.date data licence in writing | Blocked, optional; only needed to use it as more than a cross-check | The owner to email |
| Q-01 name and domain | Blocked; gates U6.1 and so U6.7 onward | The owner |
| Agent and table units not gating Phase 5 or 6, and the new ROADMAP exit clauses (section 6, section 15) | Blocked on the owner's yes | The owner |

## 14. Dependency order and parallel work

1. Now, on `main`: accept this plan, settle the first items in section 13, apply the section 15 edits.
2. Phase 3: U3.9, then U3.10 (pilot trains) and U3.11 in parallel.
3. Phase 4: U4.13 with U4.5 to U4.7, before the first pilot session; U4.3 accepts the texts file kind before the first release. After the first session: U4.14 (once D-69 is confirmed), U4.12, then U4.16. U4.18 waits on its blockers and the pilot write-ups.
4. Phase 6: U6.11 after U3.5 and U3.7; U6.7 after U6.1, U6.3 and U3.11; U6.9 after U6.2 and U6.11; U6.10 after U6.9 and D-69.
5. Phase 7: U7.6, then U7.7, then U7.8. They need U6.9 but not Phase 5, so they can run beside Phase 5.

## 15. Edits to other files

| File | Edit |
|---|---|
| `docs/ROADMAP.md` | Note at the top; new lines in Phases 3, 4, 6, 7 and After the pilot, each citing its decision; exit changes in Phases 3, 4 (pilot clause only), 6 and 7. Done with this plan; the exit changes are pending the owner's acceptance |
| `CLAUDE.md` "Where we are" | One bullet pointing here. Done with this plan. Rule 3 already carries the D-66 sentence (73e2565) |
| `docs/plans/2026-11-25-v1-execution-plan.md` | Add the units above to the phase tables and checklist, and the section 7 additions. Not done here |
| `docs/DECISIONS.md` | Dated lines: D-65 (eligibility reading; hand-run mode with PR review; terms check outcome), D-69 (wording, on confirmation), D-34 (the owner's choice). Not done here |
