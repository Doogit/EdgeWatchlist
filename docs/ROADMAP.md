# Roadmap

Eight phases in the order set by D-46 (rewritten 24 Nov 2026 for local-first matching, D-38). Each ends with exit criteria that can be checked, and each gets its own prompt in `prompts/` (local only, not in the repo since 2026-12-07). The CLI's verdicts arrive at Phase 4, before connectors and UI, so the riskiest assumptions are tested early. `Cn` refers to section C of `docs/reviews/2026-11-24-design-review.md`.

2 Dec 2026: the site pivot (D-65 to D-69) adds scope to Phases 3, 4, 6 and 7 and to "After launch" (was "After the pilot"), marked "(site pivot)" below. It changes presentation and decision support only; the matcher, the verdict path and local-first matching are unchanged. Units, order and the pilot protection rules are in `docs/plans/2026-12-02-site-pivot-plan.md`. The owner accepted these edits on 2026-12-02 and decided the same day: D-69 is Decided; the D-34 table is adopted with amendments and built in Phase 4 in place of the old table, so the pilot tests it; model text comes from a scheduled CI job in two parts with no human in the publish path (D-65). After the plan's second review, the owner decided the same day: a few early slices of pivot units start now, ahead of their phase (plan section 6a); the rest of each unit keeps its phase. The optional model-text units may start before Phase 7 (see Phase 7; D-65, 2026-12-02).

| Phase | Goal | Depends on | Decisions needed first |
|---|---|---|---|
| 0 | Repository ready to build in | Design re-review | Q-07 text from the owner |
| 1 | CVE data flows into the database | 0 | none |
| 2 | Catalog, identity and version patterns; matcher fixes | 1 | none |
| 3 | Public rules and the safe-version table published | 2 | none (D-50, D-52 to D-54 decided) |
| 4 | CLI with CSV, checked with the repo's test sets (D-49) | 3 | none (D-51, D-55, D-56 decided); Q-02 reviewed after |
| 5 | First console connector | 4 | Which console first: the D-39 default, no pilot (2026-12-07) |
| 6 | In-browser page and coverage page | 4 | Q-01 name |
| 7 | Hardening, accuracy and launch | 5, 6 (the optional model-text units may start once the per-CVE page template has merged; D-65, 2026-12-02) | none |

## Phase 0: Repository

- Monorepo layout with workspace tooling; lint, format, typecheck and test in CI (GitHub Actions).
- `packages/matcher` moved in unchanged; its 13 tests pass in CI.
- Supabase Free project created and linked (D-44); `0001_init.sql` applied.
- A seed script loads `catalog/` into the database: upsert by slug, never hard-delete, renames become aliases (C16). `version_pattern` stays null until Phase 2, which makes every version `unverified` (D-22).
- A setup step enables pg_cron and pg_net (C21). Schedules are registered in Phase 1.
- Key handling (D-58): no custom Postgres LOGIN role and no direct-Postgres credential (D-42, D-58, 2026-11-26); hosted Auth signup off; the `supabase-prod` GitHub environment (deployment branch `main` only; D-58, 2026-11-27) holds the service role key; every Action pinned to a commit SHA.
- A stub Edge Function that imports `packages/matcher` deploys and runs, or the matcher is copied into `supabase/functions/_shared` at build (C22).
- A CI test with the anon key tries reads, inserts, updates and deletes on every table, calls every function through RPC, and queries `/graphql/v1`; every attempt is denied (C24, re-review A4, D-58). The bucket upload check is added in Phase 3.
- Check that `service_role` can still call `claim_jobs` over RPC after the revokes.
- `NOTICE` carries the exact CVE Terms of Use text and copyright line, copied by the owner from cve.org with the retrieval date (Q-07, C28).
- Dated verify tasks (C29): KEV update cadence (`ETag`/`Last-Modified`), Supabase Free backups, whether pg_cron activity prevents pausing, and GitHub's rule that disables scheduled workflows in public repos after 60 days without activity, with the chosen mitigation (D-44).
- Hands-on test of SecAlerts (trial) and OpenCVE on the sample watchlist against the proof-run results (not MSP sessions); write down the wedge (C30). Closed 2026-12-07 (U0.12b) on a modelled comparison, `docs/research/2026-12-07-u0-12b-comparison.md`; the owner waived the "what each tool actually reported" criterion.

**Exit:** a fresh clone runs install, typecheck and test with one command each, and CI runs them; the seeded database holds 7 vendors and their products; the anon-key test passes; the stub Edge Function returns a verdict from the matcher; pg_cron and pg_net are enabled; `service_role` can call `claim_jobs` over RPC and the anon key cannot; no custom Postgres LOGIN role exists, and hosted Auth signup is off; no workflow references the service role key outside the reviewed environment; `NOTICE` has no TODO; each C29 item has a dated result in the docs; the wedge note exists in `docs/research/`.

## Phase 1: Ingestion

- `ingest-cves`: poll cvelistV5 `deltaLog.json` every 15 minutes and fetch per-record files (D-11, C17). Check the real `deltaLog.json` schema first.
- Loose vendor match at ingest; near-misses logged in `ingest_issues`, not dropped (D-13).
- Coverage window: catalog-vendor records published since 2024-01-01 plus older KEV records (D-13). `ingest-kev` pulls in an older record when KEV adds it.
- Upsert `cve_records` (with `raw` kept and `assignerOrgId` stored, C7), replace `affected_entries` and enqueue jobs in one transaction (C12). CNA and ADP entries stored separately (D-47). REJECTED records kept as `withdrawn` (D-47).
- `ingest_state` per source with a lease; cursor moves with the batch (C9). Batches sized by the 2 s CPU limit; CPU and duration logged (C19).
- Job queue: `claim_jobs` with `SKIP LOCKED`, lease, dedup key, attempt cap and purge (C8).
- Edge Function auth by a shared secret from Vault, not the anon key (C20).
- `ingest-kev` hourly and `ingest-epss` daily fill `cve_signals`. SSVC is read from the CISA ADP container.
- Backfill as a Node script, run by hand in the reviewed GitHub environment, from a baseline or shallow clone (C18). It is also the recovery procedure (D-44).
- GitHub Actions ops check every 4 hours, reading health with no database credential (one `GET` to the `ops-status` Edge Function, which takes no auth and returns one pg_cron snapshot row; D-58, 2026-11-26 and 2026-12-03): health read (the Free plan's keepalive until the move to Pro on 2026-12-16), and a failing run (also when the status is missing or stale) when ingestion is more than 2 hours behind any job is `failed` or a function call failed (D-44, C27, re-review A3).
- Ingest writes `publish_log` rows with the upstream and ingest times (re-review A7).
- Re-pull the 402 fixture records from cvelistV5 and diff their `affected` blocks against the fixtures (C7).

**Exit:** a backfill of 1 October to 24 November 2026 produces the same per-vendor record counts as `docs/research/pilot-proof-results.md` (330 in total), or each difference is explained by the C7 source diff; a second run changes nothing; a scheduled run picks up a newly published record within 30 minutes; stopping ingestion for 2 hours makes the ops check fail; the full backfill since 2024-01-01 completes.

## Phase 2: Catalog, identity and version patterns

- Resolve `affected_entries.product_id` through `product_aliases`. Unmapped catalog-vendor strings are recorded in `ingest_issues`; the ops check fails when one is older than 24 hours (D-13).
- A query or script listing unresolved strings, most frequent first. Aliases are added by hand in `catalog/*.json` (D-48), including out-of-scope aliases for known strings we do not track (D-13).
- Catalog seed GitHub Action on merge to `main` when `catalog/` changes: upserts and queues `publish_vendor` (D-13, D-58).
- Every catalog product gets a `version_pattern`, a reviewed `version_hint` and its closed `platforms` list (D-22, C3). `version_pattern` stays nullable: a product with no pattern gives `unverified` for every version, and a check lists the active products that have none (D-22, 2026-12-13).
- Matcher changes, each with fixtures and a `normalizer_version` bump: `NORMALIZER_VERSION` and `RULES_FORMAT` exports (C2, D-47); unknown-status hits, wildcard bounds, `changes` arrays and unknown `versionType` (C1); version patterns (D-22); SonicWall asymmetric train scoping with Gen6 and between-train fixtures (D-24); exact-only non-vendor records after checking CVE-2026-92182 and `own_filer_org_ids` (D-26, C4); catalog platforms (D-25, C3).
- `renormalize_cve` jobs when stored rules carry an older `normalizer_version` (C10).
- Labelled set of 30 to 40 records across the seven vendors, run in CI, reporting the missed-CVE rate per vendor with an interval (D-45). Property check: no `not_affected` or `not_listed` from an entry with unparsed data.

**Exit:** every in-scope affected entry from the backfill resolves to a product, is marked out of scope, or is listed as unmapped; every product has a version pattern or is listed by U2.5's no-pattern check (its versions stay `unverified`); a catalog merge reaches the database through the Action; the fixtures regression passes, and every changed count is explained in the PR; the labelled set runs in CI and prints per-vendor rates; the property check passes.

## Phase 3: Publish rules and the safe-version table

- Verify the D-50 items first: CORS for the page's origin, `cacheControl` behaviour on Free, egress after the backfill; set up the bucket with public read only and write-once hashed files.
- Matcher change: an unknown rule kind, status or profile id from published data is `unverified` ("update the CLI"), with fixtures (ARCHITECTURE 4.1).
- `publish_vendor` stamps `publish_log.published_at` for the records it publishes.
- Worker jobs `publish_vendor`, `publish_signals`, `publish_safe_versions`, `publish_index` and `collect_old_files` write content-addressed `v1/catalog.<sha>.json`, `v1/vendors/<vendor>.<sha>.json`, `v1/signals.<sha>.json` and `v1/safe-versions.<sha>.json`, then `v1/index.json` last, with `seq` from `publish_seq` (ARCHITECTURE section 4, D-53, D-54). A data file is written only when its hash changes; unreferenced files are deleted after 7 days.
- JSON Schemas for every file at `schema_version` 1.0, checked in CI (D-47).
- Safe-version table per product and train, with `no_fix`, `enumerated_only`, `unparsed` and `unmapped` rows (D-39 (1)).
- Hostile-record fixture: non-HTTP references dropped, text kept as plain strings (C23).
- (Site pivot) End-of-life train rows in `catalog/vendors/*.json`, each with `source_url` and `as_of`, and an optional product `upgrade_url`; catalog schema 1.1 and new `products` columns so the seed carries them; published as an additive `eol` field on catalog and safe-version rows; a row older than 12 months is flagged stale, a stale `supported` row reads as unknown, and an end-of-life row keeps its end-of-life status; unknown is never blank or supported. First pass fills only the trains the owner runs (written before 2026-12-22; the owner has no gear, D-49); no second pass on pilot MSPs' trains (pilot skipped, 2026-12-07; D-49). Other products get an explicit product-level `unknown` row. Vendors gain a list of their own hosts (for the link allowlist) and an optional hardware end-of-life page link. The ops check warns when a row's `as_of` is over 9 months old or its `eol_date` is within 60 days (D-67, D-69, D-47).
- (Site pivot) The safe-version table's public name is "lowest version with no listed CVE"; field names are unchanged (D-68, D-47).

**Exit:** every published file validates against its schema; a property test shows no safe-version row gives a version for a train with a `no_fix`, `enumerated_only`, `unparsed`, `unmapped` or `no_data_in_window` cause, and every given version has a `lowest_clear_kind`; the unknown-kind, unknown-status and unknown-profile fixtures give `unverified`; a withdrawn record stays in its file as `withdrawn`; every index names only files that exist, and a daily EPSS update changes only the signals file and the index; the anon-key test also fails to write to the bucket; over 7 days, `publish_log` shows records reaching published files within 60 minutes at the 95th percentile, with ingest and publish lag shown separately (D-11); every catalog product has train rows or an explicit `unknown` row, and adding or removing `eol` data changes no existing safe-version row's status, version or verdict count (D-67; 2026-12-13, wording narrowed in U3.11 to follow ARCHITECTURE 4.2's existing rule that the publisher passes every train it knows: a catalog train no rule bound names gains a row, which never carries a version).

## Phase 4: CLI with CSV

- Publish the versioned CSV spec (D-55) before the code that reads it.
- `packages/cli`: `sync`, `check --inventory`, `ack`, `safe-versions` (ARCHITECTURE section 7). Fetches every published file, whole; sends nothing about the inventory.
- Resolution through catalog aliases; unresolved rows and pattern failures are `unverified` with the reason.
- Priority table (D-34), fix hints, `not_listed` and `not_affected` counts per device (D-21).
- Local history and acknowledgements (D-35); withdrawn CVEs marked in history.
- Per-client JSON and CSV output with `schema_version`, coverage and data age; exit codes; CSV formula cells neutralised (C23); "product missing" issue link (D-48).
- Client names become safe file names; index paths checked against the allowlist (ARCHITECTURE 4.1, 7.2). Hostile-name fixture.
- Sync checks (ARCHITECTURE 4.1): hash mismatch after one retry, `seq` rollback, vanished CVE, 24-hour stale limit, update notice (D-53, D-59).
- Data, state and key file in per-user directories; 0600/0700 on Unix (D-56).
- Binaries for Windows, macOS and Linux built only by tagged CI, with `SHA256SUMS` and artifact attestations, network access limited to the data host (D-51). A CI step scans them for the service role key (C24). Documented first-run steps.
- No external pilot (owner, 2026-12-07; D-49). Replacement (the own-gear session was cut 2026-12-22, D-49): one run of the labelled set with the first tagged release binary against the live published files, plus U4.20: each U2.13a labelled pair run as a CSV row through the CLI (it fails when an `affected` label comes out `not_listed` or `not_affected`), and a catalog-generated inventory checked only by rule-2 invariants and metamorphic relations, with no verdict oracle (D-49, 2026-12-16). The adopted D-34 table ships as provisional v1 thresholds; Q-02 is revisited after launch feedback. The console for Phase 5 follows the D-39 default.
- (Site pivot, needed before the Phase 4 exit) End-of-life field on each device, and a banner on `not_listed` items for an end-of-life train: "No listing is not evidence of safety"; the verdict does not change (D-67).
- (Site pivot, after the Phase 4 code units merge) One neutral CVSS-vector condition line per item, and the vendor's upgrade tool linked beside our own fixed-in version (D-69).
- (Site pivot, may follow the Phase 4 code units) `check --json` to stdout using the CLI output schema; agent mode `--json --for-agent` with local aliases for client and device names, no fetched free text, pattern-checked versions and URLs, and a stderr notice when piped; `SKILL.md` shipped and listed in `SHA256SUMS`; a "what leaves your machine" doc (D-66; the rule 3 sentence landed 2026-12-02 in 73e2565).
- (Site pivot, before the Phase 4 exit) The priority table above is the adopted D-34 table in ARCHITECTURE section 6, built in place of the old one: KEV or active exploitation, SSVC, EPSS and CVSS rows; a missing SSVC field shows "not assessed" and takes the higher of the new and the 2026-11-24 table; an untagged device counts as internet-facing. Its tests must reproduce the measured corpus counts (D-34, 2026-12-02).

**Exit:** the sample watchlist in `packages/matcher/scripts/sample-watchlist.json`, run as a CSV through the CLI, gives the proof-run verdict counts except where Phase 2 changes were expected (listed in the PR); each binary runs on a clean machine with nothing installed, and, replacing the pilot MSP's Windows machine (owner, 2026-12-07; D-51), a `windows-latest` CI job passes and one self-run on a clean Windows VM follows the documented first-run steps; release checksums and attestations verify; a test records the CLI's network calls and finds only GETs of published files; a test shows no API key or inventory value in logs or error output; tests cover exit codes 0, 1 and 2, the `rules_format` mismatch rule and every sync check; the hostile-name fixture writes nothing outside the CLI's folders; the labelled-set run with the release binary against the live published files, and the synthetic-inventory run, are written up in `docs/pilot/` (D-49, 2026-12-22); Q-02 is Decided (provisional); the end-of-life banner appears on a fixture device on an end-of-life train and changes no verdict or count (D-67); the priority tests, calling the priority function once per record of the frozen corpus `docs/research/data/priority-corpus-2026-12-02/`, reproduce the counts in `docs/research/2026-12-02-priority-table-recheck.md` (D-34). The condition line, agent-mode, `--json` and `SKILL.md` items (plan units U4.12, U4.14, U4.16) are tracked on Phase 4's checklist but are not part of this exit (2026-12-07, D-66: U4.12 and U4.16 are deferred past v1; U4.14 stays in v1 and runs after the Phase 4 code units merge) and do not gate the start of Phases 5 and 6; each is Done or cut with a reason before the Phase 7 launch notes (D-66, 2026-12-02).

## Phase 5: First console connector (deferred to after v1)

2026-12-07 (the owner delegated the call to the orchestrator after an investigation; D-39): v1 is CSV only and console exports go through CSV. The items and exit below describe the connector for when it is built after v1; they are not part of the v1 exit. Phases 6 and 7 do not wait for it.

- With no pilot (2026-12-07), the D-39 default: WatchGuard first, Meraki second. Re-check the open items in `docs/research/console-apis.md` for that vendor first.
- `check --connector <name>` lists every managed client account and its devices with model and firmware, and states scope per account: accounts seen, devices returned, devices without firmware or not cloud-managed (`unverified`).
- A per-vendor map from console firmware labels to catalog versions; an unmapped label is `unverified`.
- Key read from an environment variable or a user-only file; redacted everywhere.
- At startup the connector checks what the key can do and refuses a key that can write unless overridden; only the vendor's fixed API hosts are contacted (D-57).
- A contract test against recorded, scrubbed responses.

**Exit:** against a real account with at least two client accounts, the device count per account matches the MSP's own count, with any difference explained, and the results match a CSV run for the same devices; the contract test passes in CI; the key-redaction test passes; a key that can write is refused without the override flag; there is no way to point the connector at another host.

## Phase 6: In-browser page and coverage page

- Static page on Netlify: pick products, enter versions, see results as in the CLI, using the same matcher in the tab.
- The device list is saved to and opened from a file the user keeps; nothing is uploaded (D-38).
- CVE text rendered as text only; strict CSP with `connect-src` limited to the data host (C23).
- The page fetches every vendor file whatever the user picks. A CI step scans the bundle for the service role key (C24).
- Coverage page: vendors, coverage window, per-vendor accuracy (D-45), known gaps (D-49), data freshness.
- (Site pivot) Home page, built after the checker: the checker, then the lowest-version table, then the CLI as the secondary button; hero "Which CVEs apply to the exact version you run"; the labelled-set accuracy (U7.1) in place of a pilot figure, only in a dated subline with sample size and a method link (2026-12-07: no pilot); no "AI" in the hero or navigation; no miss-rate claim before Phase 7 (D-68).
- (Site pivot) Checker privacy: version never in the URL, no third-party scripts, no analytics, `Referrer-Policy: no-referrer`; every result explains `not_listed` and `unverified`, and a `not_listed` result on an end-of-life train shows the end-of-life banner (D-68, D-67).
- (Site pivot) A site-only published file with CVE descriptions and vendor quotes, fetched whole by the site and never by the CLI (D-47, D-65).
- (Site pivot) Templated per-CVE view on a client-side hash route, so the CVE ID never reaches the server, built only from structured data and verbatim CNA quotes, linked from table rows and checker results, with an empty slot for Phase 7 model text; no priority level on it (D-65, D-69).
- (Site pivot) Vendor `solutions` and `workarounds` as verbatim quotes labelled "mitigates, does not fix", or a "no workaround in the CVE record" line with the advisory link; the CVSS condition line on the page (D-69).
- (Site pivot) Per-vendor RSS or JSON feeds are deferred: no demand, and a second public contract to keep (D-47).

**Exit:** a shared test gives the same verdicts in the browser as in the CLI for the sample list; the browser's network log shows only GETs of published files, and the same set of files for two different device lists; a person who has never seen the page checks three devices without help; the coverage page is readable without JavaScript; accessibility checks pass at WCAG AA for the main flow (site pivot: the home page, checker and CVE page); typing a version changes nothing in the URL, opening a CVE from a checker result sends no request holding its ID, the built site loads no third-party script, and the home page has no "AI" wording in hero or navigation (D-68).

## Phase 7: Hardening, accuracy and launch

- Grow the labelled set; publish the missed-CVE rate per vendor with intervals and checked counts; vendors under the minimum are "unvalidated" (D-45).
- Recovery: rehearse a rebuild from the backfill once in a throwaway second Supabase project, and time it (D-44, 2026-12-07); not a delete-and-rebuild of production. Cutover and the secrets swap are documented but unexercised. The free-project limit is per person, across every organisation where they are an Owner or Administrator, and one organisation cannot mix plans (Supabase's billing docs, read 2026-12-28; D-44).
- Security review: CLI key handling, local file permissions, published-data integrity (signing comes after launch, D-59), Edge Function auth, anon access.
- Monitoring: ingest lag, publish lag, job backlog, open `ingest_issues`.
- Launch notes: what it does, what it does not, the coverage window, the known gaps (D-49), how accuracy was measured.
- (Site pivot) Model-written "what the bug is" line, at most 280 characters, for catalog-product CVEs in KEV or with SSVC Exploitation = active (public data only); guards: capped input, no tools, fixed output shape, a deterministic reject check, fail closed to the template, per-block label, input-hash keying, 20 outputs read from a dry run before switch-on, a monthly sample, an off switch (D-65). Optional; comes after the template page. Made by an hourly CI job in two parts with no human in the publish path: part one, in its own `model-text` environment holding only the model API key, reads public published files and uploads the text as a workflow artifact; part two, in `supabase-prod` with no model key, treats the artifact as untrusted, re-runs the reject check and publishes a site-only file the CLI never fetches. `check-workflows` stops any job holding both keys. The page shows the template at once and the model line when present. Key: prepaid, USD 5, no auto-reload, created by the owner when these units reach their first real model call. Exception to the phase order (D-65, 2026-12-02): these units may run as an early wave once the per-CVE page template (plan U6.9) has merged, beside Phases 5 and 6. They are optional: if `MODEL_TEXT` is not to be switched on, each is cut with a reason before the launch notes.

Launch checklist: coverage window stated on every output and page; known gaps on the coverage page; accuracy method and per-vendor results published; rebuild rehearsal timed; monitoring alerts live (ingest lag, publish lag, failed jobs, unmapped products over 24 hours); security review closed.

**Exit:** per-vendor accuracy is published with intervals; a rebuild from backfill has been rehearsed in a second project and timed, and every published file is hash-identical to production's, or differs only by write times or by upstream timing, with every differing CVE named and explained (D-44, 2026-12-28); the security review's findings are fixed or listed with a reason; every launch checklist item is done; model text (U7.6 to U7.8) is cut from v1 and deferred to v1.x (D-65, 2026-12-07), so the following applies only if it is added: the injection test set passes, including a dry run through the real model, 20 dry-run outputs have been read and logged in `docs/reviews/`, the off switch has been tried once and took published text off the live site within the time the plan sets (U7.7), `check-workflows` fails a job that references both the model key and the service role key, and the ops check fails when the model-text job has failed or not succeeded in 25 hours (D-65).

## After launch

In rough order: a local read-only stdio `mcp serve` mode, only if users ask, never hosted (D-66); npm/JSR publishing of the matcher (D-48); a second connector; more vendors from GitHub issues and Q-06; the open-source package lane on OSV (D-07); webhook or ticketing actions in the CLI.
