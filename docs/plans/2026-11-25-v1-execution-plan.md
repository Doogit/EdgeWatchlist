---
title: "v1 execution plan: phases 0 to 7"
type: feat
status: active
date: 2026-11-25
origin: docs/ROADMAP.md
---

# v1 execution plan: phases 0 to 7

## Summary

How v1 gets built, phase by phase, in the order set by D-46. One orchestrating session runs each phase and hands each work unit to one subagent, which opens one PR. Phase 0 is planned in full; Phases 1 to 7 are planned to the unit, with detail settled in each phase's own prompt in `prompts/`.

Where this plan and `docs/DECISIONS.md` disagree, DECISIONS wins. Exit criteria are copied from `docs/ROADMAP.md`; if ROADMAP changes, it wins over this file.

---

## Problem frame

The design is settled (D-38 to D-59) but only `packages/matcher` exists. v1 needs ingestion, a catalog with identity and version patterns, published public rules, a CLI that MSPs run, one console connector, a browser page and a launch. One person maintains it, so each step must be small, checkable and boring.

## How the plan is run

| Item | Rule |
|---|---|
| Who runs it | One orchestrating Claude Code session per phase, started from `prompts/phase-N-*.md` |
| Unit size | One unit = one subagent = one PR, branched from `main` in `.worktrees/<branch-slug>` |
| Models | `sonnet` by default; `opus` for migrations, security, and external contracts (published data format, console APIs, CVE data shapes) |
| Docs lane | Decisions, verify results and this plan's checklist are updated on `main` as their own doc commits |
| Owner-only steps | Marked **[owner]**. Creating accounts, projects, secrets, environments, the GitHub remote, and copying legal text. Any outward-facing action needs the owner's go-ahead at run time, even when a unit describes it. Non-destructive changes to the hosted Supabase project do not (D-70, 2026-12-02) |
| Verify markers | Anything not checked against a primary source is marked **verify**. Check it before code depends on it, then remove the marker |
| Independent oracle | A unit's own tests are not its only check. Each phase exit uses real data (the 402 fixtures, the backfill, the owner's gear, pilot MSPs) or a human |

---

## Decisions this plan relies on

| ID | What it fixes for this plan |
|---|---|
| D-13 | Coverage window (since 2024-01-01 plus older KEV), loose vendor match, unmapped product strings make a vendor `unverified`, catalog seed Action |
| D-21, D-22 | Four verdicts; anything unparsed or unmatched is `unverified`; null `version_pattern` until Phase 2 |
| D-24, D-26 | SonicWall asymmetric train scoping; exact-only non-vendor records (Phase 2 matcher work) |
| D-34, D-48 | Priority table computed in the CLI; v1 trims (no webhooks, aliases by hand, issue link) |
| D-38 | Local-first: the server publishes public data only; matching runs in the CLI and browser |
| D-39 | Safe-version table, connectors, canonical CSV; first connector chosen from the pilot |
| D-40 | Supabase Postgres, Edge Functions and pg_cron job queue; Netlify for static files |
| D-42, D-58 | Deny by default; `public` stays on the Data API with no anon/authenticated privileges; supabase-js with the service role key; no ops role and no custom LOGIN role (2026-11-26); hosted signup off; reviewed GitHub environment; Actions pinned to SHAs |
| D-44 | Supabase Free, daily keepalive and lag alert, backfill as recovery, the 60-day scheduled-workflow rule |
| D-45 | Accuracy as per-vendor missed-CVE rate with an interval; labelled set from Phase 2; property check |
| D-46 | Phase order |
| D-47, D-53, D-54 | Published data contract, hashed immutable files, signals file, `normalizer_version` and `rules_format` |
| D-49 | Known gaps stated; pilot measured by MSP sessions and CLI release downloads |
| D-50, D-52 | Supabase Storage public bucket for published files; no Netlify Functions |
| D-51, D-55, D-56 | `deno compile` CLI; CSV columns; local state in per-user directories |
| D-57, D-59 | Connectors refuse write keys and use fixed hosts; no signing, but `seq` rollback and vanished-CVE checks |

---

## Phase map

```mermaid
flowchart LR
  P0[0 Repository] --> P1[1 Ingest]
  P1 --> P2[2 Catalog, identity, version patterns]
  P2 --> P3[3 Publish rules and safe-version table]
  P3 --> P4[4 CLI with CSV, and the pilot]
  P4 --> P5[5 First connector]
  P4 --> P6[6 Browser page and coverage page]
  P5 --> P7[7 Hardening, accuracy, launch]
  P6 --> P7
  P6 -.->|U6.9 merged: optional model-text units U7.6 to U7.8| P7
```

| Phase | Needs before starting | Owner-only items |
|---|---|---|
| 0 | GitHub remote, Supabase account | Q-07 `NOTICE` text, accounts, project, secrets, reviewed environment, SecAlerts trial, `supabase login`/`link`/`db push` with the database password |
| 1 | Phase 0 exit | Create the shared secret in Vault and function secrets (U1.3); the backfill is dispatched by the orchestrator since D-70 (2026-12-02) |
| 2 | Phase 1 exit | Review catalog patterns and labelled-set labels |
| 3 | Phase 2 exit | Check each end-of-life source page (U3.10, gate K-EOL; site pivot) |
| 4 | Phase 3 exit | Recruit 2 or 3 MSPs, run sessions, answer Q-02 |
| 5 | Phase 4 pilot answer on consoles (D-39) | A real console account with at least two client accounts |
| 6 | Phase 4's code units (U4.1 to U4.9, U4.11, U4.13 and U4.18; not U4.12, U4.14 or U4.16, D-66) merged and the first pilot session run (owner 2026-12-04); Q-01 name | Create the Netlify site and its settings (U6.1); find a first-time tester |
| 7 | Phases 5 and 6 exit. Exception (D-65, 2026-12-02): the optional model-text units U7.6 to U7.8 may run as an early wave once U6.9 has merged, beside Phases 5 and 6 | Approve the timed rebuild; create the prepaid model API key (gate K-MODELKEY, needed only for U7.7's first real model call) and read 20 dry-run outputs (gate K-MODELREAD, needed only for `MODEL_TEXT=on`) (U7.7, U7.8, site pivot) |

Site pivot early slices P0 to P6 (below) start now, ahead of their phases, as orchestrator phase OP-P (overlay section 6a). The owner's item for them, needed now and not at Phase 4: label 20 CVSS vectors (gate K-VECTORS) before slice P3b, which U4.14 and U6.9 need.

The owner, 2026-12-04: several units start ahead of their phase's "Needs before starting" (U2.1, U2.12, U2.13a, U3.1 in part, U3.3, U4.1, U4.2, U7.4, and Phase 5 from U5.2 on). The unit rows below carry the new deps; the full list, the lane layout and the prep list are in the overlay's section 5a. Phase exits keep their order.

---

## Site pivot early slices (OP-P)

The owner, 2026-12-02. Content: `docs/plans/2026-12-02-site-pivot-plan.md` section 6a; waves and dispatch headers: overlay section 6a. Each slice is one PR. The rest of each parent unit keeps its phase.

| Slice | Does | Model | Parent | Depends on |
|---|---|---|---|---|
| P0 | `packages/display` workspace scaffold (no runtime dependencies, no barrel file) | sonnet | shared home | none |
| P1 | Priority table as `priority(item, device, signals)` and the CVSS pick, with the frozen-corpus oracle | opus | U4.18 | P0 |
| P2 | `eolDisplay(row, today)` | sonnet | U3.11 | P0 |
| P3a | CVSS vector fixture from the frozen corpus and the owner's 20-vector label sheet | sonnet | U4.14 | none |
| P3b | Condition mapping `packages/display/src/condition.ts` | sonnet | U4.14 | P0, P3a, K-VECTORS (owner labels 20 vectors) |
| P4 | Catalog lint for lifecycle rows in `scripts/check-catalog.ts` | sonnet | U3.9 | none |
| P5 | `check-workflows` rule 4 and the two environment allowlists; gitleaks `sk-ant-` rule if needed | opus | U7.7 | none |
| P6 | Texts file size measurement (optional) | sonnet | U6.11 | none |

---

## Phase 0: Repository (full detail)

**Goal:** a repository ready to build in: one-command install, lint, typecheck and test; CI; a Supabase Free project with the schema applied and the catalog seeded; access locked down per D-42 and D-58; verify items dated; `NOTICE` complete.

### Repository layout after Phase 0

```
package.json              npm workspaces: packages/*, scripts (U0.1 lists only packages/*; the first unit to create scripts/ adds it, U0.8 in the overlay)
package-lock.json         one lock file for the repo
.nvmrc                    Node 22
biome.json                lint and format
tsconfig.base.json        shared compiler options (matches packages/matcher/tsconfig.json)
deno.json, deno.lock      Deno version pin and import map for supabase/functions (and the CLI later)
.github/
  workflows/ci.yml        lint, typecheck, test, SQL access tests, workflow policy check
  workflows/seed.yml      manual catalog seed, reviewed environment only
  workflows/anon-check.yml  hosted Data API denial check (REST, RPC, GraphQL), anon key only; its service-role claim_jobs check is a second job in the reviewed environment (U0.6)
packages/
  matcher/                unchanged source and tests; becomes a workspace
  cli/                    Phase 4. Not created in Phase 0
scripts/
  package.json            Node scripts workspace (seed now; backfill and ops check in Phase 1)
  seed-catalog.ts
  check-workflows.ts      SHA pins and secret references
  test/                   seed and workflow-check tests
supabase/
  config.toml             local stack config (created by U0.4 with supabase init); public stays on the Data API with no anon/authenticated privileges (D-58 dated line)
  migrations/0001_init.sql            unchanged unless a fix is found before it is applied
  migrations/0002_platform.sql        pg_cron, pg_net
  functions/matcher-stub/index.ts     Phase 0 proof (C22)
  functions/_shared/matcher/          only if the direct import fails (C22 fallback), generated
  tests/access.sql (or .ts)           anon and authenticated privilege tests; no custom LOGIN role
docs/research/phase-0-verify.md       dated C29 results
docs/research/wedge.md                C30 wedge note
NOTICE                                CVE Terms of Use text (Q-07)
```

`apps/web` is not created until Phase 6. `packages/matcher` keeps its path; "moved in unchanged" means its `src/`, `test/` and `fixtures/` do not change. Its own `package-lock.json` is replaced by the root lock.

### Tooling choices

| Tool | Choice | Reason |
|---|---|---|
| Node | 22, pinned in `.nvmrc` and CI | The matcher already requires Node 22+ |
| Workspaces | npm workspaces | Already in use; no extra tool to learn or install |
| TypeScript | 5.x, `tsc --noEmit` per workspace | Matches the matcher's current setup |
| Tests | `node:test` through `tsx` | The matcher's 13 tests already use it; no new runner |
| Lint and format | Biome | One dev dependency and one config for both jobs. ESLint plus Prettier is the fallback if Biome lacks a needed rule |
| Deno | Pinned version in CI and `deno.json` | Edge Functions run on Deno; the CLI is built with `deno compile` (D-51) |
| Supabase CLI | Pinned npm dev dependency | Migrations, link, local stack in CI, function deploy, from one pinned version |
| Database client for scripts and functions | `@supabase/supabase-js` with the service role key; no direct Postgres client (the ops check reads the public `ops-status` function, which takes no auth; D-58, 2026-12-03) | The standard path keeps one secret class (D-58). The matcher stays dependency-free |
| CI | GitHub Actions, every `uses:` pinned to a commit SHA | D-58 |

Root commands: `npm install` (or `npm ci`), `npm run lint`, `npm run typecheck`, `npm test`. `npm test` runs every workspace's tests, including the matcher's 13 and the fixtures regression.

### Units

#### U0.1 Monorepo and tooling (sonnet)

- **Does:** root `package.json` with workspaces and the four root scripts; `tsconfig.base.json`; Biome config; `.nvmrc`; root lock file; matcher adopted as a workspace without source changes. Update the Commands section of `CLAUDE.md`.
- **Files:** `package.json`, `package-lock.json`, `tsconfig.base.json`, `biome.json`, `.nvmrc`, `packages/matcher/package.json`, `CLAUDE.md`.
- **Verify:** from a fresh clone, `npm ci`, `npm run lint`, `npm run typecheck` and `npm test` each succeed with one command; `npm test` reports the matcher's 13 passing tests; `git diff` shows no change under `packages/matcher/src`, `test` or `fixtures`.

#### U0.2 CI workflow (sonnet)

- **Depends on:** U0.1; GitHub remote exists **[owner]**.
- **Does:** `ci.yml` on push and pull request. Steps: checkout; set up Node 22 with npm cache; `npm ci`; lint; typecheck; test; set up pinned Deno and `deno check` the functions; workflow policy check (U0.8). A second job runs the SQL access tests against a local Supabase stack (U0.6). Every action pinned to a commit SHA with the version in a trailing comment. U0.2 owns all of `ci.yml` for Phase 0, so it runs after U0.4, U0.8 and U0.9 have merged (see the overlay, wave W1b); the order in the diagram below is superseded.
- **Verify:** CI is green on a PR; a PR that breaks one matcher test turns CI red (shown once, then reverted).

#### U0.3 Supabase Free project and link **[owner]** for creation (opus)

- **Steps:**
  1. **[owner]** Create the Supabase account and a Free project (D-44). Choose the region. Go-ahead needed at run time.
  2. **[owner]** Record the project URL and anon key as GitHub repository variables (they are public values). Record the service role key only where D-58 allows (U0.7). No `postgres` connection string is stored.
  3. Link the repo with the Supabase CLI. Read `0001_init.sql` once more for fixes before it is applied; after it is applied it is never edited (CLAUDE.md).
  4. Apply `0001_init.sql`, then `0002_platform.sql` (U0.4).
- **Verify:** `supabase migration list --remote` against the linked project shows both migrations applied; the eleven tables exist.

#### U0.4 Platform migration: pg_cron, pg_net (opus)

- **Does:** `0002_platform.sql` enables pg_cron and pg_net (C21; schedules come in Phase 1). It creates no role and no policies: the ops role was dropped on 2026-11-26 (D-42, D-58 dated lines), because PUBLIC's unrevokable pg_net grants would reach any LOGIN role.
- **Verify:** `pg_extension` lists `pg_cron` and `pg_net`; the access tests (U0.6) show no custom LOGIN role exists and the `net` and `cron` schemas stay unexposed. Which schema Supabase wants these extensions in is **verify**.

#### U0.5 Catalog seed script (sonnet)

- **Depends on:** U0.1, U0.3.
- **Does:** `scripts/seed-catalog.ts` reads `catalog/vendors/*.json`, checks each file's shape, and upserts in one transaction:

| Rule | Behaviour |
|---|---|
| Vendors | Upsert by `slug`; `own_filer_org_ids` stays empty until C7 work in Phase 1-2 |
| Products | Upsert by `(vendor, slug)`; `version_pattern` stays null (D-22, re-review B1) |
| Aliases | Upsert by `(source, lower(vendor_string), lower(product_string))` |
| Removed product | Never hard-deleted; `retired_at` set (C16) |
| Rename | Documented procedure: the old name becomes an alias of the new product; the old slug is retired (C16) |
| Bad file | Fail the whole run with the file and field named; nothing written |

- **Runs:** in CI against the local stack (no secrets), and against the hosted project only through `seed.yml` in the reviewed environment (D-58).
- **Files:** `scripts/seed-catalog.ts`, `scripts/test/seed-catalog.test.ts`, `.github/workflows/seed.yml`.
- **Test scenarios:** seeding an empty database gives 7 vendors and every product in `catalog/`; a second run changes no rows; removing a product from a copy of the catalog sets `retired_at` and deletes nothing; a malformed file fails with its name and writes nothing; every seeded product has a null `version_pattern`.
- **Verify:** the hosted database holds 7 vendors and their products after one reviewed `seed.yml` run.

#### U0.6 Access tests: anon, authenticated, roles, signup (opus)

- **Depends on:** U0.3, U0.4.
- **Does:** two layers: SQL privileges tested directly, and the hosted Data API tested with the anon key.

| Layer | Where | What it tries | Expected |
|---|---|---|---|
| Privileges | CI, local Supabase stack, plain SQL with `set role` | As `anon` and `authenticated`: select, insert, update, delete on every table in `public` (listed from the catalog, so new tables are covered automatically); execute every function in `public`; use every sequence | Every attempt denied |
| Roles | Same, from `pg_roles` | Every role with `rolcanlogin` | None outside the Supabase-managed set (no custom LOGIN role; D-42, D-58, 2026-11-26) |
| Service role | `anon-check.yml`, second job in the reviewed environment (U0.8 requires it) | `rpc('claim_jobs')` with the service role key against a pending job the check inserts itself (reserved kind `selftest`, unique dedup key) and deletes afterwards | Returns the check's own row (ROADMAP Phase 0 check) |
| Data API | `anon-check.yml`, hosted project, first job, anon key only | REST read, insert, update and delete on every table; RPC to every function, including `claim_jobs`; a `/graphql/v1` query | Every request denied or empty |
| Signup (hosted) | `anon-check.yml`, hosted project, anon key only (after K-AUTH) | `POST /auth/v1/signup` | `signup_disabled` |

- **Files:** `supabase/tests/access.sql` (or a `.ts` runner), `.github/workflows/anon-check.yml`.
- **Test scenarios:** a deliberately added `grant select on vendors to anon` in a throwaway branch makes the privilege test fail (shown once); a new table added in a later migration is picked up without editing the test; every table in `public` has RLS on and zero policies; `claim_jobs` is executable by `service_role` only (CI plan section 6, rule 4).
- **Verify:** both layers green in CI. The bucket upload check is added in Phase 3.

#### U0.7 Key handling, D-58 (opus; settings are **[owner]**)

| Step | Who | Check |
|---|---|---|
| Create the GitHub environment `supabase-prod`, deployment branch `main` only (no human reviewer on private Pro, D-58 2026-11-27); put the service role key there only | **[owner]** | Environment settings show deployment branch `main` only |
| Turn off Auth signup on the hosted project (K-AUTH, before H1) | **[owner]** | U0.6 signup row returns `signup_disabled` |
| Pin every action to a commit SHA | Unit | U0.8 check passes |
| Confirm the service role can still call `claim_jobs` after the revokes | Unit | U0.6 service-role row passes |

- **Verify:** U0.8's check reports no workflow job that names the service role key outside the reviewed environment.

#### U0.8 Workflow policy check (sonnet)

- **Does:** `scripts/check-workflows.ts`, run in CI: every `uses:` is pinned to a 40-character SHA; any job that references the service role key or any secret name containing `SERVICE_ROLE` declares the reviewed environment; no secret name containing `DB_URL` exists at all (no direct-Postgres credential, D-58, 2026-11-26).
- **Files:** `scripts/check-workflows.ts`, `scripts/test/check-workflows.test.ts`.
- **Test scenarios:** a tag-pinned `uses:` fails; a job reading the service role secret without the environment fails; the real workflows pass.
- **Verify:** green in CI on the real workflows.

#### U0.9 Matcher in an Edge Function, C22 (sonnet)

- **Does:** `supabase/functions/matcher-stub` imports `packages/matcher` and returns the verdict for one fixed record and version. The matcher already uses `.ts` import paths, which Deno accepts. If deploy cannot bundle files outside `supabase/functions` (**verify**), a script copies the matcher into `supabase/functions/_shared/matcher` at build, and CI fails when the copy differs from the source. The stub takes no input and is removed by U1.5 when the worker skeleton exists.
- **Verify:** the deployed stub returns the expected verdict for its fixed case; `deno check` passes in CI.

#### U0.10 `NOTICE` text, Q-07 / C28 **[owner]**

- **Does:** the owner copies the exact CVE Terms of Use text and copyright line from the live cve.org page into `NOTICE`, with the retrieval date, cross-checked against SPDX `cve-tou`. Not paraphrased. A subagent must not write this text.
- **Verify:** `NOTICE` contains no `TODO`; the retrieval date is present.

#### U0.11 Dated verify tasks, C29 (sonnet; some need time)

Results go in `docs/research/phase-0-verify.md`, each with a date and source. Start the slow ones on day one.

| Item | How | Notes |
|---|---|---|
| KEV update cadence | Derive it from the feed's history (`dateAdded` per entry, mirror commit history) | Sets the Phase 1 `ingest-kev` schedule |
| Supabase Free backups | Read the current Supabase docs and the project dashboard | Feeds D-44's "rebuild from backfill" stance |
| GitHub 60-day scheduled-workflow rule | Read GitHub's docs; check whether the rule applies to a private repository; decide the mitigation (monthly automated commit if it applies) | Record the mitigation as a dated line on D-44 (docs lane) |

The pg_cron pausing test is cut (D-44, 2026-11-25, the owner): with one project it cannot run without other traffic, and the daily keepalive is the pause mitigation. KEV cadence is read from history (each KEV entry carries `dateAdded`; a commit history of a public KEV mirror, **verify** it exists), not by days of live polling.

The Netlify items in the original C29 list are dropped: D-52 removed Netlify Functions.

- **Verify:** each item has a dated result in the docs.

#### U0.12 Wedge note, C30 (sonnet; trial account **[owner]**)

- **Does:** a hands-on test of SecAlerts (trial) and OpenCVE on the sample watchlist (`packages/matcher/scripts/sample-watchlist.json`) against the pilot results (`docs/research/pilot-proof-results.md`). Write down the wedge in `docs/research/wedge.md`. C30's wedge wording ("guest feed") predates D-38; describe the wedge for the local-first design. Report only what was observed.
- **Verify:** `docs/research/wedge.md` exists, names what each tool reported per sample device, and states the wedge.

#### U0.2b CI follow-up (sonnet; opus for the security review)

- **Depends on:** U0.2.
- **Does:** the `ci.yml` follow-up from `docs/plans/2026-11-26-ci-testing-plan.md` section 5: `workflow_dispatch`; push concurrency keyed by SHA; a fail-safe `changes` job; heavy jobs gated on it; a `static` job (check-workflows, actionlint, zizmor, gitleaks, `check-migrations`); a `tests-first` job (section 4a); and one required aggregator `ci-ok`. Also `weekly.yml` (osv-scanner), Dependabot with a 7-day cooldown and security updates (F-16 moves into Phase 0), the PR template, `.gitleaks.toml` with an empty allowlist, the `.githooks/pre-push` hook and `npm run verify`. Tool binaries are checked against hard-coded sha256 values.
- **Files:** `.github/workflows/ci.yml`, `.github/workflows/weekly.yml`, `.github/dependabot.yml`, `.github/pull_request_template.md`, `.gitleaks.toml`, `scripts/check-migrations.ts`, `scripts/check-tests-first.ts` and their tests in `scripts/test/`, `.githooks/pre-push`, root `package.json` (`verify` and `prepare` only).
- **Test scenarios:** on a throwaway branch, each of these turns `ci-ok` red: an edited `0001_init.sql`; a fake key string; `${{ github.event.pull_request.title }}` in a `run:`; a cancelled job; a tests commit whose new test already passes; a new test that fails only on a missing import; a source change with no tests commit (green with a `Tests-First: n/a (<reason>)` trailer); a later non-`test: fix` commit that edits a tests-commit file. Renaming a matcher source file to `docs/x.md` still runs `node`. A failing `npm run verify` blocks `git push`.
- **Verify:** every job green on the PR; a docs-only PR is green with `node`, `deno` and `db` skipped; a `workflow_dispatch` run runs every job; the first gitleaks full-history scan is recorded in the PR.

#### U0.13 Repository settings **[owner]**

- **Depends on:** U0.2b merged.
- **Who:** Applied by agent via gh api (owner 2026-12-05), except step 7.
- **Does:** CI plan section 5, U0.13 steps 1 to 9: read-only default workflow token; auto-merge allowed; ruleset `main` with an empty bypass list, PRs required, `ci-ok` required and pinned to the GitHub Actions app, "require up to date" off; ruleset `release-tags` on `refs/tags/v*`; environment `supabase-prod` limited to `main` (D-58 dated line, 2026-11-27); Dependabot alerts and security updates; the agents' fine-grained token (D-f, the owner's decision); break-glass steps.
- **Verify:** `gh api repos/Doogit/EdgeWatchlist/rulesets` shows both rulesets with empty bypass lists and `ci-ok` pinned; a direct push to `main` is refused; a PR with red `ci-ok` cannot merge, with or without `--admin`; a forged `ci-ok` status does not unblock it; a docs PR auto-merges. Read-backs recorded with a docs PR.

#### U0.14 Repo policy checks in `scripts/` (sonnet)

- **Depends on:** U0.1.
- **Does:** a matcher purity tripwire (only relative `./*.ts` imports in `packages/matcher/src`; none of the banned network, runtime, clock, randomness or locale APIs listed in CI plan section 5; no `dependencies` or `peerDependencies` in `packages/matcher/package.json`, D-62) and a catalog lint of `catalog/vendors/*.json` (shape, unique slugs, aliases unique within a vendor and not colliding across vendors, failing file named). Runs through `npm test -w scripts`. No matcher source change.
- **Files:** `scripts/` check files and their tests in `scripts/test/`.
- **Test scenarios:** each check fails its own fixture (a bare-specifier import, a `fetch(` call, a `Date` use, a `dependencies` block, a duplicate slug, a cross-vendor alias collision) and names the file.
- **Verify:** both checks pass on the real tree in CI.

### Phase 0 order

```mermaid
flowchart LR
  U01[U0.1 tooling] --> U02[U0.2 CI]
  U01 --> U05[U0.5 seed]
  U03[U0.3 project] --> U04[U0.4 platform migration]
  U03 --> U05
  U04 --> U06[U0.6 access tests]
  U06 --> U07[U0.7 key handling]
  U02 --> U08[U0.8 workflow check]
  U01 --> U09[U0.9 stub function]
  U03 --> U09
```

U0.10, U0.11 and U0.12 run in parallel with everything else. Execution order and waves are in `docs/plans/2026-11-25-v1-dynamic-workflows-plan.md` section 6, which supersedes this diagram (U0.2 runs last, after U0.4, U0.8 and U0.9).

### Phase 0 exit (from ROADMAP)

A fresh clone runs install, typecheck and test with one command each, and CI runs them; the seeded database holds 7 vendors and their products; the anon-key test passes; the stub Edge Function returns a verdict from the matcher; pg_cron and pg_net are enabled; `service_role` can call `claim_jobs` over RPC and the anon key cannot; no custom Postgres LOGIN role exists, and hosted Auth signup is off (`signup_disabled`); no workflow references the service role key outside the reviewed environment; `NOTICE` has no TODO; each C29 item has a dated result in the docs; the wedge note exists in `docs/research/`. Added by the CI plan (`docs/plans/2026-11-26-ci-testing-plan.md`, 2026-11-27): `ci-ok` is required on `main` with no bypass (U0.2b, U0.13); the U0.14 checks pass.

---

## Phase 1: Ingest

**Goal:** CVE, KEV and EPSS data flow into the database on schedule, idempotently, with a backfill that doubles as recovery.

| Unit | Does | Model | Depends on | Verify |
|---|---|---|---|---|
| U1.1 | Fetch and record the real `deltaLog.json` schema and the upstream timestamp field (C17; `publish_log.upstream_at` is **verify**). Re-pull the 402 fixture records and diff their `affected` blocks against the fixtures (C7); add one raw CVE JSON 5 record per vendor as a fixture | opus | Phase 0 | Schema note with a real sample in `docs/`; diff report listing every difference |
| U1.2 | Any schema additions the real data needs, as a new migration (never edit an applied one) | opus | U1.1 | Migration applies locally and in CI; access tests still pass |
| U1.3 | Edge Function auth: shared secret header from Vault, read by pg_cron, never plain text in `cron.job` (C20); pg_cron schedules registered; pg_net timeout set and non-2xx responses alerted (C21). *2026-12-01 (PR #31):* schedules are registered by each function unit through `ops.register_schedule`, disabled until deployed; U1.3 ships `ops.function_failures()`, and the C21 alerting moves to U1.8 (see the U1.8 row) | opus | Phase 0 | A call without the secret is rejected; `cron.job` holds no secret text |
| U1.4 | `ingest-cves`: poll every 15 minutes, loose vendor match with near-misses in `ingest_issues`, coverage window, record upsert plus `affected_entries` replacement plus job enqueue in one transaction, CNA and ADP stored separately, REJECTED kept as `withdrawn`, `http`/`https` refs only, cursor moved with the batch, batches sized by the 2 s CPU limit with CPU and duration in `ingest_runs.stats`, `publish_log` rows written. *2026-12-01 (U1.2, PR #32):* write `publish_log` with `on conflict (cve_id, upstream_at) do nothing`, with `upstream_at` as the deltaLog item's `dateUpdated`, always in UTC (normalise a value with no zone to Z). A non-empty deltaLog `error` list fails the run: `ingest_runs.status = 'failed'`, the item text goes in `ingest_runs.error`, and the cursor does not move. Test both | opus | U1.1 to U1.3 | Tests on recorded deltas: replaying the same delta changes nothing; a REJECTED record becomes `withdrawn`; a near-miss vendor is logged, not dropped; a `javascript:` reference is dropped |
| U1.5 | Worker skeleton: `claim_jobs` loop with lease, dedup, attempt cap, failure, purge of done jobs (C8); removes `supabase/functions/matcher-stub` (U0.9) and ignores the reserved `selftest` job kind | sonnet | U1.3 | SQL tests: two claims never take the same job; a job that expires on its last attempt becomes `failed`; a pending duplicate is not claimed while its key holds a live lease |
| U1.6 | `ingest-kev` (schedule from U0.11) and `ingest-epss` daily fill `cve_signals`; SSVC from the CISA ADP container; a new KEV entry for an older catalog-vendor CVE pulls the record in | sonnet | U1.4 | Tests on recorded KEV and EPSS files; a KEV-only older record gets `in_scope = 'kev'` |
| U1.7 | Backfill Node script from a baseline or shallow clone (C18), run by hand in the reviewed environment; documented as the recovery procedure (D-44) | opus | U1.4 | Backfill of 1 Oct to 24 Nov 2026 gives the per-vendor counts in `docs/research/pilot-proof-results.md` (330), or each difference is explained by the U1.1 diff; a second run changes nothing |
| U1.8 | Daily ops check in GitHub Actions with no database credential (the `ops-status` Edge Function: no auth, `GET` only, serves one pg_cron snapshot row; decided in D-58, 2026-12-03): keepalive, fail closed when status is missing, unparseable or stale, when ingest is more than 2 hours behind or any job is `failed`; the D-44 60-day mitigation in place if U0.11 finds the rule applies. *2026-12-01 (U1.3 review, PR #31):* C21's "non-2xx responses alerted" moves here. U1.3 ships `ops.function_failures()` (default window 6 hours, because `pg_net.ttl` deletes responses after 6 hours), executable by `postgres` only in the non-exposed `ops` schema. U1.8 decides how the check reads it: a pg_cron job that copies a failure count into a public table the status reads, or a public wrapper. A wrapper touches `net`, so per the 0002 header it needs a DECISIONS line first. Either way, the reader must sample within 6 hours or keep the count | sonnet | U1.4, U1.5 | Stopping ingestion for 2 hours makes the check fail; the workflow policy check passes |

**Phase 1 exit (from ROADMAP):** a backfill of 1 October to 24 November 2026 produces the same per-vendor record counts as `docs/research/pilot-proof-results.md` (330 in total), or each difference is explained by the C7 source diff; a second run changes nothing; a scheduled run picks up a newly published record within 30 minutes; stopping ingestion for 2 hours makes the ops check fail; the full backfill since 2024-01-01 completes.

---

## Phase 2: Catalog, identity and version patterns

**Goal:** every in-scope entry resolves to a product, is out of scope, or is listed as unmapped; every product has a version pattern; the matcher changes owed in ARCHITECTURE section 5 for this phase are built with fixtures.

| Unit | Does | Model | Depends on | Verify |
|---|---|---|---|---|
| U2.1 | Resolve `affected_entries.product_id` through `product_aliases`; unmapped catalog-vendor strings recorded in `ingest_issues`; the ops check fails when one is older than 24 hours (D-13) | sonnet | U1.8 merged (owner 2026-12-04) | Test: an unmapped string makes an issue; an added alias resolves it and queues `publish_vendor`. U2.1 only enqueues; the `publish_vendor` and `publish_signals` hold is U2.12's queue rule, and U3.5 consumes the held jobs (owner 2026-12-04, amended the same day) |
| U2.2 | Script listing unresolved strings, most frequent first | sonnet | U2.1 | Run on the backfill; output reviewed by the owner |
| U2.3 | Catalog seed Action on merge to `main` when `catalog/` changes, in the reviewed environment; queues `publish_vendor` for changed vendors | opus | U2.1 | A catalog merge reaches the database through the Action; U2.3 only enqueues `publish_vendor` and `publish_signals`; the hold is U2.12's queue rule, and U3.5 consumes the held jobs (owner 2026-12-04, amended the same day) |
| U2.4 | Catalog review: aliases (including out-of-scope aliases), `kind`, `version_pattern`, reviewed `version_hint`, closed `platforms`, `own_filer_org_ids` for all seven vendors (C4, C7). **[owner]** reviews (panel, the owner 2026-12-05: a consensus panel decides K-CATALOG and sends the owner only the items that do not pass; the full-corpus re-test after the backfill still runs before any pattern lands). One PR per field (owner 2026-12-04): `version_pattern`, then `platforms`, then `own_filer_org_ids`, then aliases | sonnet, consensus panel reviews | U2.3; the aliases PR also U2.2 | Every product has a pattern; the panel signs off in each PR, with its record in `docs/reviews/`. `kind` and `version_hint` go in the `version_pattern` PR; the aliases PR fills every field for a product it adds (2026-12-04 doc review) |
| U2.5 | Migration making `version_pattern` NOT NULL | opus | U2.4 | Migration applies; seed with a missing pattern fails |
| U2.6 | Matcher: `NORMALIZER_VERSION` and `RULES_FORMAT` exports (C2, D-47) | sonnet | Phase 1 | Tests import both; `normalizer_version` stored on entries; an output-based check re-normalises the 402 fixture records and fails if the rules' sha256 changes while `NORMALIZER_VERSION` does not (checked-in `{ normalizer_version, rules_sha256 }`, no PR-body escape; CI plan section 7) |
| U2.7 | Matcher: C1 shapes (unknown-status hit, wildcard bound, `changes` arrays, unknown `versionType`) with synthetic fixtures | opus | U2.6 | One fixture per shape gives `unverified` or `unparsed` as specified |
| U2.8 | Matcher: version patterns (D-22) | sonnet | U2.4 `version_pattern` PR, U2.6 | A version failing the pattern, or less precise than the bounds, is `unverified` ("version format not recognised"); null pattern gives "version pattern not set". A new rule kind, status or profile id goes in U3.3's known list in the same PR, with a fixture (2026-12-04 doc review) |
| U2.9 | Matcher: SonicWall asymmetric train scoping (D-24) with Gen6 and between-train fixtures | opus | U2.6 | Gen6 6.5.4 is `unverified`; a patched Gen7 stays unmatched by a Gen8 statement |
| U2.10 | Matcher: exact-only non-vendor records (D-26), after checking CVE-2026-92182's `defaultStatus` (C4) | opus | U2.4 `own_filer_org_ids` PR, U2.6 | Fixture from the real record; the PR states what the check found. A new rule kind, status or profile id goes in U3.3's known list in the same PR, with a fixture (2026-12-04 doc review) |
| U2.11 | Matcher: platforms from the catalog's closed list (D-25, C3) | sonnet | U2.4 `platforms` PR, U2.6 | A differing verdict on an unknown platform is `unverified` with a note. A new rule kind, status or profile id goes in U3.3's known list in the same PR, with a fixture (2026-12-04 doc review) |
| U2.12 | `renormalize_cve` jobs queued in batches for entries with an older `normalizer_version` (C10) | sonnet | U2.6, Phase 1 worker; starts as soon as U2.1 merges, serial after it on worker files (owner 2026-12-04) | Bumping the version re-normalises every entry once. Also owns the job hold (owner 2026-12-04, amended the same day; overlay §5a item 1): `claim_jobs` gains `p_kinds text[] default null` (new migration, drop and recreate; amended the owner 2026-12-06, PR #66 review round 1: `p_kinds` is required, no default, so an old two-argument worker claims nothing), the worker passes its handler kinds, and the no-handler fail path stays as a guard; no worker schedule or invoke on hosted before its HQ step, which registers the worker schedule. Tests first: a held `publish_vendor` job is never claimed, failed or purged across N runs; held jobs do not delay other kinds; one held job per dedup key; a worker whose `NORMALIZER_VERSION` differs from the queued one fails the job and never stamps. `ops_status` gains `held_jobs` and `oldest_held_at` (information, not an alert) |
| U2.13a | Labelled set of 30 to 40 records across the seven vendors, labels from vendor advisories, each with its cited quote; the labeller is not the matcher-lane implementer (D-45). **[owner]** reviews labels. Split from U2.13 (owner 2026-12-04) | sonnet, the owner reviews | none (starts now) | Every label cites its advisory; the owner signs off in the PR; no `src/` or `ci.yml` change. The file lives under `docs/labels/`; a format test in `scripts/test/` is written first and red. The labeller never runs the matcher, `proof.ts` or any matcher test, and reads no file under `packages/matcher/`. Candidate CVE ids come from the ingested window in the database or the cvelistV5 delta, not from fixture files. The PR states how records were chosen (seeded random sample per vendor), with the seed and the candidate list (2026-12-04 doc review) |
| U2.13b | Runner: the labelled set run in CI with per-vendor missed-CVE rate and interval; property check (D-45) | opus | U2.13a, U2.7 to U2.11 | CI prints per-vendor rates; property check passes; per-record regression gate (D-63): a labelled-`affected` record that is `affected` or `unverified` on `main` and becomes `not_listed` or `not_affected` fails CI unless on the dated, expiring exception list; a missing, unparseable or expired list fails; active exceptions printed. Owns Phase 2's remaining `ci.yml` changes (after U2.14's Deno step) |
| U2.14 | Matcher properties with fast-check as an exact-pinned devDependency (D-62): version compare is a total order; padding equivalence (`1.2` vs `1.2.0`) behaves as each profile says; normalise is idempotent; rule order never changes a verdict; a rule for a disjoint range never turns `affected` into anything else; unparseable input is always `unverified`. Fixed seed and bounded `numRuns` in CI; a failing seed becomes a named regression fixture. The fixtures regression also runs under Deno | opus | U2.6 | Each property fails on a deliberately broken compare or normaliser, shown once; green in CI with the fixed seed |
| U2.15 | Per-record golden verdicts: the fixtures regression also writes one verdict per (record, sample device) to a checked-in golden file and prints changed rows. A changed golden row is a gate-file change and is explained in the PR | sonnet | U2.6 | A deliberate verdict change shows its row; counts that cancel out still show as changed rows |

Every matcher unit bumps `normalizer_version`, adds fixtures copied from real records where they exist, and explains every changed fixtures-regression count in its PR.

**Phase 2 exit (from ROADMAP):** every in-scope affected entry from the backfill resolves to a product, is marked out of scope, or is listed as unmapped; every product has a version pattern and the NOT NULL migration is applied; a catalog merge reaches the database through the Action; the fixtures regression passes, and every changed count is explained in the PR; the labelled set runs in CI and prints per-vendor rates; the property check passes.

---

## Phase 3: Publish rules and the safe-version table

**Goal:** the worker publishes content-addressed public files and `index.json` to a public Storage bucket, under the D-47 contract.

| Unit | Does | Model | Depends on | Verify |
|---|---|---|---|---|
| U3.1 | Check the D-50 **verify** items: CORS for the page's origin, `cacheControl` behaviour on Free, egress after the backfill. Results dated in the docs | sonnet | none for the docs pass (no stack); any local probe runs in the platform lane's stack slot and proves only origin headers; the hosted probe bucket and its deletion need K-GO (K-GO given 2026-12-05); BG-FULLFILL for egress (owner 2026-12-04, amended the same day) | Dated results; local results recorded as local only, and the D-50 **verify** markers stay until the hosted probe has run; probe bucket deletion read back; egress measured against the Free quota |
| U3.2 | Bucket setup: public read only, no `storage.objects` policies for anon or authenticated, hashed files write-once (`upsert=false`), explicit cache headers (D-50) | opus | U3.1's hosted CORS and `cacheControl` results recorded | Anon upload and overwrite attempts fail (added to the U0.6 test) |
| U3.3 | Matcher: unknown rule kind, status, comparison or profile id from published data is `unverified` ("update the CLI"); the generic fallback stays server-side (D-47) | opus | U2.9, in the matcher lane (owner 2026-12-04) | Unknown-kind, unknown-status and unknown-profile fixtures give `unverified` |
| U3.4 | JSON Schemas for every published file at `schema_version` 1.0, checked in CI (D-47) | opus | U3.3, the Phase 2 exit (U2.11 and U2.13b merged) | Schemas validate sample files; a file with a removed field fails; two-way compatibility: new output validates against every frozen 1.x schema in `schemas/v1/`, and frozen 1.x samples validate against the new schema; Ajv lives in `scripts/`, never in the matcher; also owns the CLI output schema and Phase 3's `ci.yml` changes |
| U3.5 | Publish jobs: `publish_vendor`, `publish_signals`, `publish_safe_versions`, `publish_index`, `collect_old_files`; data files before the index; `seq` from `publish_seq`; one file per job for the 2 s CPU limit; `publish_log.published_at` stamped (D-53, D-54) | opus | U3.2, U3.4, U3.6, P1 (site pivot: CVSS pick) | Every index names only files that exist; an EPSS update changes only the signals file and the index; a withdrawn record stays as `withdrawn`; each hash in `index.json` equals the sha256 of its file; `seq` only increases; held jobs are released and each publishes once (local stack); U3.5 has no hosted deploy: U3.7's HQ step deploys the worker, drains the held jobs and reads back `failed_jobs = 0` and held = 0 (owner 2026-12-04) |
| U3.6 | Safe-version table per product and train, with `no_fix`, `enumerated_only`, `unparsed`, `unmapped`, `no_data_in_window` rows and `lowest_clear_kind` (D-39 (1)) | opus | U3.3, the Phase 2 exit (U2.11 and U2.13b merged) | Property test: no row gives a version for a train with any of those causes; every given version has a `lowest_clear_kind` |
| U3.7 | Hostile-record fixture: non-HTTP references dropped, text kept as plain strings (C23) | sonnet | U3.5 | Fixture passes through ingest and publish unchanged as text. After it merges, its HQ step deploys the worker with the publish handlers, drains the held jobs (read back `failed_jobs = 0`, held = 0), enables the publish schedules, and BG-LAG starts (owner 2026-12-04) |
| U3.8 | Seven-day publish-lag measurement from `publish_log`, ingest and publish lag separately (D-11); the seven days start when U3.7 has merged and its HQ step enables the publish schedules; the first catch-up drain of held jobs is left out (BG-LAG; the owner 2026-12-04, amended the same day) | sonnet | U3.5 | Report shows p95 under 60 minutes, or the gap is explained |
| U3.9 | (Site pivot) Catalog schema 1.1, migration and seed for end-of-life train rows, upgrade links, vendor `hosts[]` and `hardware_eol_url` (D-67, D-69). The lint part is slice P4. Content: site pivot plan, U3.9 | opus | U3.4, P4 | Site pivot plan, U3.9 (Exp. and Check) |
| U3.10 | (Site pivot) End-of-life train rows for the owner's gear first; every other product a product-level `unknown` row (D-67). **[owner]** checks each source page (gate K-EOL) (panel, the owner 2026-12-05: a consensus panel checks them; rows not passed by the panel or the owner merge only as product-level `unknown`). Pilot MSPs' trains follow as a catalog-only PR after recruitment. Never blocks U3.11 or U4.13. Content: site pivot plan, U3.10 | sonnet, panel | U3.9, U3.6 (`trainOf`) | Site pivot plan, U3.10 |
| U3.11 | (Site pivot) Publish end-of-life fields in `catalog.json` and `safe-versions.json`; the table's public name; the train warning in the daily ops check (D-67, D-68). `eolDisplay` is slice P2. Content: site pivot plan, U3.11 | opus | U3.9, U3.5, U3.6, P2 | Site pivot plan, U3.11 |

Site pivot units (added 2026-12-02): U3.9 to U3.11 come from `docs/plans/2026-12-02-site-pivot-plan.md`, which holds their content; the rows above only point to it. The ops-check train warning (a train row's `as_of` older than 9 months, or an `eol_date` within 60 days; D-67) is U3.11's, in `scripts/ops-check.ts`, not U1.8's (C-07). Its section 7 adds to U3.4 and U3.5 the additive `cvss_cna` and `cvss_adp` objects in vendor files, derived at publish time with slice P1's CVSS pick (so U3.5 depends on P1; D-54), and to U3.6 the pure `trainOf(product, version)` export (F-08).

**Phase 3 exit (from ROADMAP):** every published file validates against its schema; a property test shows no safe-version row gives a version for a train with a `no_fix`, `enumerated_only`, `unparsed`, `unmapped` or `no_data_in_window` cause, and every given version has a `lowest_clear_kind`; the unknown-kind, unknown-status and unknown-profile fixtures give `unverified`; a withdrawn record stays in its file as `withdrawn`; every index names only files that exist, and a daily EPSS update changes only the signals file and the index; the anon-key test also fails to write to the bucket; over 7 days, `publish_log` shows records reaching published files within 60 minutes at the 95th percentile, with ingest and publish lag shown separately (D-11); every catalog product has train rows or an explicit `unknown` row, and adding or removing `eol` data changes no safe-version status, version or verdict count (D-67).

---

## Phase 4: CLI with CSV, and the pilot

**Goal:** MSPs run one binary against a CSV and get per-client, per-device verdicts and priority, with local history; real sessions on real gear.

| Unit | Does | Model | Depends on | Verify |
|---|---|---|---|---|
| U4.1 | Publish the versioned CSV spec (D-55) before any code reads it | sonnet | none (starts now; the owner 2026-12-04) | Spec in `docs/`; reviewed by the owner |
| U4.2 | `packages/cli` scaffold (Deno), per-user data, state and key directories with 0600/0700 on Unix (D-56), `--state-dir` | sonnet | none (starts now, Deno-only; the owner 2026-12-04) | Tests create the folders with the right modes on Unix. Owns `packages/cli/**` incl. `packages/cli/deno.json`; no root `package.json` or lock change; merges only with its own `ci.yml` Deno step in the same PR (non-zero test count, one failing run shown) and waits for any open `ci.yml` PR (2026-12-04 doc review) |
| U4.3 | `sync` with every ARCHITECTURE 4.1 check: hash mismatch after one retry, 404 refetch, `seq` rollback refused, vanished CVE `unverified`, 24-hour stale limit, update notice, path allowlist; fetches every file whole; no inventory in requests (D-53, D-59) | opus | U4.2, U3.4 merged | One test per sync check; a test records network calls and finds only GETs of published files |
| U4.4a | CSV parsing and row validation per the U4.1 spec (K-CSV accepted); a row that fails is `unverified` with the reason, never dropped. Split from U4.4 (owner 2026-12-05); Lane C2 | sonnet | U4.1, U4.2 | Row errors name the line and are never skipped |
| U4.4b | Resolution against the synced catalog: through catalog aliases; unresolved rows and pattern failures `unverified` with the reason; `rules_format` major mismatch makes every device `unverified`. Split from U4.4 (owner 2026-12-05) | sonnet | U4.4a, U4.3 | Unresolved rows `unverified` with the reason; mismatch test |
| U4.5 | `check`: matcher, priority (D-34: the adopted rows, called through slice P1's exported `priority(item, device, signals)` and U4.18's adapter; `check` builds no table of its own), fix hints (ARCHITECTURE 5.1), `not_listed` and `not_affected` counts (D-21) | sonnet | U4.4, U4.18, P1 | The sample watchlist as a CSV gives the pilot verdict counts, except Phase 2 changes listed in the PR |
| U4.6 | Local history and `ack` (D-35, D-56): atomic write, one `.bak`, withdrawn marking, permission warning | opus | U4.5 | Interrupted-write test leaves a valid file; withdrawn CVE moves to withdrawn |
| U4.7 | Output: per-client JSON and CSV with `schema_version`, coverage, data age; exit codes 0, 1, 2; CSV formula cells neutralised (C23); safe client file names; issue link (D-48); hostile-name fixture | opus | U4.5 | Tests for each exit code; hostile-name fixture writes nothing outside the CLI's folders; no key or inventory value in logs or errors |
| U4.8 | `safe-versions` command | sonnet | U4.3, U3.4 merged | Output matches the published table |
| U4.9a | Release pipeline on the U4.2 scaffold: tagged CI only, four targets from one Linux runner, pinned Deno, frozen lock, `SHA256SUMS`, attestations, service-role-key scan of the binaries, size recorded (D-51, C24). Owns its own workflow file; any `ci.yml` change follows the one-owner rule. Split from U4.9 (owner 2026-12-05); Lane C2 | opus | U4.2 | Proven by a dry run without a tag (the `release-tags` ruleset blocks tags until U4.9 defines who creates them); checksums and attestations verify on the dry run; the scan passes |
| U4.9b | The rest of U4.9: baked permissions final, first-run guide for SmartScreen and Gatekeeper, first tagged release. Split from U4.9 (owner 2026-12-05) | opus | U4.9a, U4.7 | Checksums and attestations verify; the scan passes; binary runs on a clean machine; each binary smoke-tested on its own OS runner (`--version`, then the sample CSV against golden output); built twice and hashes compared once, result recorded; no caches; `contents: write` and `id-token: write` on the publish job only; zizmor passes (CI plan section 7; attestations on a private repo and harden-runner are **verify**) |
| U4.10 | Pilot: the owner's own gear, then 2 or 3 MSPs, 3 to 5 sessions, write-ups in `docs/pilot/`; ask which consoles they run; answer Q-02. **[owner]** | owner | U4.9, U4.11, U4.13 and U4.18 (site pivot) | 3 MSP write-ups, plus the owner's own-gear write-up; Q-02 answered with a dated line. The owner's own-gear session (amended 2026-12-04, the owner) is held on the first tagged release binary from U4.9 (K-GO tag), after U4.9, U4.11, U4.13 and U4.18 have all merged; it counts as run only when its write-up is merged in `docs/pilot/` and lists each device's verdict checked against the owner's own record of what is patched. A device the owner knows is affected that shows as `not_listed` or `not_affected` is a must-fix and blocks the Phase 5 and 6 early starts and OP-4 W7 to W9 until the fix merges. It does not count toward the 3 MSP sessions or the pilot MSP's Windows first-run check |
| U4.11a | Privacy test harness (rule 3) against the U4.2 scaffold: the no-`--allow-net` runs, the network-namespace no-network run, the whole-file-GET network recorder. Split from U4.11 (owner 2026-12-05); Lane C2 | opus | U4.2 | Each harness check fails on a deliberately leaking change, shown once; green in CI |
| U4.11b | Privacy tests, the per-command cases (rule 3), on U4.11a's harness. Together with U4.11a: CLI tests run without `--allow-net` except sync tests (`--allow-net=127.0.0.1`); a no-network run inside a network namespace (`sudo unshare -n`, route check first); a network recorder allowing only whole-file GETs of allowlisted paths, no query strings, version-only `User-Agent`; an inventory canary string that must not appear in any request, log, error, snapshot or file outside the user's folder; a lint failing on any `fetch(` outside the sync module. Split from U4.11 (owner 2026-12-05) | opus | U4.11a, U4.3, U4.7 | Each test fails on a deliberately leaking change, shown once; all green in CI |
| U4.12 | (Site pivot) `check --json` and agent mode `--for-agent` (D-66). After the first pilot session. Content: site pivot plan, U4.12 | opus | U4.7, U3.4, U3.11 (vendor `hosts[]`) | Site pivot plan, U4.12 (Exp. and Check) |
| U4.13 | (Site pivot) End-of-life field and banner in CLI output (D-67). **Pilot path:** before the first pilot session. Content: site pivot plan, U4.13 | sonnet | U3.11, U4.5, U4.7, P2, U3.6 (`trainOf`) | Site pivot plan, U4.13 |
| U4.14 | (Site pivot) CLI print path for the condition line and the upgrade-tool link (D-69); the mapping is slice P3b. After the first pilot session. Content: site pivot plan, U4.14 | sonnet | P3b, U4.5, U3.10, U3.11, U3.5 | Site pivot plan, U4.14 |
| U4.16 | (Site pivot) `SKILL.md` and the "what leaves your machine" doc (D-66). After the first pilot session, and before any MSP is told about agent use. Content: site pivot plan, U4.16 | sonnet | U4.12, U4.9 | Site pivot plan, U4.16 |
| U4.18 | (Site pivot) Priority table, adopted D-34 rows. The table, its tests and the oracle are slice P1 (`packages/display/src/priority.ts`); what stays here is the adapter from the published signals and vendor-file shape and the CSV device to P1's input type, under `packages/cli/`. **Pilot path:** merges before U4.5, which wires it in place of the old table; nothing else in U4.5 changes. Also (K-CSV, the owner 2026-12-05): U4.18 edits P1's `priority.ts` so each device tag stands alone. An invalid `internet_facing` or `criticality` adds `device_tag_invalid` and is ignored; the other tag, if valid, still counts (`docs/csv-spec.md`, tag rules). Content: site pivot plan, U4.18 | opus | P1, U4.4, U3.4, U3.5 | Site pivot plan, U4.18 (oracle: the two priority-table research files over the frozen corpus) |

Splits (owner 2026-12-05): U4.4, U4.9 and U4.11 are split into a and b rows above; the a parts start on the U4.2 scaffold as Lane C2 (overlay section 5a). Wherever this plan names U4.4, U4.9 or U4.11, or "Phase 4's code units (U4.1 to U4.9, U4.11, …)", both parts count. Same quality rules: one PR per unit, tests first, a fresh reviewer, every must-fix and should-fix fixed.

Site pivot units (added 2026-12-02): U4.12, U4.13, U4.14, U4.16 and U4.18 come from `docs/plans/2026-12-02-site-pivot-plan.md`, which holds their content. U4.15 and U4.17 were merged into U4.12 and U4.16, and U4.19 (`mcp serve`) is not a unit, so those numbers are unused. Only U4.13 and U4.18 are on the pilot path. U4.12, U4.14 and U4.16 are tracked on this phase's checklist but are not part of its exit, and do not gate Phase 5 or Phase 6; each must be Done or cut with a reason before the Phase 7 launch notes (site pivot plan, section 6). Its section 7 adds a scenario to U4.3: `index.json` may list `v1/texts.<sha>.json` and `v1/model-text.<sha>.json`; the CLI accepts them, never fetches them and does not fail, before the first CLI release (D-53, 2026-12-02). U4.5 depends on slice P1 and U4.18 (X-04). U4.14's mapping is slice P3b, so U6.9 does not wait on U4.14.

**Phase 4 exit (from ROADMAP):** the sample watchlist in `packages/matcher/scripts/sample-watchlist.json`, run as a CSV through the CLI, gives the pilot verdict counts except where Phase 2 changes were expected (listed in the PR); each binary runs on a clean machine with nothing installed, and on one pilot MSP's Windows machine after the documented first-run steps; release checksums and attestations verify; a test records the CLI's network calls and finds only GETs of published files; a test shows no API key or inventory value in logs or error output; tests cover exit codes 0, 1 and 2, the `rules_format` mismatch rule and every sync check; the hostile-name fixture writes nothing outside the CLI's folders; 3 MSP sessions are written up in `docs/pilot/`; Q-02 has an answer; the end-of-life banner appears on a fixture device on an end-of-life train and changes no verdict or count (D-67); the priority tests, calling the priority function once per record of the frozen corpus `docs/research/data/priority-corpus-2026-12-02/`, reproduce the counts in `docs/research/2026-12-02-priority-table-recheck.md` (D-34). The condition line, agent-mode, `--json` and `SKILL.md` items (plan units U4.12, U4.14, U4.16) are tracked on Phase 4's checklist but are not part of this exit and do not gate the pilot sessions or the start of Phases 5 and 6; each is Done or cut with a reason before the Phase 7 launch notes (D-66, 2026-12-02).

---

## Phase 5: First console connector

**Goal:** `check --connector <name>` for the console the pilot MSPs run; WatchGuard if there is no signal, Meraki second (D-39).

| Unit | Does | Model | Depends on | Verify |
|---|---|---|---|---|
| U5.1 | Re-check the open items in `docs/research/console-apis.md` for the chosen vendor; record dated results | opus | Phase 4 pilot answer | Each **verify** item for that vendor resolved or listed |
| U5.2 | Key handling: environment variable or user-only file, redacted everywhere; startup capability check refuses a write-capable key without the override flag; fixed vendor hosts, no base URL option (D-57) | opus | U5.1; Phase 4's code units (U4.1 to U4.9, U4.11, U4.13 and U4.18; not U4.12, U4.14 or U4.16, D-66) merged and the first pilot session run (owner 2026-12-04) | Redaction test; a write-capable key is refused; no code path takes a host from input |
| U5.3 | Connector: list client accounts and devices with model and firmware; scope per account (accounts seen, devices returned, devices without firmware or not cloud-managed as `unverified`) | opus | U5.2 | Contract test against recorded, scrubbed responses; a test fails if any fixture holds a string shaped like the API key; CI makes no live console calls |
| U5.4 | Firmware label to catalog version map; unmapped labels `unverified` | sonnet | U5.3 | Test per mapped label; an unknown label is `unverified` |
| U5.5 | Run against a real account with at least two client accounts **[owner]** with an MSP | owner | U5.4 | Device counts match the MSP's own; results match a CSV run of the same devices |

**Phase 5 exit (from ROADMAP):** against a real account with at least two client accounts, the device count per account matches the MSP's own count, with any difference explained, and the results match a CSV run for the same devices; the contract test passes in CI; the key-redaction test passes; a key that can write is refused without the override flag; there is no way to point the connector at another host.

---

## Phase 6: In-browser page and coverage page

**Goal:** a static page for small shops that gives the same verdicts as the CLI, plus a public coverage page. Needs Q-01 (name).

| Unit | Does | Model | Depends on | Verify |
|---|---|---|---|---|
| U6.1 | `apps/web` scaffold (React 18, Vite 5, React Router 6), static on Netlify; strict CSP with `connect-src` limited to the data host; CVE text as text only (C23); service-role-key scan of the bundle (C24) | sonnet | Phase 4's code units (U4.1 to U4.9, U4.11, U4.13 and U4.18; not U4.12, U4.14 or U4.16, D-66) merged and the first pilot session run (owner 2026-12-04), Q-01 | CSP header present; scan passes |
| U6.2 | Sync in the browser: fetch `index.json` and every vendor file whatever the user picks; same checks as the CLI where they apply | opus | U6.1 | Network log shows the same file set for two different device lists |
| U6.3 | Pick products, enter versions, results as in the CLI; device list saved to and opened from a user file; nothing uploaded | sonnet | U6.2 | Shared test gives the same verdicts in the browser as in the CLI for the sample list |
| U6.4 | Coverage page: vendors, window, per-vendor accuracy (D-45), known gaps (D-49), freshness; readable without JavaScript | sonnet | U6.1 | Renders with JavaScript off |
| U6.5 | Accessibility check at WCAG AA for the main flow; first-time user test **[owner]** finds the tester | sonnet, the owner | U6.3; site pivot: U6.6, U6.7, U6.9, U6.10 (X-03) | Checker passes; tester checks three devices without help |
| U6.6 | Browser tests (Playwright, Chromium only, on `vite preview`): the sample inventory renders verdicts with no console errors; `page.route` fails any request that is not a GET to the same origin or the data host, or that carries the canary; the CSP header from `_headers` is asserted; the coverage page renders with JavaScript off; browser and CLI verdicts match (U6.3) | sonnet | U6.3, U6.4; site pivot: U6.7, U6.9, U6.10 (X-03) | All green in CI; a deliberate extra request fails the route test, shown once |
| U6.7 | (Site pivot) Home page: checker, lowest-version table, CLI download; hero and wording rules (D-68). Content: site pivot plan, U6.7 | sonnet | U6.1, U6.3, U3.11, P2, Q-01; U6.9 for the table-row links (overlay section 12) | Site pivot plan, U6.7 (Exp. and Check) |
| U6.9 | (Site pivot) Per-CVE page at `#/cve/<ID>`, template only (D-65, D-69, D-67). Content: site pivot plan, U6.9 | opus | U6.1, U6.2, U6.3 (links from checker results), U6.11, U3.11, U3.5, P2, P3b | Site pivot plan, U6.9 |
| U6.10 | (Site pivot) Vendor `solutions` and `workarounds` quotes, verbatim (D-69). Content: site pivot plan, U6.10 | sonnet | U6.9, U6.11 | Site pivot plan, U6.10 |
| U6.11 | (Site pivot) Publish the site-only CVE text file `v1/texts.<sha>.json` (D-47, D-69). Content: site pivot plan, U6.11 | opus | U3.5, U3.7 | Site pivot plan, U6.11 |

Site pivot units (added 2026-12-02): U6.7 and U6.9 to U6.11 come from `docs/plans/2026-12-02-site-pivot-plan.md`, which holds their content. U6.8 was merged into U6.7, so that number is unused. Its section 7 adds scenarios to U6.1 (CSP and `_headers`, no analytics package), U6.3 (typing a version never changes the URL), U6.4 (no miss-rate claim until U7.1), U6.5 (the WCAG check covers the home page, checker and CVE page) and U6.6 (canary version, no cross-origin script, no request holding a CVE ID); the overlay's dispatch headers carry them. U6.5 and U6.6 run after U6.7, U6.9 and U6.10 (X-03). U6.11 is publish code, not `apps/web`.

**Phase 6 exit (from ROADMAP):** a shared test gives the same verdicts in the browser as in the CLI for the sample list; the browser's network log shows only GETs of published files, and the same set of files for two different device lists; a person who has never seen the page checks three devices without help; the coverage page is readable without JavaScript; accessibility checks pass at WCAG AA for the main flow (site pivot: the home page, checker and CVE page); typing a version changes nothing in the URL, opening a CVE from a checker result sends no request holding its ID, the built site loads no third-party script, and the home page has no "AI" wording in hero or navigation (D-68).

---

## Phase 7: Hardening, accuracy and launch

| Unit | Does | Model | Depends on | Verify |
|---|---|---|---|---|
| U7.1 | Grow the labelled set; publish per-vendor missed-CVE rate with intervals and checked counts; vendors under the minimum marked "unvalidated" (D-45). **[owner]** reviews labels | opus | Phases 5, 6 | Coverage page shows rates and counts |
| U7.2 | Recovery: delete and rebuild the database from the backfill once, timed (D-44). **[owner]** approves | opus | Phases 5, 6 | Rebuild time recorded; published files match before and after |
| U7.3 | Security review: CLI key handling, local file permissions, published-data integrity (revisit signing, D-59), Edge Function auth, anon access | opus | Phases 5, 6 | Findings fixed or listed with a reason |
| U7.4 | Monitoring: ingest lag, publish lag, job backlog, open `ingest_issues`, unmapped products over 24 hours | sonnet | U3.11, U3.5, U2.1 (owner 2026-12-04) | Each alert fired once in a test |
| U7.5 | Launch notes: what it does and does not, coverage window, known gaps (D-49), accuracy method | sonnet | U7.1 | Notes reviewed by the owner |
| U7.6 | (Site pivot) Model-text guards in a new workspace `packages/model-text`, written before any model is called (D-65). Content: site pivot plan, U7.6 | opus | U6.9, U6.11 | Site pivot plan, U7.6 (Exp. and Check) |
| U7.7 | (Site pivot) Scheduled two-part model-text generator and site wiring (D-65). Built and tested against a fake model API; only its first real model call needs the prepaid model API key **[owner]** (gate K-MODELKEY). Adds the model-text run check to `scripts/ops-check.ts` after U7.4 (C-07). Content: site pivot plan, U7.7 | opus | U7.6, U6.9, U6.10 (both edit the CVE page), U6.11, U7.4, P5 | Site pivot plan, U7.7 |
| U7.8 | (Site pivot) Switch-on gate and monthly sample: **[owner]** reads real output (gate K-MODELREAD gates `MODEL_TEXT=on`; D-65). Content: site pivot plan, U7.8 | sonnet, the owner | U7.7 | Site pivot plan, U7.8 |

Site pivot units (added 2026-12-02): U7.6 to U7.8 come from `docs/plans/2026-12-02-site-pivot-plan.md`, which holds their content. Exception to the phase order (D-65, 2026-12-02): they may run as an early wave once U6.9 has merged, beside Phases 5 and 6. They are optional: if `MODEL_TEXT` will not be switched on, each is cut with a reason before the launch notes, and the exit's model-text clause does not apply. U7.7's design choices were settled in review 2 (`docs/reviews/2026-12-02-site-pivot-plan-review-2.md`); the Actions minutes allowance and the model name and price stay **verify**. Its section 7 adds to U7.1: once rates are published, the home page may add the "published miss rate" claim with date and counts (D-68). U7.5 waits until U4.12, U4.14, U4.16 and U7.6 to U7.8 are each Done or cut with a reason.

Launch checklist (from ROADMAP): coverage window stated on every output and page; known gaps on the coverage page; accuracy method and per-vendor results published; rebuild timed; monitoring alerts live (ingest lag, publish lag, failed jobs, unmapped products over 24 hours); security review closed.

**Phase 7 exit (from ROADMAP):** per-vendor accuracy is published with intervals; a full rebuild from backfill has been done and timed; the security review's findings are fixed or listed with a reason; every launch checklist item is done; if model text is switched on, the injection test set passes, including a dry run through the real model, 20 dry-run outputs have been read and logged in `docs/reviews/`, the off switch has been tried once and took published text off the live site within the time the plan sets (U7.7), `check-workflows` fails a job that references both the model key and the service role key, and the daily ops check fails when the model-text job has failed or not succeeded in 25 hours (D-65).

---

## Risks and how each phase checks them

| Risk | Consequence | Checked in | How |
|---|---|---|---|
| Public roles can read or write the database | Tampered rules, wrong verdicts | 0, 3, 7 | Two-layer access test (U0.6); bucket write test (U3.2); security review (U7.3) |
| A write credential leaks from CI | Silent wrong verdicts for every user (no signing, D-59) | 0, 4, 6 | Reviewed environment and workflow policy check (U0.7, U0.8); binary and bundle scans (U4.9, U6.1) |
| Supabase Free pauses or scheduled workflows stop after 60 days | Data goes stale | 0, 1 | C29 tests and mitigation (U0.11); ops check (U1.8) |
| The matcher does not run in an Edge Function | Ingest design breaks | 0 | Stub function (U0.9) |
| Upstream data differs from the fixtures' source | Pilot counts do not reproduce | 1 | C7 diff (U1.1); backfill count check (U1.7) |
| Ingest misses or double-counts records | False negatives, noise | 1 | Idempotent replay tests; second backfill changes nothing |
| An unmapped product string hides affected devices | Silent miss | 2 | Vendor-wide `unverified` and 24-hour alert (U2.1) |
| A matcher heuristic hides an affected version | Silent miss | 2, 3, 7 | Fixtures from real records, property check, labelled set (U2.13a, U2.13b, U3.6, U7.1) |
| Published files and index disagree | CLI sees partial data | 3, 4 | Index-names-only-existing-files test (U3.5); sync checks (U4.3) |
| The CLI leaks inventory or keys | Exposure of who runs what | 4, 5 | Network-call recording, redaction tests (U4.3, U4.7, U5.2) |
| Unsigned binaries put MSPs off | Pilot stalls | 4 | First-run test on a pilot MSP's Windows machine (U4.9) |
| A connector key can write to client firewalls | Wide compromise if leaked | 5 | Capability check refuses write keys (U5.2) |
| The browser page reveals what a shop runs | Privacy break | 6 | Same file set for two device lists (U6.2) |
| Accuracy is overstated | Users trust a weak result | 2, 7 | Intervals and minimum counts (D-45) |

---

## Open questions

| # | Question | Needed by |
|---|---|---|
| OQ-1 | Settled 2026-11-24 by panel consensus (D-58 dated line): `public` stays on the Data API; Edge Functions and CI use supabase-js with the service role key; no `postgres` connection string is stored | Done |
| OQ-2 | Settled 2026-11-24 (D-58 dated line): `service_role` calls `claim_jobs` over RPC; the Phase 0 check tests exactly that | Done |
| OQ-3 | Settled 2026-11-25 (owner): private repository `github.com/Doogit/EdgeWatchlist` on GitHub Pro, so reviewed environments work on a private repo. 2026-11-27: corrected; environments and deployment branches work on private Pro, but required reviewers do not (D-58 dated line). The 60-day rule is stated for public repositories (**verify** in U0.11) | Done |
| OQ-4 | Fixed 2026-11-24: ARCHITECTURE sections 1 and 3.5 now use hashed names, as 4.1 and D-53 do | Done |

## Deferred to follow-up work

- npm/JSR publishing of the matcher, a second connector, more vendors (Q-06), the OSV package lane, webhook actions: after the pilot (ROADMAP "After the pilot").
- Dependabot or similar for keeping pinned action SHAs current: consider after Phase 0 if updates become a chore.

---

## Progress checklist

From U0.13 (D-60 dated line, 2026-11-27, the owner), this checklist moves to `docs/progress.md`, a gitignored file on the owner's machine, and is ticked there with no PR. The list below is then frozen and replaced by a pointer. Until U0.13 it is ticked here as before.

**Frozen 2026-12-05 (U0.13 applied).** The live checklist is `docs/progress.md` on the owner's machine. Do not tick lines below.

Phase 0
- [x] U0.1 Monorepo and tooling (PR #1, merged 2026-11-25)
- [x] U0.2 CI workflow (PR #12, merged 2026-11-27; green on `main`; red-CI and tag-pin demos shown)
- [x] U0.3 Supabase Free project and link **[owner]** (stage A review merged, PR #2; stage B H1 read back 2026-12-01, CLI linked 2026-12-02)
- [x] U0.4 Platform migration (code merged: PR #6, fixed by #9, 2026-11-26; H1 read back; K-AUTH done 2026-12-02)
- [x] U0.5 Catalog seed script (code merged: PR #27, 2026-12-02; H3 passed 2026-12-02, run 46949766206)
- [x] U0.6 Access tests (code merged: PR #18, 2026-12-01, probe fix PR #33; H4 passed 2026-12-02, run 46952799042)
- [x] U0.7 Key handling **[owner]** (all four rows read back 2026-12-02)
- [x] U0.8 Workflow policy check (code merged: PR #7, fixed by #10, 2026-11-26; real workflows pass in CI on `main`, run 46039727000, 2026-11-27)
- [x] U0.9 Matcher in an Edge Function (code merged: PR #8, fixed by #11, 2026-11-26; H2 passed 2026-12-02)
- [x] U0.10 `NOTICE` text **[owner]** (PR #5; CVE Terms of Use text added in 2d146d3, 2026-12-01)
- [x] U0.11 C29 verify tasks (PR #3, merged 2026-11-25)
- [ ] U0.12 Wedge note (U0.12a merged, PR #4; U0.12b per-device comparison In-Progress)
- [x] U0.2b CI follow-up (PR #17 merged 2026-11-28, fixed by #29; `workflow_dispatch` run on `main` green 2026-12-01, run 46796885896)
- [ ] U0.13 Repository settings **[owner]** (applied by agent via gh api, the owner 2026-12-05, except step 7)
- [x] U0.14 Repo policy checks (PR #15, merged 2026-11-28)
- [ ] Phase 0 exit checked

Site pivot early slices (OP-P)
- [x] P0 `packages/display` scaffold (PR #36, merged 2026-12-03)
- [x] P1 Priority table (U4.18 early) (PR #41, merged 2026-12-03)
- [x] P2 End-of-life display (U3.11 early) (PR #40, merged 2026-12-03)
- [x] P3a CVSS vector fixture and label sheet (U4.14 early) (PR #35, merged 2026-12-03)
- [ ] P3b Condition mapping (U4.14 early; K-VECTORS passed by panel 2026-12-05, 977b34f; Lane C2)
- [x] P4 Catalog lint for lifecycle rows (U3.9 early) (PR #38, merged 2026-12-03)
- [x] P5 Workflow rule 4 and environment allowlists (U7.7 early) (PR #39, merged 2026-12-03)
- [x] P6 Texts file size measurement (U6.11 early, optional) (PR #37, merged 2026-12-03)

Phase 1
- [x] U1.1 deltaLog schema and C7 diff (PR #16)
- [x] U1.2 Schema additions (PR #32, 2026-12-01; hosted apply pending)
- [x] U1.3 Function auth and schedules (PR #31, 2026-12-01; hosted apply and K-VAULT pending)
- [x] U1.4 `ingest-cves` (PR #49, 2026-12-03; hosted: applied and deployed, first invoke and schedule wait on K-VAULT) (done 2026-12-04, e642c6f)
- [x] U1.5 Worker skeleton (PR #48, 2026-12-03; hosted: applied and deployed)
- [ ] U1.6 `ingest-kev` and `ingest-epss`
- [x] U1.7 Backfill (PR #54, 2026-12-04; the backfill itself has not been run)
- [x] U1.8 Ops check (PR #52, 2026-12-04; hosted steps not done: `0009`, `ops-status` deploy, cron job enable)
- [ ] Phase 1 exit checked

Phase 2
- [x] U2.1 Alias resolution (#63, merged 2026-12-05; `0011` hosted, `alias-reconcile` active)
- [x] U2.2 Unresolved-strings list (PR #78, merged and run on hosted 2026-12-07)
- [x] U2.3 Catalog seed Action (PR #72, merged and hosted 2026-12-07)
- [ ] U2.4 Catalog review **[owner]**
  - [ ] U2.4 `version_pattern`
  - [ ] U2.4 `platforms`
  - [ ] U2.4 `own_filer_org_ids`
  - [ ] U2.4 aliases (after U2.2)
- [ ] U2.5 NOT NULL migration
- [x] U2.6 Version exports (U2.6a PR #45, U2.6b PR #51; both merged 2026-12-03)
- [x] U2.7 C1 shapes (U2.7a #53; U2.7b #59, merged 2026-12-04; NORMALIZER_VERSION "2", HQ redeploys worker and ingest-cves)
- [ ] U2.8 Version patterns
- [x] U2.9 SonicWall train scoping (PR #64, merged 2026-12-05, `8416bf8`; NORMALIZER_VERSION "3", HQ redeploys worker and ingest-cves)
- [ ] U2.10 Exact-only non-vendor records
- [ ] U2.11 Platforms
- [x] U2.12 Re-normalisation jobs (PR #66, merged and hosted 2026-12-06)
- [x] U2.13a Labelled set (labels) **[owner]** (PR #65, replacing #61, merged 2026-12-05; K-LABELS accepted)
- [ ] U2.13b Runner and property check
- [x] U2.14 Matcher properties (PR #47, merged 2026-12-03)
- [x] U2.15 Per-record golden verdicts (PR #46, merged 2026-12-03)
- [ ] Phase 2 exit checked

Phase 3
- [ ] U3.1 D-50 verify items
- [ ] U3.2 Bucket setup
- [x] U3.3 Unknown-kind matcher change (PR #67, merged 2026-12-06)
- [ ] U3.4 JSON Schemas
- [ ] U3.5 Publish jobs
- [ ] U3.6 Safe-version table
- [ ] U3.7 Hostile-record fixture
- [ ] U3.8 Publish-lag measurement
- [ ] U3.9 Catalog schema and columns for end-of-life rows (site pivot)
- [ ] U3.10 End-of-life train rows, pilot gear first **[owner]** (site pivot)
- [ ] U3.11 Publish end-of-life fields (site pivot)
- [ ] Phase 3 exit checked

Phase 4
- [x] U4.1 CSV spec (PR #56, merged 2026-12-05; K-CSV accepted)
- [x] U4.2 CLI scaffold and directories (#55, merged 2026-12-04)
- [ ] U4.3 `sync`
- [ ] U4.4a CSV parsing and row validation (Lane C2)
- [ ] U4.4b Resolution against the synced catalog
- [ ] U4.5 `check`
- [ ] U4.6 History and `ack`
- [ ] U4.7 Output and exit codes
- [ ] U4.8 `safe-versions`
- [ ] U4.9a Release pipeline, dry run (Lane C2)
- [ ] U4.9b Release workflow, the rest and the first tagged release
- [ ] U4.10 Pilot **[owner]**
- [ ] U4.11a Privacy test harness (Lane C2)
- [ ] U4.11b Privacy tests, per-command cases
- [ ] U4.13 End-of-life field and banner (site pivot; before the first pilot session)
- [ ] U4.18 Priority table adapter (site pivot; before U4.5; the table is P1)
- [ ] U4.12 `--json` and agent mode (site pivot; after the first session, not part of the exit)
- [ ] U4.14 Condition line and upgrade link (site pivot; after the first session, not part of the exit)
- [ ] U4.16 `SKILL.md` and agents doc (site pivot; after the first session, not part of the exit)
- [ ] Phase 4 exit checked

Phase 5
- [ ] U5.1 Console API re-check
- [ ] U5.2 Key handling
- [ ] U5.3 Connector
- [ ] U5.4 Firmware map
- [ ] U5.5 Real-account run **[owner]**
- [ ] Phase 5 exit checked

Phase 6
- [ ] U6.1 Web scaffold and CSP
- [ ] U6.2 Browser sync
- [ ] U6.3 Device check and file
- [ ] U6.4 Coverage page
- [ ] U6.5 Accessibility and first-time user **[owner]**
- [ ] U6.6 Browser tests
- [ ] U6.7 Home page (site pivot)
- [ ] U6.11 Publish CVE text file (site pivot)
- [ ] U6.9 Per-CVE page, template only (site pivot)
- [ ] U6.10 Vendor quotes (site pivot)
- [ ] Phase 6 exit checked

Phase 7
- [ ] U7.1 Accuracy published
- [ ] U7.2 Timed rebuild **[owner]**
- [ ] U7.3 Security review
- [ ] U7.4 Monitoring
- [ ] U7.5 Launch notes
- [ ] U7.6 Model-text guards (site pivot; optional early wave after U6.9; Done or cut with a reason)
- [ ] U7.7 Two-part generator and site wiring (site pivot; optional; Done or cut with a reason)
- [ ] U7.8 Switch-on gate and monthly sample **[owner]** (site pivot; optional; Done or cut with a reason)
- [ ] Phase 7 exit and launch checklist checked

---

## Decision and progress log

| Date | Entry |
|---|---|
| 2026-11-25 | Phase 0 started. GitHub remote `Doogit/EdgeWatchlist` (private, Pro) created by the owner; `main` pushed. Supabase Free project `ujrvslhtxmigiztsiwdo` (us-west-1) created by the owner in a new org, since the existing Free org already had its project |
| 2026-11-25 | U0.1 merged (PR #1). Biome lint uses the recommended preset with the formatter and organize-imports off, because matcher source style differs and matcher source must not change in Phase 0; 13 lint warnings in matcher code remain warnings. Supabase CLI 2.122.1 pinned as a root dev dependency |
| 2026-11-25 | The owner's decisions (D-44 and the Local-first design paragraph in DECISIONS): pg_cron pausing test cut; phase exits may stay open on long waits; the orchestrator merges after independent review and green CI; the Dynamic Workflows overlay is the execution plan and this file stays the source of unit content. Layout and owner-only lists aligned with D-58 and the overlay |
| 2026-11-25 | Wave W0 merged: PR #2 (U0.3 stage A: `claim_jobs` dedup race fixed in `0001` before it is applied), PR #3 (U0.11), PR #4 (U0.12a). The owner: the ops role gets select-only RLS policies on its five tables in `0002` (D-42 dated line; superseded 2026-11-26: no ops role, see D-42 and D-58). SecAlerts ($90/month) dropped for U0.12b; OpenCVE free tier is the hands-on comparison, the owner creates the account. GitHub's 60-day rule applies to public repos only (D-44 dated line) |
| 2026-11-26 | Wave W1 merged: PR #6 (U0.4), #7 (U0.8), #8 (U0.9). Their first review was a single friendly pass and missed real defects; an adversarial review found them, and the fixes merged as #9, #10 and #11 (correction comments on #6 to #8). Panel option B (D-42/D-58 dated lines): no `ops` login role, because pg_net gives PUBLIC DML on its queue tables; `OPS_DB_URL` and K-OPS-PW cut; new the owner gate K-AUTH (hosted signup off before H1). The workflow check now allows no `*DB_URL*` secret. Review rule added to CLAUDE.md; every nit is logged in `docs/reviews/nits.md`. PR process (draft until the final review, severity counts, correction comments) added to the global session-playbook |
| 2026-11-27 | U0.2 merged: PR #12 adds `ci.yml` (Node, Deno 2.8.1, workflow policy check, local Supabase DB; actions SHA-pinned; `contents: read`; no secrets). Two adversarial lenses (supply chain, opus; real run logs, sonnet), each finding re-checked by a skeptic: 0 must-fix, 1 should-fix (empty-key guard did not fail under `bash -e`; fixed), 7 nits (1 fixed, 6 in `docs/reviews/nits.md`). Green on `main`: https://github.com/Doogit/EdgeWatchlist/actions/runs/46039727000. Demos on draft PRs, closed unmerged: broken matcher test turns CI red (#13, https://github.com/Doogit/EdgeWatchlist/actions/runs/46039952133, `402 !== 403`); `actions/checkout@v4` fails the workflow check (#14, https://github.com/Doogit/EdgeWatchlist/actions/runs/46039956941, rule 1). CI runs on push only for `main`, so a demo needs a PR. U0.8's "real workflows pass" closed |
| 2026-11-28 | U0.14 merged: PR #15 adds `scripts/check-matcher-purity.ts` (regex tripwire over the raw text of matcher `src/**`: only `./name.ts` imports, the plan's banned tokens plus `performance`, `Temporal` and `navigator`, no runtime dependencies in the matcher manifest) and `scripts/check-catalog.ts` (shape taken from the 7 real files, slug format, file name matches the vendor slug, unique vendor and product slugs, aliases unique within a vendor and across vendors). Both run in `npm test -w scripts`. Tests first per section 4a: 77 red at `97f5b58`, 149 green at HEAD. The real tree passes both with no exception, and `packages/matcher` is unchanged. Opus adversarial review (diff only) plus a re-review: 0 must-fix, 3 should-fix (all fixed), 14 nits (3 fixed, 11 open or won't fix in `docs/reviews/nits.md`) |
| 2026-11-27 | U1.1 starts before the Phase 0 exit (session H, orchestrator's call for parallel execution; the owner may stop it). It is research plus fixtures with no shared resource: no database, local stack, `ci.yml` or hosted project. Its 7 raw CVE JSON 5 fixtures go in `supabase/functions/ingest-cves/fixtures/`, not `packages/matcher/fixtures`, to keep the Phase 0 matcher freeze. U1.2 and U1.3 still wait for the Phase 0 exit |
| 2026-11-27 | U1.1 merged: PR #16 adds `docs/research/deltalog-schema.md`, `docs/research/c7-diff.md` and `.json`, and 7 raw vendor fixtures in `supabase/functions/ingest-cves/fixtures/`, pinned to cvelistV5 `49db688`. `publish_log.upstream_at` = the deltaLog item's `dateUpdated` (per record, equal to `cveMetadata.dateUpdated` for the newest listing), not `fetchTime`. The **verify** comment in `0001` stays (applied migration), and U1.2 or U1.4 carries the answer. C7 over 402 records: 260 identical, 141 fixture-builder key artefacts (`cpeProducts`/`cpes` and package keys), 1 real bounds change (CVE-2026-126256, updated upstream 2026-11-25), 0 rejected, 0 unverified. 9 records carry `siemens-SADP` ADP `affected`. Inputs for U1.2: no new column, a re-run duplicate guard for `publish_log`, `error` item shape not observed. Two opus adversarial lenses (data, contract): 2 must-fix and 9 should-fix (all fixed), 7 nits (3 fixed, 4 in `docs/reviews/nits.md`). CI green, run 46112220938 |
| 2026-11-27 | U0.2b ready, not merged. PR #17 adds:<ul><li>`ci.yml` jobs `changes` (fails safe, `--no-renames`), `static` (check-workflows, actionlint, zizmor, gitleaks, check-migrations), `tests-first` and `ci-ok`. `workflow-check` is folded into `static`.</li><li>`workflow_dispatch`, SHA-keyed push concurrency, and hard-coded sha256 pins.</li><li>`weekly.yml`, `dependabot.yml`, a PR template, `.gitleaks.toml` (empty allowlist), `.githooks/pre-push` (gitleaks per D-61, then `npm run verify`), and the `verify` and `prepare` scripts.</li></ul>Green on `ab4b64c`: run 46116550835.<br>Red demos, on draft PRs closed unmerged:<ul><li>Edited migration: #19, run 46113669617.</li><li>Injection: #20, run 46113945636.</li><li>Rename into docs runs `node`: #21, run 46114028138.</li><li>Already-green test: #22, run 46114104369.</li><li>Missing import: #23, run 46114158013.</li><li>No tests commit, then the n/a trailer: #24, runs 46114210637 and 46114436085 (attempt 1).</li><li>Cancelled job: #24, run 46114436085 (attempt 2), `ci-ok` failure.</li><li>Non-`test: fix` edit: #25, run 46114275545.</li><li>Docs-only, heavy jobs skipped: #26, run 46114323969.</li></ul>Hook demos, run locally: a fake key, a `.gitleaksignore` and a failing test each stopped the push.<br>Pending: the `workflow_dispatch` run, which can only run after merge.<br>Review: six passes, five of them opus, from three lenses. Counts are must/should/nit:<ul><li>Pass 1: 2/11/11.</li><li>Author: 1/1/0.</li><li>Pass 2: 2/1/4.</li><li>Pass 3: 0/2/3.</li><li>Pass 4: 0/1/3.</li><li>Pass 5: 0/1/3.</li><li>Pass 6: 0/0/3.</li></ul>Every must and should is fixed except one rejected should, the stricter docs class, which needs the owner's acceptance before merge. 12 nits are in `docs/reviews/nits.md`.<br>**Incident:** the first push ran the tests inside the hook. Git's exported `GIT_DIR` sent the fixture commits into the real repo and set `core.bare=true`. It was repaired at once, affected only this branch's refs, and was fixed with a regression test. U0.13 is unblocked once #17 merges. |
| 2026-12-02 | #17 (U0.2b) merged 2026-11-28; #18 (U0.6) merged 2026-12-01.<br><br>**#29 fixed `tests-first` for merge commits.** `diff-tree -m` had counted main's test files on any branch that merged `main`. Now a merge counts a file only when one of these holds:<ul><li>the merge itself edited it (`--cc`);</li><li>the merge changed it relative to the branch, and the branch had changed it since the merge base.</li></ul>Review (opus, separate context): 0 must-fix, 1 should-fix (fixed), 3 nits open in `nits.md`. #28's update-from-`main` merge then passed `tests-first`.<br><br>**#27 (U0.5) merged.** The branch was rebuilt on `main` without merges, and `test: U0.5 final review cases` was reworded to `test: fix ...`, as section 4a requires.<ul><li>On `main`, #18's `anon-check.sh` failed on the new `/rpc/seed_catalog`. A `test: fix` commit added it to the pinned RPC list, with an anon probe that expects 42501.</li><li>Security review: 0 must-fix, 0 should-fix, 1 nit.</li><li>Rule from now on: every new `public` RPC needs both an `anon-check.sh` list entry and a probe.</li></ul>**#28 (Dependabot) merged** with:<ul><li>supabase CLI 3.2.0, TypeScript 7.0.2 and yaml 2.9.1;</li><li>`@types/node` held at 22.x, with its majors ignored in `dependabot.yml`;</li><li>a `Tests-First: n/a (dependency bump)` trailer, which Dependabot PRs always need from us.</li></ul>**CLI 3 targets the local database unless given `--remote`** (`db push --remote`, `migration list --remote`; checked in `--help`). The overlay's HQ rows were updated.<br><br>`main` CI is green after all merges. |
| 2026-12-01 | U0.2b closed. The `workflow_dispatch` run of `ci.yml` on `main` (https://github.com/Doogit/EdgeWatchlist/actions/runs/46796885896) is green.<ul><li>`changes` gave code=true ("manual run").</li><li>`static` ran gitleaks over the full history ("resolved base: none") with no leaks.</li><li>`node`, `deno` and `db` ran and passed.</li><li>`tests-first` was skipped (PR-only), and `ci-ok` accepts that.</li></ul>That was the last U0.2b Verify item. U0.13 (owner, CI plan lines 207-249) is unblocked. |
| 2026-12-01 | Session J read-back of HQ prerequisites (names only, no values):<ul><li>`gh variable list`: empty, so K-VARS (`SUPABASE_URL`, `SUPABASE_ANON_KEY`) is not done.</li><li>`gh api repos/Doogit/EdgeWatchlist/environments`: no environments, and `gh secret list --env supabase-prod` returns 404, so K-ENV is not done.</li><li>`supabase/migrations/` on `main`: `0001` to `0003` only; no Phase 1 migration has merged yet.</li></ul>H1 to H4 wait on the owner for K-AUTH, K-SUPA, K-VARS and K-ENV. |
| 2026-12-01 | Session J, HQ progress:<ul><li>K-SUPA done: the Supabase MCP reaches `ujrvslhtxmigiztsiwdo`.</li><li>**H1 already applied, by an unrecorded run.** MCP `list_migrations` shows `0001` init, `0002` platform and `0003` seed_catalog; `list_tables` shows the 11 `public` tables, all with RLS on and 0 rows. K-AUTH was not done first, as the overlay requires.</li><li>K-VARS done by the agent at the owner's request: `SUPABASE_URL` and `SUPABASE_ANON_KEY` (the legacy anon JWT, which `anon-check.sh` sends as a Bearer) were pulled through the MCP and set with `gh variable set`.</li><li>K-ENV partly done: `supabase-prod` was created with a custom branch policy for `main` only (`gh api` read-back: `custom_branch_policies: true`, one `branch_policy` rule). `SUPABASE_SERVICE_ROLE_KEY` is still unset; the owner sets it themself, because the MCP does not expose secret keys and the local CLI account cannot see the project.</li><li>**K-AUTH not done:** `GET /auth/v1/settings` returns `disable_signup: false`. U0.4's hosted verify stays open until signup is off.</li><li>U0.10 closed: the owner's CVE Terms of Use text was committed in 2d146d3.</li><li>`npx supabase` in the main checkout resolves to CLI v2.122.1, not 3.2.0, because `node_modules` is stale. Run `npm ci` before giving the owner any CLI command.</li></ul> |
| 2026-12-01 | Session I (OP-1 code lane). Phase 1 code starts before the Phase 0 exit (owner, 2026-11-25), so session H's 2026-11-27 line "U1.2 and U1.3 still wait for the Phase 0 exit" is superseded.<ul><li>**U1.3 merged, PR #31.** `_shared/auth.ts` and `0004_function_auth.sql`, which adds a non-exposed `ops` schema with `call_function`, `register_schedule` (new jobs disabled) and `function_failures` (6 h window). No schedules are registered. C21 alerting moves to U1.8. The CI Deno step now runs `--allow-env=EDGE_FUNCTION_SECRET`.</li><li>**U1.2 merged, PR #32.** `0005_publish_log_guard.sql` adds a unique index on `(cve_id, upstream_at)`. Decided: a deltaLog `error` list fails the ingest run (U1.4 row).</li><li>Both PRs use `Tests-First: manual (G-DB)`, because `tests-first` counts Node tests only.</li><li>Hosted, pending: `0004` and `0005` via `npx supabase db push --remote`. K-VAULT: Vault secrets `edge_function_secret` and `edge_function_base_url`, and the function secret `EDGE_FUNCTION_SECRET` with the same value.</li></ul> |
| 2026-12-02 | **H2 passed (U0.9 closed).** the owner gave blanket K-GO for agent-doable steps. `matcher-stub` deployed through the Supabase MCP (`deploy_edge_function`, version 1, `verify_jwt` true), because the local CLI account cannot see the project. Bundled files: the function's `index.ts` and `case.ts` plus `packages/matcher/src/{compare,evaluate,normalize,profiles,types}.ts` at their repo paths, so imports from outside `supabase/functions` bundle on hosted (the bundling **verify** item, settled for MCP deploy; CLI deploy not tried). `POST /functions/v1/matcher-stub` with the anon key from K-VARS: HTTP 200, `{"cve":"CVE-2026-121637","version":"5.0.0","verdict":"affected","expected":"affected","match":true}`. The same request with no key: HTTP 401. Still open: K-AUTH (`disable_signup: false`, re-checked today), `0004` and `0005` not applied (`list_migrations` shows `0001` to `0003`), H3 and H4 (owner dispatches, D-58), U0.13 (no rulesets, `allow_auto_merge: false`). `SUPABASE_SERVICE_ROLE_KEY` is now set in `supabase-prod` (name read back 2026-12-02), so K-ENV is done. |
| 2026-12-02 | D-70 (owner): agents may make non-destructive hosted changes without K-GO; K-BACKFILL cut. **H3 attempt failed:** run 46944596094 (`seed.yml`, `retire_vendors` empty) exited 1 before touching the database with `seed-catalog: set SUPABASE_URL and SUPABASE_SERVICE_ROLE_KEY`. The log shows the secret as an empty value, not `***`, so the stored `SUPABASE_SERVICE_ROLE_KEY` in `supabase-prod` is empty. **K-ENV reopened:** the owner re-sets it. Migrations `0004` and `0005` are still unapplied: the Supabase MCP refuses `execute_sql` on this project ("You do not have permission to perform this action"), and the local CLI account cannot see the project. |
| 2026-12-02 | The owner re-set `SUPABASE_SERVICE_ROLE_KEY` (updated 19:14Z; K-ENV done again) and re-logged and linked the CLI (K-SUPA). Under D-70, without K-GO:<ul><li>**`0004` and `0005` applied** with `npx supabase db push --remote --yes` (both additive; the only `revoke`s narrow access on the new `ops` objects). Read-back `migration list --remote`: `0001` to `0005` local and remote.</li><li>**H3 passed (U0.5 closed).** Run 46949766206, `seed.yml`, `retire_vendors` empty: `vendors_written 7, products_written 108, products_retired 0, removed_aliases [], retired_vendors []`. Read-back with `npx supabase db query --remote --read-only`: cisco 32, fortinet 22, pfsense 4, qnap 15, sonicwall 4, ubiquiti 25, watchguard 6 products.</li><li>**K-AUTH still open:** `/auth/v1/settings` still returns `disable_signup: false` after the owner reported turning it off; `auth.users` has 0 rows. H4 is held until it reads `true`.</li><li>The Supabase MCP now refuses `list_tables` too; the CLI's `db query --remote --read-only` is the read-back path.</li></ul> |
| 2026-12-02 | **K-AUTH done:** `/auth/v1/settings` returns `disable_signup: true`. `jobs` and `cron.job` are empty. **H4 attempt 1 failed on a test defect, not on exposure:** run 46950930531's anon job passed every row (including `signup returns signup_disabled (422)`) except three schema-exposure probes. Those send `Accept-Profile` to `GET /rest/v1/`, and hosted now answers the root with 401 "Only the `service_role` API key can be used for this endpoint" before checking the profile. The same probes against a table path (`GET /rest/v1/vendors?limit=0` with `Accept-Profile: net`, `cron`, `anon-check-none`) return 406 `PGRST106` with hint "Only the following schemas are exposed: public, graphql_public", so hosted exposure is as intended. The service-role job was skipped because the anon job failed. Fix: point the probes in `supabase/tests/anon-check.sh` at a table path (small PR), then re-run H4. |
| 2026-12-02 | **PR #33 merged** (`e8f7aae`): the three probes now use `GET /rest/v1/vendors?limit=0`. Independent review: 0 must-fix, 0 should-fix, 1 nit (logged). The local-stack job first failed at runner setup and passed on re-run. **H4 passed (U0.6, U0.7 closed):** run 46952799042 on `e8f7aae`. Anon job green, including `signup returns signup_disabled (422)` and the three schema probes. Service-role job: `the API lists only TABLES, claim_jobs and seed_catalog`, `service_role claim_jobs returns its own self-test row`, `no self-test job is left`, all with 0 failed. A second dispatch, run 46952699183 on the same commit, also passed. **U0.7 read-back:** `supabase-prod` has one custom branch policy, `main`; `SUPABASE_SERVICE_ROLE_KEY` exists only as an environment secret (no repo-level secrets); `check-workflows` shows 0 violations; signup is disabled; `claim_jobs` passes as service_role. `ci.yml` references only the local stack's demo key. U0.3 and U0.4 ticked (H1 read back, K-AUTH done). Phase 0 exit now waits on U0.13 and U0.12b (U0.12b may run into Phase 1), then a fresh-clone check. `npx supabase db query --remote --read-only` started returning 403 ("account does not have the necessary privileges") after working earlier today; not investigated. |
| 2026-12-02 | **U0.13 pre-check (read-only, before the owner starts).** `rulesets` returns `[]`; `allow_auto_merge: false`, `delete_branch_on_merge: false`. Step 1 is already in place: `actions/permissions/workflow` returns `default_workflow_permissions: read`, `can_approve_pull_request_reviews: false`. **Required-check name:** the job id in `ci.yml` is `ci-ok`, but its `name:` is `CI OK`, and GitHub reports the check run as `CI OK` (`gh pr checks 33`; check runs on `e8f7aae`). The ruleset must require `CI OK`; a rule for `ci-ok` would never be satisfied. **Integration pin verified:** the `CI OK` check run on `e8f7aae` comes from app `github-actions`, id 15368, as CI plan step 3 assumed. `supabase-prod` still has custom branch policies only (`protected_branches: false`). |
| 2026-12-03 | **OP-P wave W1 merged** (owner merged; each PR had an independent review with every must-fix and should-fix closed, and `CI OK` green on its last push): #36 P0, #38 P4, #39 P5, #35 P3a, #37 P6. Nits are in `docs/reviews/nits.md`. #38 and #39 first failed `tests-first`: their tests commits were not named `test: <x> expected behaviour`, and the review-case commits were not `test: fix ...`. Both branches were rebased on `main` and reworded with the code unchanged. #39's allowlist pass case, which holds before the build, moved to its own `test: fix` commit (tests-first note 3). Both then passed. Worktrees and branches removed. **Next for OP-P:** W2 (P1, P2) is unblocked. P3b waits on K-VECTORS: the 20 "expected line" cells in `docs/pilot/2026-12-02-cvss-vector-labels.md` are still empty. U1.4 and U1.5 have tests commits in local worktrees (`87171d5`, `916aa7c`, not pushed) with build work uncommitted. U0.13 is still open: `main` has no branch protection, so GitHub does not block a red merge. |
| 2026-12-03 | **OP-P wave W2 ready for the owner to merge:** #41 P1 (`2d2626d`) and #40 P2 (`a47263e`). Each has tests-first commits, all seven checks green on its last push, and an independent review with every must-fix and should-fix closed. P2: 2 rounds (1 must-fix and 4 should-fix, then 0 and 0). P1: 4 rounds plus a re-check (1 and 7; 0 and 4; 1 and 1; 1 and 1; then 0 and 0); every finding after round 2 was a missing test, not a code defect. **P1's corpus oracle matches the research exactly:** 53 / 115 / 234 and 8 / 160 / 234 at threshold 9.0, the 21 recheck IDs at 7.0, and (added in review) the floor with all SSVC removed, 83 / 227 / 92, 81 / 229 / 92 and 8 / 302 / 92 (recheck section 3). Nits are in `docs/reviews/nits.md`. **Gate fix:** G-DISPLAY's `deno check packages/display/src/*.ts` checked no file, because the root `deno.json` excludes `packages`; the gate now says `--no-config`. CI's Deno job does not check `packages/display` either; U3.5 or the CLI will cover it when they import these files. **In progress, after #41 merges:** ARCHITECTURE section 6's `priority_reasons` list needs P1's new values (`would_be_act`, `would_be_schedule`, `would_be_track`, `signals_unavailable`, `signals_invalid`, `status_unrecognised`, `device_tag_invalid`). **Choices P1 and P2 made where the plan is silent** are listed in each PR's "What changed" (for example: a malformed signals entry gives `unknown`, so a KEV entry with a bad due date is `unknown`, not `act`; a future or malformed `as_of` is stale). They go to the panel only if someone disagrees. P3b still waits on K-VECTORS. |
| 2026-12-03 | **OP-P wave W2 merged** (owner): #40 P2 (`cdefe82`) and #41 P1 (`72ee2e8`). P1 and P2 ticked; both worktrees removed. ARCHITECTURE section 6 now lists the seven `priority_reasons` values P1 added. OP-P has one slice left, P3b, which waits on K-VECTORS (owner fills the 20 labels in `docs/pilot/2026-12-02-cvss-vector-labels.md`). |
| 2026-12-03 | **`main` went red after the W2 merges, fix in #42 (ready).** With #40 and #41 both merged, P1's purity test S7 failed: it bans the word `Date` anywhere in `packages/display/src`, and `eol.ts` had it in a doc comment (CI run on `72ee2e8` failed; later docs pushes show green because docs-only pushes skip code jobs). Each PR was green alone and no review ran the two together. #42 rewords the comment; S7 is unchanged. Correction comments are on #40 and #41. Lesson for later waves: after the last PR of a wave merges, run the full gate on `main`. |
| 2026-12-03 | **Early matcher slices start beside OP-1** (owner asked for more parallel sessions). U2.6 is split: U2.6a (matcher constants and the rules-hash check, now) and U2.6b (the ingest write, after Phase 1). U2.15 and U2.14 follow U2.6a in parallel. U2.7 onward wait for U1.4 and U2.6b; U2.12 depends on U2.6b. A three-reviewer panel checked the split: 1 must-fix (U2.14 and U2.15 change no `src/`, so they cannot be red at a tests commit; the owner chose the `Tests-First: n/a` trailer with red shown on a throwaway broken compare), 12 should-fix, all written into the note under section 8 of the workflows plan, which holds the rules. |
| 2026-12-03 | **U2.6a is PR #45, ready for the owner.** Three commits (tests `b576c6d`, constants `61923dd`, `test: fix` `f27b580`); all seven checks green; two review rounds (0 must-fix, 1 should-fix fixed, 6 nits in `docs/reviews/nits.md`). U2.15 and U2.14 start when #45 merges. |
| 2026-12-03 | **#45 merged (U2.6a). U2.15 is PR #46 and U2.14 is PR #47, both ready for the owner.** #46: two commits (`dad49af`, review fix `16932e9`), two review rounds (0 must-fix, 1 should-fix fixed, 3 nits). #47: three commits (`ca94dd2`, review fixes `09fa622`, `e84954a`), three review rounds (0 must-fix, 4 should-fix fixed, 3 nits). All seven checks green on both. Both use the `Tests-First: n/a` trailer. #47's properties found four possible matcher bugs, two of which can hide an affected device: `docs/reviews/2026-12-03-u2-14-matcher-findings.md`, for U2.7 onward. Whichever merges second first merges `main` and re-runs the Deno fixtures step. |
| 2026-12-03 | **#46 and #47 merged (U2.15, U2.14).** #47 merged 32 seconds after #46 without first merging `main`, so the pair was re-proved after the merge, on `main` at `ada73d2`: lint and typecheck pass; display 109, matcher 38 pass and 3 todo, scripts 266; the Deno fixtures step prints `ok | 5 passed | 0 failed`; `check-workflows` 0 violations. The early matcher slices are done. Next in the matcher lane: U2.6b, after Phase 1 (with U2.1), then U2.7 onward, which starts with the findings file. |
| 2026-12-03 | **U1.5 is PR #48, ready for the owner; U1.4 is draft PR #49, stacked on it.** They replace #43 and #44 (closed), on new branches `u1-5-worker-v2` and `u1-4-ingest-cves-v2` so the tests commits could be renamed without a force-push. Three review rounds each. #48: round 1 had 1 must-fix and 4 should-fix, round 2 had 1 should-fix, round 3 none; all fixed; 8 nits logged. #49: round 1 had 2 must-fix and 6 should-fix, round 2 had 3 should-fix, round 3 none; all fixed; 7 nits logged. All checks green on both, including `CI OK`. #49 stays draft only because its base is the U1.5 branch: after #48 merges, retarget it to `main`, re-check CI and mark it ready. `in_scope = 'none'` (a stored record that left scope) is in ARCHITECTURE 3.2 and a dated D-13 line. Still to do after the merges: CLAUDE.md Commands and Built line, the hosted steps (`db push`, deploy, invoke, enable the `ingest-cves` schedule; K-VAULT is still missing), then wave W4 (U1.6, U1.7, U1.8). |
| 2026-12-03 | **U1.5 and U1.4 merged (PRs #48 and #49; `main` `328ea18`).** Hosted, each read back: `0006` and `0007` applied (`migration list` shows both on remote); the six new RPCs grant execute to `postgres` and `service_role` only; `cron.job` holds `ingest-cves` (`*/15 * * * *`, `active = false`); `worker` and `ingest-cves` deployed (version 1, `verify_jwt = false`). Not done: the first invoke and enabling the schedule, because Vault holds no secrets and there is no `EDGE_FUNCTION_SECRET` function secret (K-VAULT, the owner). The hosted `matcher-stub` deployment is still there (deleting it needs the owner's go-ahead). CPU against the 2 s limit is still unmeasured. CLAUDE.md Commands, Built and Hosted lines updated. Next: wave W4 in two lanes, handoffs `docs/handoffs/2026-12-03-op-1-w4-functions.md` (U1.6 and the hosted steps) and `docs/handoffs/2026-12-03-op-1-w4-scripts.md` (U1.7, U1.8). |
| 2026-12-03 | **U2.6b merged (PR #51, `main` `f29e6de`); U2.6 ticked.** `ingest-cves` now takes `NORMALIZER_VERSION` from `packages/matcher/src/version.ts`; the stored value is still `"1"`. Two commits (tests `8df2844`, swap `ca102c6`); one review round by a fresh opus reviewer with four mutations (0 must-fix, 0 should-fix, 2 nits in `docs/reviews/nits.md`). Gate on `main` after the merge: lint and typecheck pass; display 109, matcher 38 pass and 3 todo, scripts 266; Deno functions `107 passed`, matcher fixtures step `5 passed`. Worktree and branch removed. **Redeploy pending:** hosted `ingest-cves` is still version 1 from `328ea18` and writes its own `"1"` (same value, so nothing stored is wrong). This lane did not redeploy, so that it does not collide with OP-1 W4 functions, whose hosted step deploys from `main`; that deploy must happen before any matcher unit that bumps `NORMALIZER_VERSION` is relied on in hosted data. U2.7 groundwork: `docs/reviews/2026-12-03-u2-7-groundwork.md` (findings 1 and 4 show in real records, finding 2 is synthetic only). Next in this lane: U2.7, then U2.9. |
| 2026-12-04 | **OP-1 W4 functions lane: hosted `matcher-stub` deleted; K-VAULT names in place; U1.6 in build.** the owner left the `matcher-stub` call to the orchestrator: deleted (a Phase 0 proof, H2 passed, source removed from the repo by U1.5, nothing calls it). `npx supabase functions delete matcher-stub --yes`; read-back `functions list` shows only `ingest-cves` and `worker`, both ACTIVE at version 2 (the 2026-12-03 rows say version 1; who redeployed is not checked). `vault.secrets` now holds the names `edge_function_secret` and `edge_function_base_url` (names read back, values never read); the function secret `EDGE_FUNCTION_SECRET` cannot be listed by an agent, so the first invoke proves it. Not done yet: the first `ingest-cves` invoke and enabling its schedule (`cron.job` still `active = false`). U1.6 runs as one Workflow in `.worktrees/u1-6-ingest-kev-epss` (branch `u1-6-ingest-kev-epss`), nothing pushed. Orchestrator calls for U1.6: `ingest-kev` runs daily at 21:00 UTC (U0.11 cadence; ARCHITECTURE's "hourly" is to be corrected with the PR); EPSS comes from FIRST's API by batches of held CVE ids unless the source check finds it unfit; SSVC is derived in the database from `cve_records.raw` in `0008`. Worktrees `.worktrees/u1-4-ingest-cves` and `.worktrees/u1-5-worker` are still there: the remove guard refused (their local HEADs are not ancestors of `main`, though `git cherry` shows no unmerged patch); the owner removes them. |
| 2026-12-04 | **`ingest-cves` redeployed, invoked and scheduled on hosted: BG-SCHED started 2026-12-04 17:25Z.** The deployed copy (updated 06:07Z) was older than the U2.6b merge (06:38Z), so it was redeployed from `main`: `npx supabase functions deploy ingest-cves --yes`; read-back version 3, `verify_jwt = false`. First invoke through `select ops.call_function('ingest-cves')`: pg_net response 200, `ingest_runs` id 1 `ok` (17:22:44Z to 17:22:47Z), stats `cpu_ms` 331, `duration_ms` 3931, `entries` 8, `items` 75, `fetched` 75, `out_of_scope` 75, `stored` 0, `invalid` 0, `lag_seconds` 2,588,778 (about 30 days: the cursor starts at the oldest deltaLog entry); `ingest_state` cursor `2026-11-04T18:15:37.119Z`. The 200 also proves the `EDGE_FUNCTION_SECRET` function secret matches Vault. Schedule enabled with `ops.register_schedule('ingest-cves', '*/15 * * * *', 'ingest-cves', true)`; read-back `cron.job`: `*/15 * * * *`, `active = true`. Open: the lag has to fall run by run (8 deltaLog entries per run at first); check after an hour that about four runs are `ok` and the cursor moves, and read `max(cpu_ms)` once a run stores records (nit on #49 updated). U1.6: the first Workflow ended after three review rounds with three should-fix open (a rejected KEV row with no recoverable id could clear a held record's KEV fields; a transient record-fetch failure was treated as permanent); a round 3 fix and a round 4 review are running. Nothing of U1.6 is pushed. |
| 2026-12-04 | **Early starts approved (owner).** Twelve changes from two critical-path reviews: U2.1 at U1.8 merge (with the `publish_vendor` hold, also for U2.3); U2.12 now; U3.3 in the matcher lane after U2.9; U2.13 split into U2.13a and U2.13b; U3.1 in part now; U4.1 and K-CSV now; U7.4 after U3.11, U3.5 and U2.1; Phase 6 code and U5.2 on after Phase 4's code units and the first pilot session; the owner's own-gear session first, the day U4.9 merges; U2.4 per-field PRs; U4.2 now, Deno-only; BG-LAG from U3.5's hosted deploy. One PR per unit, tests first and full independent review still hold. Detail, lane layout and prep list: overlay section 5a; dated line under DECISIONS' "Local-first design" note. *Amended 2026-12-04 after doc review (owner): the job hold is U2.12's queue rule; the own-gear session runs on the first tagged release after U4.9, U4.11, U4.13 and U4.18; BG-LAG starts at U3.7. See overlay section 5a items 1, 9 and 12.* |
| 2026-12-04 | **U1.7 and U1.8 merged (PRs #54 and #52; `main` `69e6ec3`).** Each had three review rounds with every must-fix and should-fix closed and `CI OK` green on its last push. U1.7: 2 must-fix, 4 should-fix, 8 nits (all open); round 3 read the code but did not re-run the tests. U1.8: 0 must-fix, 4 should-fix, 12 nits (4 fixed); its last commit `8c1b627` (two doc sentences) was not re-read by a reviewer. Nits are in `docs/reviews/nits.md`. Not done: the backfill run (`backfill.yml`, inputs `from` and `to`); U1.8's hosted steps, in order after `0008`: apply `0009`, deploy `ops-status`, enable the `ops-status-refresh` cron job. Until then the daily ops check fails closed. Open nit that touches the lag alert: U1.7 round 3 N1 (a killed backfill that is never re-run leaves its stamp in `last_ok_at`). |
| 2026-12-04 | **Lane B HQ: U1.8 hosted, count-oracle backfill passed, full backfill dispatched.** `npx supabase db push --remote` applied `0009` (read-back `migration list`: `0009` local and remote). `npx supabase functions deploy ops-status`: read-back version 1, ACTIVE, `verify_jwt = false`. `select ops.refresh_status()` then `cron.alter_job(... 'ops-status-refresh' ..., active := true)`; read-back `cron.job`: `ops-status-refresh` `*/5 * * * *` active, `ingest-cves` `*/15 * * * *` active; `ops_status`: `cvelist_last_ok_at` 19:15Z, `failed_jobs` 0, `function_failures` 0, KEV and EPSS null (U1.6 not hosted yet). **Count oracle:** `backfill.yml` `from=2026-10-01 to=2026-11-24`, run 47407662980: `stored` 414 (330 in scope plus 84 withdrawn), `per_vendor` cisco 86, fortinet 112, pfsense 19, qnap 37, sonicwall 15, ubiquiti 20, watchguard 41 = 330, equal to every row of `docs/research/pilot-proof-results.md`; `invalid` 0. **Second run** 47408457828, same window: `written` 0, same counts. Full window `from=2024-01-01 to=2026-12-04` dispatched (BG-FULLFILL). **Watch:** hosted `ingest-cves` after 9 runs: all `ok`, 32 stored, but the deltaLog cursor moved only from 2026-11-04T18:15Z to 22:17Z (about 2 hours of deltaLog per hour), so the 30-day lag takes about 15 days to close at `*/15`; `max(cpu_ms)` 2411 (run 4, 47 items, 2 entries; `cpu_ms` is timed parse sections, not billed CPU). `ingest-cves` is at version 4 (version 3 on 2026-12-04 17:25Z; who redeployed is not checked). U1.6: round 3 tests committed (`3452800`), `origin/main` merged, migration renumbered `0010`; build and review in progress. **BG-FULLFILL closed:** run 47409146045 (`from=2024-01-01 to=2026-12-04`, about 6 minutes): `stored` 3529 (2493 in scope, 1036 withdrawn), `invalid` 11, per vendor cisco 1004, fortinet 581, pfsense 37, qnap 453, sonicwall 101, ubiquiti 134, watchguard 183. Read-back: `cve_records` 2493 in scope; `ingest_issues` unmapped_product 1873, unparsed_version 196, vendor_near_miss 191, invalid_record 11; `ops_status` `failed_jobs` 0, `function_failures` 0. **U1.6 round 3 built** (`8d0b5ad`, all gates green); a fresh round 4 review found 3 must-fix and 4 should-fix in the KEV apply contract (unchanged-feed skip, older feed applied as whole, secondary fields reject the row) and races; next session writes a spec first (handoff `docs/handoffs/2026-12-04-lane-b-platform-2.md`). |
| 2026-12-04 | **U1.6 round 4 spec (orchestrator calls).** `ingest-kev` runs hourly at minute 7 with no unchanged-feed skip: every run applies the whole feed (the apply writes only rows that differ). This reverses the earlier 21:00-daily call; hourly matches D-11 and ARCHITECTURE section 2, so no DECISIONS change. It closes the skip gap (a record held after a run got no KEV fields for up to 9 days) and drains go-live pull-ins at up to 480 a day. A KEV feed older than the stored `catalogVersion`, or more than 10 rows shorter, fails the run; the apply refuses more than 10 clears in one call. Only a bad `cveID` or `dateAdded` rejects a KEV row; a bad `dueDate` or unknown ransomware value is logged and leaves the stored value. KEV pull-ins never overwrite an in-scope or newer stored record; all `cve_signals` writers upsert. An EPSS pass that meets a newer score date mid-pass ends as `<old date>|done`. Test, build and review run as one Workflow. |
| 2026-12-04 | **U1.6 merged (PR #58, `main` `f96e6ed`) and hosted.** Reviews after the spec (numbered as in the PR body): round 5 (two fresh opus reviewers) 0 must-fix, 2 should-fix; round 6 0 must-fix, 1 should-fix (a resolved `invalid_record` from ingest-cves stayed resolved when it recurred; fixed with a reopen trigger in `0010`); round 7 0 must-fix, 0 should-fix, 3 nits. Nits in `docs/reviews/nits.md` (`6e05940`). CI green, merged by the owner. **HQ (D-70), each read back:** `npx supabase db push --remote --yes` applied `0010` (`migration list --remote`: 0001 to 0007, 0009, 0010). `functions deploy ingest-kev` and `ingest-epss`: both version 1, ACTIVE, `verify_jwt = false`. First invokes through `ops.call_function`: `ingest-kev` run 110, 200 `ok`, 1814 entries, 64 held, 112 candidates, 16 pulled, 91 deferred, 4 invalid (404 pull-ins), `cpu_ms` 135, cursor `2026.12.04|1814|pending` (the backlog drains at up to 20 an hour); `ingest-epss` run 111, 200 `ok`, 2509 ids scored in 51 batches, cursor `2026-12-04|done`, `cpu_ms` 9. Schedules enabled with `ops.register_schedule(..., true)`; `cron.job`: `ingest-kev` `7 * * * *`, `ingest-epss` `0 14-17 * * *`, both active. `ops_status`: `kev_last_ok_at` and `epss_last_ok_at` set, `failed_jobs` 0, `function_failures` 0; open `invalid_record` 15. **Watch:** `ingest-cves` run 109 had `cpu_ms` 1836 (100 items), close to the 2 s CPU limit. CLAUDE.md's Built and Hosted lines need U1.6 (owner's file; not committed by agents). |
| 2026-12-05 | **U2.1 merged (PR #63, `main` `e91bf1c`) and hosted.** Ten review rounds, two fresh opus reviewers each. Round 10 had 0 must-fix and 1 should-fix, fixed by wording in `f5d8fca`, which was not reviewed again. R9C-SF1 / R9SC-SF1 (a sweep can overrun its lock-wait budget and rarely make an ingest batch the deadlock victim; it is retried next run) was accepted by the owner. CI green, merged by the owner. **HQ (D-70, the owner approved), each read back:** `npx supabase db push --remote --yes` applied `0011` (`migration list --remote`: 0011 local and remote). `functions deploy ops-status --yes`: version 2, ACTIVE, `verify_jwt = false`. `select ops.alias_reconcile()` ran once, then `cron.alter_job(... 'alias-reconcile' ..., active := true)`; `cron.job`: `alias-reconcile` `*/15 * * * *` active. `ops_status` after `ops.refresh_status()`: `unmapped_over_24h` 1922, `alias_reconcile_last_ok_at` 01:35:59Z 2026-12-06, `failed_jobs` 0, `function_failures` 0. `ops-check.yml` dispatched (run 47593935463): only `FAIL unmapped-products: 1922 open unmapped_product issues older than 24 hours`; every other rule passes. The daily ops check stays red until aliases cover those strings (U2.2 lists them). The `ingest-kev` cursor reached `2026.12.04|1814|complete`. `worker` not called. |
| 2026-12-06 | **U2.12 merged (PR #66, `main` `816c11f`) and hosted.** Four review rounds, two fresh opus reviewers each (correctness/data, adversarial security/contract); round 4 had 0 must-fix and 1 should-fix (runbook read-back counted withdrawn CVEs), fixed in `b166b1b` and not reviewed again. The owner approved `p_kinds` required with no default (plan row amended, `9b4357c`). CI green; the owner merged. 21 nits in `docs/reviews/nits.md` (5 fixed in later rounds). **HQ (D-70), each read back:** `db push --remote --yes` applied `0012` (schema_migrations 0012, 0011; trigger `affected_entries_version_floor` present; `claim_jobs(p_batch integer, p_lease interval, p_kinds text[])`; cron `worker` registered inactive). Main's `NORMALIZER_VERSION` is "3" at the merge commit (U2.9's bump, `9850cd9`), not "2"; U3.5 has not merged, so a worker deploy from `main` is allowed (§5a item 1). Deployed from `816c11f` at 04:03Z, in order: `ingest-cves` v5, `ingest-kev` v2, `worker` v4. First runs on the new bundles: `kev` ok 04:07Z, `cvelist` ok 04:15Z; entries written since the deploy are all "3" (4 rows). `ops.register_schedule('worker', '* * * * *', 'worker', true)`: `cron.job` `worker` `* * * * *` active (04:15Z). First drain read-back: `renormalize_cve` 100 done, 300 pending, 0 failed; `publish_vendor` 7 and `publish_signals` 1 still pending (held); `ops_status` `held_jobs` 8, `failed_jobs` 0, `function_failures` 0; entries "1" 4847, "3" 214. The full drain (about 2556 CVEs at 50 per run) takes about an hour; read back with `docs/ops/renormalize.md`. |
| 2026-12-07 | **U2.3 and U2.2 merged (PRs #72 and #78, `main` `188c5fa` and `6caf71a`) and hosted; re-normalisation and BG-FULLFILL closed.** U2.3: five review rounds, final 0 must-fix, 0 should-fix; the branch was rewritten so the Red commit holds only failing tests (CI "Tests first"), final tree unchanged. U2.2: four rounds (round 3: correctness 0/1/6, adversarial 0/0/3; the should-fix fixed in test-only `61c46f7` and verified by a fresh reviewer, 0/0/0). Nits: PRs #73 and #79. CI green; the owner merged both. **HQ (D-70), each read back:** `db push --remote --yes` applied `0013` (`seed_catalog` `prosecdef` true). `seed.yml` dispatched with no catalog change (run 47744697264): guards passed, `vendors_queued` [], nothing written; `publish_vendor` jobs still 7 (held). `unmapped-report.yml` (run 47744700869): CSV of 288 strings whose CVE counts sum to 1939, equal to hosted's open `unmapped_product` issues (1939) and distinct strings (288); top QNAP "QTS" 199, "QuTS hero" 191, Cisco "Cisco IOS XE Software" 98. The guards' `gh api` calls first run for real on the next catalog merge. Re-normalisation finished 2026-12-06: one published version, "3", 5061 entries over 2556 CVEs; `renormalize_cve` 2555 done, 0 pending, 0 failed. BG-FULLFILL: run 47409146045 covered 2024-01-01 to 2026-12-04 (scanned 438053, in window 198845, stored 3529, invalid 11); it is short because it scans a local cvelist checkout. Open for U3.5: no job kind republishes `v1/catalog.<sha>.json`. |
| 2026-12-05 | **U0.13 applied by agent via `gh api` (owner, 2026-12-05; step 7 stays the owner's).** Step 1 was already in place (`default_workflow_permissions: read`, `can_approve_pull_request_reviews: false`). Step 2: `allow_auto_merge: true`. Step 3: ruleset `main` (id 28851402, active, `~DEFAULT_BRANCH`, empty bypass list): deletion, non_fast_forward, pull_request with 0 approvals, required check `CI OK` pinned to integration 15368 (the job name; the plan text says `ci-ok`), up-to-date off, no linear history, no merge queue. GitHub also set `require_extra_approval_for_unattributed_changes: true` by default. Step 4: ruleset `release-tags` (id 28851403, active, `refs/tags/v*`): creation, update and deletion restricted, empty bypass list. Step 5 unchanged (`supabase-prod`: custom branch policy `main` only). Step 6: Dependabot alerts on (204) and security fixes `enabled: true`. Step 8 checks: see the PR that carries this row. The checklist moved to `docs/progress.md` (gitignored, D-60); the list above is frozen. |
