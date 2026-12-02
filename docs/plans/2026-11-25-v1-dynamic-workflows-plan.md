---
title: "v1 Dynamic Workflows overlay: phases 0 to 7"
type: feat
status: active
date: 2026-11-25
origin: docs/plans/2026-11-25-v1-execution-plan.md
---

# v1 Dynamic Workflows overlay: phases 0 to 7

## What this file is

An execution overlay on `docs/plans/2026-11-25-v1-execution-plan.md` (the **source plan**). The source plan holds the substance (what each unit does, its verify line, phase exits) and the **progress checklist, which stays the single record of status**. This file holds only what an orchestrator needs to run the units in parallel: waves, dispatch headers, named gates, shared-resource rules, the commit/PR model, the dependency map and a follow-on registry. It holds no status.

Precedence: `docs/DECISIONS.md` > `docs/ROADMAP.md` > source plan > this file. Phases 1 to 7 are planned here only to the unit, as in the source; each phase's own prompt in `prompts/` settles detail and confirms the provisional `owns` paths marked *(prov.)*.

Status of this file: it is the execution plan. The owner overturned the panel's phase-by-phase choice on 2026-11-25 (DECISIONS, paragraph under "Local-first design"); the source plan stays the source of unit content. The owner's decisions of that date are applied here: the pg_cron pausing test is cut (D-44); a phase exit may stay open on long waits while the next phase's code units start, and each wait must close before the later phase's exit; the orchestrator merges PRs after an independent review is clean and CI is green, while the owner-only steps and anything applied to the hosted project stay gated on the owner.

---

## 1. Executor profile and commit model

| Item | Rule |
|---|---|
| Orchestrator | One Claude Code session per phase (Phases 5 and 6 may run as two concurrent sessions). It reads only §1 to §4 of this file plus its phase's section. |
| Unit | One code unit = two subagents = one branch = one PR (CI plan section 4a, 2026-11-27). A **test stage** writes the spec, the failing tests, fixtures and any stub; a **build stage** then writes source only, with the tests read-only (a test it thinks is wrong goes back as an open question, and the orchestrator re-dispatches the test stage). The orchestrator commits the tests first and checks they are unchanged before pushing. Docs-only and the owner-only units stay one subagent or none. This differs from the skill default (one worktree per phase) because the source plan and CLAUDE.md require one PR per unit. |
| Worktree | Orchestrator creates it: `git worktree add .worktrees/<slug> -b <slug> origin/main`, then `npm ci` inside it. Slug = `u<phase>-<n>-<short-name>`, e.g. `u0-4-platform-migration`. |
| Who edits | The subagent edits files in its worktree and runs its gate. It never commits, pushes, stashes, branches or touches the hosted project. |
| Who commits | The orchestrator, serially, with `git -C <worktree>`. Commit trailer per repo convention. |
| PR | Orchestrator pushes and runs `gh pr create`. Body: Why · What changed · Files · Test evidence (real command output) · Success criteria · Risk and rollback. No AI attribution in the title or body. |
| Merge | **G-MERGE** (D-60, 2026-11-27): the orchestrator merges on GitHub only, with `gh pr merge --merge`, once an independent review of the PR (a fresh agent that did not write it, given the diff, not the author's conclusion) is clean and the required `ci-ok` check is green. No local `--no-ff` merge pushed to `main`, and never `--admin`. Before 2026-11-27 the rule was a local `--no-ff` merge. Until `ci.yml` merges (W1b), the first PRs have no CI; their PR bodies carry local gate output only, and the independent review is the check. The owner-only steps, and anything applied to the hosted project, stay gated on the owner (K-GO). |
| After merge | Orchestrator rebases still-open PRs that touch a shared file (§3), removes the merged worktree (global rule), stops any process it started, then ticks the source plan's checklist on `main` as its own doc commit. Next units start per unit, when their own dependencies have merged, not when the whole previous wave has. |
| Docs lane | Only the orchestrator writes on `main`: the source plan's checklist and log, DECISIONS dated lines, CLAUDE.md Commands. Subagents never edit these. Units list new commands in their return; the orchestrator folds them into CLAUDE.md. Loop for every doc commit: `git pull --rebase --autostash` (merges happen on GitHub, and `NOTICE` is dirty on `main`); edit; `git add <path>` of only the files changed (never `commit -a`, which would sweep in the owner's `NOTICE` edit); commit; `git push`; if rejected, pull again and retry. First doc push: confirm `main` has no branch protection that blocks direct pushes. Two concurrent sessions (OP-5, OP-6) tick different phases' checklist lines and use the same loop. **After U0.13 (D-60):** docs commits go through a PR too: branch, push, open the PR ready (not draft), `gh pr merge --auto --merge`; the orchestrator watches it until merged and reports a failure. Until U0.13 the direct loop above applies. Checklist ticks and unit status lines never need a PR: from U0.13 they live in the gitignored `docs/progress.md` on the owner's machine (D-60 dated line, 2026-11-27). Session handoffs live in the gitignored `docs/handoffs/`. |
| Budget gate | Before each wave after the first, the orchestrator asks the owner for live context %; if it is elevated, it writes a handoff (`handoff-global`) instead of dispatching. |

---

## 2. Context-minimization contract

- A subagent's prompt is its unit's work order: the dispatch header, the unit's rows copied from the source plan (Does, Files, Test scenarios, Verify), and the guardrail constant below. For a code unit, the dispatch header carries a **Spec** line (positive and negative cases, each to become a named test) for the test stage. The build stage's guardrail adds: "Do not edit the committed tests; if one looks wrong, stop and say so in open questions." Subagents never open this file or the source plan.
- The orchestrator authors each wave as one `Workflow` run (under 10 agents) that returns a compact digest. Agent tool output stays out of the main thread.
- Return contract, nothing else: **what changed · files touched · gate result (command + outcome) · open questions · any process left running.** Long logs go to a file in the worktree's ignored `*.log`; the return gives a one-line pointer.

Units that read external docs or feeds (U0.11, U0.12, U1.1, U3.1, U5.1) carry an allowed-URLs line in their header. The guardrail constant is added to the global `dispatch-brief` preamble, which stays in every prompt; where they conflict, the guardrail's `reads` limit wins for file access.

Guardrail constant (prepended once per agent by the Workflow script):

```
You work only inside <worktree>. Do one bare `cd <worktree>` first. Edit only files in your `owns` set;
read only your `reads` set plus files you create (plus any `urls` your header allows). Do not commit, push, branch, stash, or run anything
against the hosted Supabase project or GitHub settings. Never write secrets, keys or CVE Terms of Use
text. CLAUDE.md "Rules that do not bend" apply. Use Edit/Write, not sed/perl/heredocs; scratch files go
in the session scratchpad, not /tmp. If you need a file outside `owns`, stop and say so in open questions.
Return: what changed · files touched · gate (command + outcome) · open questions · processes left running.
```

---

## 3. Shared resources and how parallel PRs avoid conflicts

Two units in one wave may run in parallel only if their `owns` sets are disjoint **and** they do not both need an exclusive resource below.

| Resource | Rule |
|---|---|
| **HQ: hosted Supabase project** `ujrvslhtxmigiztsiwdo` (one Free project, no branching) | Exclusive and serial. Every hosted action (link, `db push`, function deploy, secret, seed run, backfill, bucket config, rebuild) is an HQ step, run by the orchestrator after **K-GO** (the owner's go-ahead at run time), one at a time, in PR merge order. Subagents never touch it. **Secrets rule:** the owner runs `npx supabase login`, `npx supabase link --project-ref ujrvslhtxmigiztsiwdo` and `npx supabase db push --remote` in his own terminal (or with `! <command>` in the session, so the password prompt is his). Agents never handle the database password and never run `supabase projects api-keys`, `secrets list` or any command that prints keys. Public values (project URL, anon/publishable key) come from the dashboard or the Supabase MCP `get_publishable_keys`. Anything that needs a secret is run by the owner, who pastes the read-back. |
| **Local Supabase stack** (Docker) | One per machine. The stack binds fixed host ports from `supabase/config.toml` (API 54321, DB 54322, Studio 54323 and others) and names containers by `project_id`; a second stack from another worktree would collide or attach to the first. Parallel stacks would need a distinct `project_id` and port block per worktree, which means uncommitted edits to a tracked file. Default: units needing the local stack (gate `G-DB`) run as a **pipeline**: sequential agents inside one Workflow run, one after another, with no merge between them (a merge happens outside a run). Each runs `npx supabase stop` before returning. When one unit must merge before another can start (a shared lock file, a dependency), they go in separate runs instead. Upgrade path is F-07. CI runners are isolated, so CI DB jobs never contend. |
| Root `package.json` and `package-lock.json` | Only one unit per wave may own them. A later PR that also changes the lock rebases on `main` and regenerates it with `npm install`; never hand-merge a lock. |
| `scripts/package.json` | Same rule as the root lock (scripts workspace dependencies land in the root lock). One named owner per wave; Phase 0: U0.8 creates it, U0.5 adds deps and `test:db` after U0.8 merges. Phase 2 W2: U2.3 owns it; U2.2 and U2.12 add no dependencies. |
| **Phase 0 names** (copied into every Phase 0 dispatch; the owner creates the GitHub items with exactly these names) | Reviewed environment: `supabase-prod`. Secrets: `SUPABASE_SERVICE_ROLE_KEY` (only in that environment), no database connection-string secret (the `OPS_DB_URL` secret was cut 2026-11-26). Repository variables: `SUPABASE_URL`, `SUPABASE_ANON_KEY`. Local test env vars read by `test:db` and the CI DB job: `SUPABASE_LOCAL_URL`, `SUPABASE_LOCAL_SERVICE_KEY`. U0.8's SERVICE_ROLE rule matches only `secrets.*` references (and the environment key), not plain env var names, so a CI DB job may export the local demo key under the `SUPABASE_LOCAL_*` names; the DB_URL rule allows no secret name containing `DB_URL` at all. |
| `.github/workflows/ci.yml` | Owners (CI plan section 10, 2026-11-27): U0.2 (PR #12, merged), then U0.2b for the rest of Phase 0; Phase 1 none expected; Phase 2 U2.13; Phase 3 U3.4; Phase 4 named in the phase prompt (default U4.2); Phase 6 U6.1. U2.6's version check needs no `ci.yml` edit. New workflows go in new files. |
| `supabase/config.toml` | Created by U0.4 (no source unit owns it; F-03). Later edits: one owner per wave. |
| Migrations `supabase/migrations/NNNN_*.sql` | Number assigned by the orchestrator at merge time (the PR renames to the next free number on rebase). Applied to the hosted project only through HQ, in number order. Never edit an applied migration. |
| `supabase/tests/` access tests | Created by U0.6; extended by U3.2. Not in the same wave. |
| Matcher lane: `packages/matcher/src/*`, `NORMALIZER_VERSION`, `test/fixtures.test.ts` pinned counts | Serial. Every matcher unit bumps the same constant and may move the same pinned counts, so a rebase is a semantic merge, not a text merge. One matcher unit in flight at a time. |
| `supabase/functions/_shared/` | Created in U1.3; one writer per wave. A function that calls `_shared/auth.ts` registers its own pg_cron schedule (or ships it disabled and enables it in its HQ step); schedules are never registered ahead of the function. |
| CLI command dispatch (`packages/cli` entry) | U4.2 stubs every command file (`sync`, `check`, `ack`, `safe-versions`) so U4.3 to U4.8 each edit only their own command file *(prov.; Phase 4 prompt confirms)*. |
| CLAUDE.md, source plan checklist, DECISIONS | Docs lane, orchestrator only. |

---

## 4. Named gates

Code gates run from inside the unit's worktree, never from the main checkout (a run from the wrong root picks up the wrong `node_modules` and reports missing dependencies).

| Gate | Commands | Skip | Known false-fails |
|---|---|---|---|
| **G-NODE** | `npm ci` if the lock changed · `npx biome check --write <touched files>` · `npm run lint` · `npm run typecheck` · `npm test` | — | Windows `spawn EPERM` from tsx: retry once. A worktree without its own `npm ci` resolves nothing. |
| **G-MATCHER** | G-NODE, then: fixtures regression counts unchanged or each change explained in the return; `NORMALIZER_VERSION` bumped if normalisation changed; new fixtures copied from real records | DB, Deno | A count moved by a sibling that merged first: rebase and re-explain, do not just update the number. |
| **G-DB** | Docker running · `npx supabase start` · `npx supabase db reset` · `npx supabase test db` · `npm run test:db --workspaces --if-present` · `npx supabase stop` | — | Port already allocated: another worktree's stack is up; stop it (if this session started it) or wait. First start pulls images and may exceed the default timeout: use a 10-minute timeout. |
| **G-DENO** | pinned `deno check` on `supabase/functions/**/index.ts` · `deno test` for function tests | Node suites the change cannot affect | Deno cache on first run is slow; not a failure. |
| **G-WF** | `npm run check-workflows -w scripts` (exists after U0.8) | — | — |
| **G-CLI** *(Phase 4+, prov.)* | `deno check` and `deno test` in `packages/cli`; G-NODE if the matcher was touched | DB | — |
| **G-WEB** *(Phase 6, prov.)* | `npm run build -w apps/web`, its tests, bundle key scan | DB, Deno | — |
| **G-DOCS** | File exists; every result carries a date and a source; no **verify** marker on an item the unit claims checked; `npm run lint` still passes | Node tests, DB, Deno | — |
| **G-HQ** | Orchestrator only; non-destructive steps need no K-GO, destructive ones do (D-70, 2026-12-02): the named hosted command, then a read-back (`supabase migration list --remote`, function invoke, row count). Record command and output in the PR or the docs lane. | — | Supabase CLI not linked: K-SUPA not done. |

**Human gates (the owner only; no agent performs them):**

| Gate | What the owner does | Unblocks |
|---|---|---|
| K-GO | Go-ahead at run time for one outward-facing action, or for a destructive hosted action (D-70, 2026-12-02: non-destructive hosted actions need none) | Destructive HQ steps, release tags |
| K-SUPA | Runs `npx supabase login` and `npx supabase link --project-ref ujrvslhtxmigiztsiwdo` in his own terminal, and `npx supabase db push --remote` when an HQ step needs it (Supabase CLI 3 targets the local database without `--remote`) (password typed by him); re-authorises the Supabase MCP connection, which currently lacks access to the new org | All HQ steps |
| K-VARS | Project URL and anon key as GitHub repository variables `SUPABASE_URL`, `SUPABASE_ANON_KEY` (public values) | U0.6 hosted layer, U0.9 hosted check |
| K-ENV | GitHub environment `supabase-prod`, deployment branch `main` only (required reviewers are not available on private Pro; D-58, 2026-11-27); `SUPABASE_SERVICE_ROLE_KEY` stored only there | U0.5 hosted seed, U0.6 service-role row, U0.7 |
| K-OPS-PW | **Cut 2026-11-26** (no ops role, D-42 and D-58 dated lines). Was: set the ops role password and store `OPS_DB_URL` | none |
| K-AUTH | Turns off Auth signup on the hosted project (Dashboard, Authentication, sign-in providers: disable new user signups) before H1 | H1, U0.6 signup row (H4), U0.7 |
| K-NOTICE | U0.10 | Phase 0 exit |
| K-SECALERTS | Opens the SecAlerts trial and an OpenCVE account, and either runs the sample or shares results or access (after confirming the sample list is not his real gear, F-11) | U0.12 second half |
| K-VAULT | Creates the Edge Function shared secret in Vault and in function secrets (F-08) | U1.3 hosted step |
| K-BACKFILL | **Cut 2026-12-02 (D-70):** the orchestrator dispatches the backfill in `supabase-prod`. Was: the owner runs it himself | none |
| K-CATALOG | Reviews catalog patterns (U2.4) | U2.5, U2.8, U2.10, U2.11 |
| K-LABELS | Reviews labelled-set labels (U2.13, U7.1) | Those units |
| K-CSV | Reviews the CSV spec (U4.1) | U4.4 |
| K-PILOT | Recruits MSPs, runs sessions, answers Q-02 and the console question (U4.10) | Phase 4 exit, Phase 5 |
| K-CONSOLE | Real console account with at least two client accounts (U5.5) | Phase 5 exit |
| K-Q01 | Project name | Phase 6 |
| K-NETLIFY | Netlify site and its settings (F-09) | U6.1 deploy |
| K-TESTER | Finds a first-time tester (U6.5) | Phase 6 exit |
| K-REBUILD | Approves the timed rebuild (U7.2) | U7.2 |
| K-LAUNCH | Reviews launch notes (U7.5) | Launch |

**Background gates (real-world waits; they block only their named consumers):**

| Gate | Started by | Duration | Blocks only |
|---|---|---|---|
| BG-SCHED | after U1.4 deploy | under an hour | Phase 1 exit |
| BG-FULLFILL | K-BACKFILL, full window since 2024-01-01 | hours to days | Phase 1 exit |
| BG-LAG | U3.8 | 7 days | Phase 3 exit |
| BG-PILOT | U4.10 | weeks | Phase 4 exit; the console answer (G-CONSOLE-ANSWER) unblocks U5.1 earlier |
| BG-TESTER | U6.5 | days | Phase 6 exit |

A background gate may hold its phase's exit checkbox open while the next phase's code units start (the owner, 2026-11-25); it blocks only its named consumers, and it must close before the later phase's exit. KEV cadence and the pg_cron pausing test are no longer background gates: cadence is read from history in U0.11, and the pausing test is cut (D-44).

---

## 5. Session map

| Orchestrator phase | Units | Waves (agents per wave) | Isolation |
|---|---|---|---|
| OP-0 Repository | U0.1 to U0.14, plus U0.2b | W0 (3), W1 (3), W1b (1), W2 (2), W3 (U0.2b, U0.14) + U0.13 (the owner) + HQ lane | §6 |
| OP-1 Ingest | U1.1 to U1.8 | W1 (2), W2 (2), W3 (1), W4 (3) | functions, scripts, one migration per wave |
| OP-2 Catalog and matcher | U2.1 to U2.13 | W1 (2), W2 (4), W3 (2), W4 (2), W5 (1), W6 (1), W7 (1) | platform lane parallel to a serial matcher lane |
| OP-3 Publish | U3.1 to U3.8, plus site pivot U3.9 to U3.11 | W1 (2), W2 (3), W3 (1), W4 (2) | bucket, schemas, publish jobs |
| OP-4 CLI and pilot | U4.1 to U4.10, plus site pivot U4.12, U4.13, U4.14, U4.16, U4.18 | W1 (2), W2 (1), W3 (2), W4 (1), W5 (2), W6 (1) + BG-PILOT | `packages/cli` per command file |
| OP-5 Connector | U5.1 to U5.5 | W1 to W4 (1 each) + K-CONSOLE | `packages/cli` connector files only; concurrent with OP-6 |
| OP-6 Browser and coverage | U6.1 to U6.5, plus site pivot U6.7, U6.9 to U6.11 | W1 (1), W2 (2), W3 (1), W4 (1) | `apps/web` only; concurrent with OP-5 |
| OP-7 Hardening and launch | U7.1 to U7.5, plus site pivot U7.6 to U7.8 | W0 (1, early, after OP-3), W1 (3), W2 (1) | U7.2 holds HQ exclusively |

About 35 agent waves across 8 orchestrator phases, plus OP-0's hosted (HQ) lane. The widest wave is OP-0 W1 at 3 agents (6 concurrent if W0's three agents are still running). If the owner wants less parallelism, run every wave at width 1; nothing else changes.

---

## 6. Phase 0: Repository (OP-0)

### Waves

| Wave | Starts when | Units (agents) | Merge order inside the wave |
|---|---|---|---|
| W0 | now (docs only) | U0.3 stage A (`0001` review), U0.11, U0.12a (agents); U0.10 (the owner) | any |
| W1 | U0.1 merged (done: PR #1); U0.3 stage A returned (if it edits `0001`, that fix merges first and U0.4 branches from it) | U0.4, U0.8, U0.9 | U0.4 → U0.8 → U0.9 (no CI yet; local gate output and independent review only) |
| W1b | U0.4, U0.8 and U0.9 merged | U0.2, dispatched fresh from `origin/main` with the merged files as reads (no stub, no follow-up message) | alone; first PR with CI |
| W2 | per unit: U0.6 when U0.4 merged; U0.5 when U0.4 and U0.8 merged | U0.6, then U0.5 (pipeline: both need G-DB; U0.6 is pgTAP `.sql`, so no `scripts/` collision) | U0.6 → U0.5 |
| W3 | per unit: U0.2b when U0.2 merged; U0.14 when U0.1 merged | U0.2b (owns `ci.yml` and the other U0.2b files), U0.14 (`scripts/` checks only; no root `package.json` edit) | any; U0.13 **[the owner]** follows U0.2b |
| HQ lane | U0.4 merged, U0.3 stage A done (once pushed, `0001` is immutable), K-SUPA | K-AUTH → H1 → H2; H3 needs K-ENV and U0.5; H4 needs H1, K-VARS, K-ENV, K-AUTH; then U0.7 check | strictly serial on the hosted project |

Phase 0 PRs W1 to W1b merge with no CI on `main`: the PR bodies say so and carry local gate output.

HQ steps (orchestrator only; since D-70, 2026-12-02, only destructive steps need K-GO):

| Step | Action | Closes |
|---|---|---|
| H1 | The owner has run `supabase link` (K-SUPA); the owner runs `supabase db push --remote`, which applies `0001_init.sql` then `0002_platform.sql`; the orchestrator reads back `supabase migration list --remote` and the eleven tables (read-only, no key printed) | U0.3 stage B, U0.4 hosted verify |
| H2 | Deploy `matcher-stub`; invoke it with the anon key from K-VARS only; compare the verdict with the fixed expected case | U0.9 hosted verify |
| H3 | The orchestrator dispatches one run of `seed.yml` in `supabase-prod`, `retire_vendors` empty (D-70, 2026-12-02); read back 7 vendors and their products | U0.5 hosted verify |
| H4 | Run `anon-check.yml` on demand only: anon job unattended; service-role job in the reviewed environment (F-05) inserts a `selftest` job with a unique dedup key, checks the claimed row is its own, then deletes it. If `claim_jobs` cannot filter by kind, the worker (U1.5) must ignore `selftest` | U0.6 hosted layer, U0.7 `claim_jobs` row. Also checks `POST /auth/v1/signup` with the anon key returns `signup_disabled` (needs K-AUTH) |

### Units

**U0.1** Monorepo and tooling
> Dispatch: none (merged as PR #1, `655ca4c`) · gate G-MERGE (passed) · confirm on `main`: G-NODE reports the matcher's 13 tests. Note: root `workspaces` lists only `packages/*`; the `scripts` workspace is added by U0.8 (F-12).

**U0.2** CI workflow
> Dispatch: sonnet · medium · owns `.github/workflows/ci.yml` · reads `package.json`, `biome.json`, `scripts/check-workflows.ts` and its package script, `supabase/functions/**`, `supabase/config.toml` (all merged), the Phase 0 names table (§3) · gate G-NODE + G-WF · deps U0.1, and U0.4, U0.8, U0.9 merged (wave W1b, dispatched fresh from `origin/main`) · why sonnet: standard Actions YAML against a settled step list.

Owns the whole of `ci.yml` for Phase 0 so no other unit edits it. Builds every job from the source plan with the real merged commands: Node job (lint, typecheck, test), pinned Deno with `deno check` of `supabase/functions` (and U0.9's copy check if the C22 fallback was used), the workflow check (`check-workflows`), and the DB job (`supabase start`, `db reset`, `supabase test db`, `npm run test:db --workspaces --if-present`, local key exported only as `SUPABASE_LOCAL_*`). Steps whose inputs land later (U0.5, U0.6) are guarded by file existence (`hashFiles`), so they need no `ci.yml` edit. Every `uses:` pinned to a SHA with the version in a comment. The red-CI demo (break one matcher test, show red, revert) is done by the orchestrator on a throwaway branch.

**U0.3** Supabase project link and `0001` review
> Dispatch: opus · high · owns `supabase/migrations/0001_init.sql` (only if a fix is found) · reads `0001_init.sql`, DECISIONS D-42/D-47/D-58 · gate G-DOCS (review notes in return); if `0001` is edited, G-DB is run on that branch by its author (or by U0.4, which branches from the fix) · deps none for the review (wave W0); hosted stage needs U0.4 merged, K-SUPA, K-GO · why opus: last read of a migration before it becomes immutable; security-relevant grants.

Stage A (agent, W0): re-read `0001_init.sql` for fixes before it is applied; return findings, editing only if a fix is needed. If it edits `0001`, that PR merges before U0.4 starts its G-DB, and U0.4 branches from it. Stage A must be done before H1: once pushed, `0001` is immutable. Stage B is H1, run by the orchestrator. Project creation (step 1) is already done by the owner; step 2 is K-VARS.

**U0.4** Platform migration: pg_cron, pg_net (no ops role, 2026-11-26)
> Dispatch: opus · high · owns `supabase/migrations/0002_platform.sql`, `supabase/config.toml`, `supabase/.gitignore` · reads `0001_init.sql`, DECISIONS D-58 · gate G-DB · deps U0.1 · why opus: migration touching platform extensions and grants.

Creates `config.toml` with `npx supabase init --with-vscode-settings=false --with-intellij-settings=false` (non-interactive; **verify** the flags on CLI 2.122.1) (F-03). `init` also writes `supabase/.gitignore`, which U0.4 owns too. Per D-58's dated line, `public` stays in the exposed schemas (F-02). No role, policy or password is created (the ops role was dropped 2026-11-26: PUBLIC's unrevokable pg_net grants would reach any LOGIN role). The **verify** item (extension schema) is answered in the return.

**U0.5** Catalog seed script
> Dispatch: sonnet · medium · owns `scripts/seed-catalog.ts`, `scripts/test/seed-catalog.test.ts`, `.github/workflows/seed.yml`, `scripts/package.json` (deps and a `test:db` script only, after U0.8 merged) · reads `catalog/vendors/*.json`, `0001_init.sql` products/vendors/aliases tables, the Phase 0 names table (§3) · gate G-DB + G-NODE + G-WF · deps U0.4 and U0.8 merged (config.toml, local stack, scripts workspace); hosted verify H3 after K-ENV · why sonnet: upsert logic against a fixed table of rules and named test scenarios.

DB-backed tests run under `test:db`, not plain `npm test`, so the Node job does not need a database; they read the local stack from `SUPABASE_LOCAL_URL` and `SUPABASE_LOCAL_SERVICE_KEY`. `seed.yml` declares the reviewed environment `supabase-prod`.

**U0.6** Access tests: anon, authenticated, roles, signup
> Dispatch: opus · high · owns `supabase/tests/access.sql` (pgTAP, run by `supabase test db`), `.github/workflows/anon-check.yml` · reads `0001_init.sql`, `0002_platform.sql`, DECISIONS D-58, the Phase 0 names table (§3) · gate G-DB + G-WF · deps U0.4 merged (and U0.3 stage A done, since the tests assert `0001`'s grants); hosted layer H4 after H1, K-VARS, K-ENV, K-AUTH · why opus: access tests.

pgTAP `.sql` is required (no `.ts` runner), so U0.6 does not touch `scripts/` and cannot collide with U0.5. `anon-check.yml` is on-demand only (`workflow_dispatch`) and has two jobs: anon-only, and the service-role `claim_jobs` row in environment `supabase-prod` (F-05), which inserts its own `selftest` job, checks the claimed row is its own, and deletes it (see H4). The deliberate `grant select on vendors to anon` demo runs on a throwaway branch, shown once.

**U0.7** Key handling, D-58
> Dispatch: haiku · low · owns nothing · reads `.github/workflows/*.yml`, G-WF output, H4 output · gate K-ENV + K-AUTH + G-WF + H4 · deps U0.6, U0.8, K-ENV, K-AUTH · why haiku: a checklist read-back; every setting is the owner's and every check is another unit's output.

The unit has no files of its own (F-06). The orchestrator may run the check itself instead of dispatching.

**U0.8** Workflow policy check
> Dispatch: sonnet · medium · owns `scripts/check-workflows.ts`, `scripts/test/check-workflows.test.ts`, `scripts/package.json`, `scripts/tsconfig.json`, root `package.json` (add `scripts` to `workspaces`), `package-lock.json` · reads `packages/matcher/package.json` and `tsconfig.json` (workspace pattern) · gate G-NODE · deps U0.1; the "real workflows pass" check is closed by U0.2's CI run · why sonnet: a parser and three rules with named tests.

The only W1 owner of the root `package.json` and lock. Tests use fixture workflow files, so it does not wait for `ci.yml` (F-04). The SERVICE_ROLE rule matches `secrets.*` references and the environment key, not plain env var names (see the Phase 0 names table, §3); the DB_URL rule allows no secret name containing `DB_URL` at all (2026-11-26).

**U0.9** Matcher in an Edge Function, C22
> Dispatch: sonnet · medium · owns `supabase/functions/matcher-stub/**`, `deno.json`, `deno.lock`, and if needed `supabase/functions/_shared/matcher/**` plus its copy script · reads `packages/matcher/src/index` exports, `packages/matcher/fixtures` (one record) · gate G-DENO + G-NODE · deps U0.1; hosted verify H2 after H1 · why sonnet: small stub; the bundling question is answered by deploy, not by reasoning.

Does not edit `ci.yml`; it returns the exact copy-check command for U0.2 if the fallback is used. It may add only a `[functions.matcher-stub]` block (import map, entrypoint) to `config.toml` if needed, merging after U0.4; otherwise it states it is not needed. Whether deploy bundles files outside `supabase/functions` (**verify**) is settled at H2; if it fails there, the fallback is a follow-up PR on this branch.

**U0.10** `NOTICE` text, Q-07 / C28
> Dispatch: none · gate K-NOTICE · the owner only; no agent writes this text. The owner's uncommitted edit to `NOTICE` on `main` is his; the orchestrator does not touch it.

**U0.11** Dated verify tasks, C29
> Dispatch: sonnet · low · owns `docs/research/phase-0-verify.md` · reads the source plan's U0.11 table, DECISIONS D-44 · urls: cve.org and CISA KEV feed and docs, the public KEV mirror on GitHub (**verify** it exists), docs.github.com (scheduled workflows), supabase.com/docs (backups, pausing) · gate G-DOCS · deps none · why sonnet: doc reading and a history read; no code in the verdict path.

Three items, all checkable in one sitting: KEV cadence derived from history (`dateAdded` per entry and the mirror's commit history); Supabase Free backups (docs and dashboard); whether GitHub's 60-day scheduled-workflow rule applies to a private repository, and the mitigation if it does. The pg_cron pausing test is cut (D-44, 2026-11-25). If live KEV polling is still wanted later, it is a the owner-approved scheduled workflow in its own file. The D-44 dated line is written by the orchestrator in the docs lane.

**U0.12** Wedge note, C30
> Dispatch: sonnet · medium · owns `docs/research/wedge.md` · reads `packages/matcher/scripts/sample-watchlist.json`, `docs/research/pilot-proof-results.md` · urls: public OpenCVE and SecAlerts pages · gate G-DOCS (U0.12a), then K-SECALERTS (U0.12b) · deps none for U0.12a; U0.12b after K-SECALERTS · why sonnet: comparison written as observed facts.

Two parts, one unit. **U0.12a** (agent, W0): public OpenCVE browsing and the wedge framing for the local-first design, no accounts; the PR may merge with the per-device comparison marked In-Progress. **U0.12b** (a second, fresh dispatch after K-SECALERTS and an OpenCVE account): the per-device comparison on the sample watchlist, with the owner sharing results or access. Before U0.12b, the owner says whether `sample-watchlist.json` is his real gear; real inventory is not entered into third-party tools (rule 3). The agent never creates accounts and reports only what was observed (F-11).

**U0.2b** CI follow-up (CI plan section 5)
> Dispatch: sonnet · medium (opus for the security review) · owns `.github/workflows/ci.yml`, `.github/workflows/weekly.yml`, `.github/dependabot.yml`, `.github/pull_request_template.md`, `.gitleaks.toml`, `.githooks/pre-push`, `scripts/check-migrations.ts`, `scripts/check-tests-first.ts` and their tests, root `package.json` (`verify` and `prepare` only) · reads the merged `ci.yml`, `scripts/check-workflows.ts`, CI plan sections 3, 4a and 5 · gate G-NODE + G-WF · deps U0.2 merged · why sonnet: Actions YAML and two small scripts against a settled spec; the gate files get the opus security lens.

Has its own handoff. Moves F-16 (Dependabot) into Phase 0. Every red demo in its Verify list is run on a throwaway branch and recorded in the PR.

**U0.13** Repository settings **[the owner]**
> Dispatch: none · gate K-GO, then `gh api` read-backs recorded with a docs PR · deps U0.2b merged (`ci-ok` must exist before the ruleset requires it).

CI plan section 5, steps 1 to 9. From U0.13 on, the docs lane goes through PRs (D-60). Step 7 (agent token, D-f) is the owner's decision.

**U0.14** Repo policy checks
> Dispatch: sonnet · medium · owns new check files and tests under `scripts/` (not `scripts/package.json` unless it is the wave's only owner) · reads `packages/matcher/src/**`, `packages/matcher/package.json`, `catalog/vendors/*.json` · gate G-NODE · deps U0.1 · why sonnet: two regex and shape checks with named fixtures.

No matcher source change, so it fits the Phase 0 matcher freeze.

### Phase 0 dependency map

```mermaid
flowchart LR
  U01[U0.1 merged] --> U02[U0.2 CI, W1b]
  U01 --> U03[U0.3 review, W0]
  U01 --> U04[U0.4 0002 + config.toml]
  U01 --> U08[U0.8 workflow check]
  U01 --> U09[U0.9 stub]
  U04 -->|merge before| U02
  U08 -->|merge before| U02
  U09 -->|merge before| U02
  U03 -->|0001 fix first| U04
  U03 -->|0001 immutable after push| H1[H1 link + apply]
  U04 --> U06[U0.6 access tests]
  U04 --> U05[U0.5 seed]
  U08 -->|scripts workspace| U05
  U06 -->|G-DB pipeline, one run| U05
  U04 --> H1
  KS[K-SUPA] --> H1
  KA[K-AUTH signup off] --> H1
  H1 --> H2[H2 stub deploy]
  U09 --> H2
  KE[K-ENV] --> H3[H3 seed run]
  U05 --> H3
  H3 --> H4[H4 anon-check]
  U06 --> H4
  KA --> H4
  H4 --> U07[U0.7 check]
  U02 --> U02b[U0.2b CI follow-up]
  U02b --> U013[U0.13 settings, the owner]
  U01 --> U014[U0.14 policy checks]
```

Edge sources: U0.1 → all (source plan graph; root tooling). U0.4, U0.8 and U0.9 before U0.2: U0.2's step list includes the DB job, the workflow check and `deno check` of the functions (F-04). U0.4 → U0.5/U0.6: `config.toml` and `0002` (shared resource; source U0.3/U0.4 edges). U0.8 → U0.5: scripts workspace (shared file). U0.6 → U0.5: one local stack. H-steps: hosted project (shared resource) and source U0.3 step 4. U0.10, U0.11, U0.12 have no inbound edge. U0.2 → U0.2b: same file. U0.2b → U0.13: the ruleset requires `ci-ok`, which U0.2b adds. U0.1 → U0.14: scripts tooling (CI plan section 10).

**Phase 0 exit:** as in the source plan, including its CI plan additions (`ci-ok` required on `main` with no bypass; U0.14 checks pass); checked by the orchestrator against real hosted read-backs (H1 to H4) and a fresh clone of `main`. U0.12b (the per-device comparison) may be In-Progress while Phase 1 code units start; it must close before Phase 1's exit.

---

## 7. Phase 1: Ingest (OP-1)

Prompt fills in: exact file paths, migration contents, function names.

| Wave | Units | Note |
|---|---|---|
| W1 | U1.1, U1.3 | disjoint: docs/fixtures vs functions auth |
| W2 | U1.2, U1.5 | pipeline if both need G-DB (one run, no merge between) |
| W3 | U1.4 | |
| W4 | U1.6, U1.7, U1.8 | U1.7 and U1.8 share `scripts/package.json`: lock rule §3; G-DB pipelined |

**U1.1** deltaLog schema and C7 diff
> Dispatch: opus · high · owns `docs/research/deltalog-schema.md` *(prov.)*, `docs/research/c7-diff.md` *(prov.)*, one raw CVE JSON 5 fixture per vendor (path set by the prompt) · reads `packages/matcher/fixtures/pilot-cves.json` · urls: the public cvelistV5 repository and its `deltaLog.json` · gate G-DOCS + G-NODE · deps Phase 0 · why opus: external contract (CVE data shapes).

**U1.2** Schema additions
> Dispatch: opus · high · owns one new migration (number at merge) · reads U1.1 notes, `0001_init.sql` · gate G-DB; hosted apply via HQ · deps U1.1 · why opus: migration.

**U1.3** Function auth and schedules
> Dispatch: opus · high · owns `supabase/functions/_shared/auth.ts` *(prov.)*, one new migration for a Vault-reading auth helper and a schedule-registration helper (no schedules registered yet) · reads ARCHITECTURE on function auth, `0002_platform.sql` · gate G-DB + G-DENO; hosted after K-VAULT · deps Phase 0 · why opus: security (shared secret, Vault).

The function URL comes from Vault or settings, never from migration text, so the migration works on the local stack and hosted. Each function unit (U1.4, U1.5, U1.6) registers its own schedule, or ships it disabled and enables it in its HQ step after deploy, so no cron call hits a function that does not exist.

**U1.4** `ingest-cves`
> Dispatch: opus · high · owns `supabase/functions/ingest-cves/**` · reads U1.1 notes, `_shared/auth.ts`, `0001_init.sql` · gate G-DENO + G-DB; registers its own schedule via U1.3's helper (disabled until deployed); deploy and enable via HQ, then BG-SCHED · deps U1.1, U1.2, U1.3 · why opus: external contract (CVE data shapes) and idempotent transactions.

**U1.5** Worker skeleton
> Dispatch: sonnet · medium · owns `supabase/functions/worker/**`; deletes `supabase/functions/matcher-stub/**` (F-10), and ignores the reserved `selftest` job kind · reads `claim_jobs` in `0001_init.sql`, `_shared/auth.ts` · gate G-DB + G-DENO · deps U1.3 · why sonnet: loop over a settled `claim_jobs` contract with named SQL tests.

**U1.6** `ingest-kev` and `ingest-epss`
> Dispatch: sonnet · medium · owns `supabase/functions/ingest-kev/**`, `supabase/functions/ingest-epss/**` · reads U1.4's function, `docs/research/phase-0-verify.md` (KEV cadence) · gate G-DENO + G-DB · deps U1.4, U0.11 merged · why sonnet: follows U1.4's pattern on simpler feeds.

**U1.7** Backfill
> Dispatch: opus · high · owns `scripts/backfill.ts` *(prov.)*, its test, `.github/workflows/backfill.yml` · reads U1.4's function, `docs/research/pilot-proof-results.md` · gate G-NODE + G-DB + G-WF; run via K-BACKFILL, then BG-FULLFILL · deps U1.4 · why opus: recovery procedure and the count oracle against the pilot.

**U1.8** Daily ops check
> Dispatch: sonnet · medium · owns `scripts/ops-check.ts` *(prov.)*, its test, `.github/workflows/ops-check.yml` · reads the publisher's status file or `ops-status` function, phase-0-verify D-44 results · gate G-NODE + G-WF · deps U1.4, U1.5, U0.11 merged (the daily keepalive is the pause mitigation) · why sonnet: a status read with no database credential. Decides the OPEN auth question for calling `ops-status` without the service role key outside the reviewed environment (no auth with rate limiting, since it returns only public data; or a dedicated function secret); fails closed on a missing, unparseable or stale status (D-58, 2026-11-26).

---

## 8. Phase 2: Catalog, identity and version patterns (OP-2)

Two lanes. **Platform lane:** U2.1 → {U2.2, U2.3, U2.12} → U2.4 (K-CATALOG) → U2.5. **Matcher lane (serial, §3):** U2.6 → U2.7 → U2.9 → U2.8 → U2.10 → U2.11 → U2.13. U2.8, U2.10 and U2.11 also wait for U2.4.

| Wave | Units |
|---|---|
| W1 | U2.1, U2.6 (if both write `supabase/functions/ingest-cves/**`, U2.1 merges first and U2.6 rebases) |
| W2 | U2.3 → U2.2 → U2.12 as a G-DB pipeline (one run, one local stack; U2.3 owns `scripts/package.json`), U2.7 in parallel (matcher lane, no stack) |
| W3 | U2.4 (long, the owner review), U2.9 |
| W4 | U2.5, U2.8 |
| W5 | U2.10 |
| W6 | U2.11 |
| W7 | U2.13 |

**U2.1** Alias resolution
> Dispatch: sonnet · medium · owns the resolution code in ingest/worker *(prov.)*, the unmapped-age rule in `scripts/ops-check.ts` · reads `product_aliases` schema, D-13 · gate G-DB + G-DENO + G-NODE · deps Phase 1 · why sonnet: lookup plus an issue row.

**U2.2** Unresolved-strings list
> Dispatch: sonnet · low · owns `scripts/list-unresolved.ts` *(prov.)* · reads `ingest_issues` schema · gate G-NODE + G-DB · deps U2.1 · why sonnet: one query and a sort.

**U2.3** Catalog seed Action
> Dispatch: opus · medium · owns `.github/workflows/catalog-seed.yml` *(prov.)*, the `publish_vendor` enqueue in `scripts/seed-catalog.ts` · reads `seed.yml`, D-13, D-58 · gate G-WF + G-NODE + G-DB · deps U2.1; must merge before U2.4 (U2.4's merge is the exit's "catalog merge reaches the database" test) · why opus: a service-role workflow (key handling).

**U2.4** Catalog review
> Dispatch: sonnet · high · owns `catalog/vendors/*.json` · reads U2.2 output, C4/C7 notes · gate G-NODE + K-CATALOG · deps U2.2, U2.3 merged · why sonnet: data entry from reviewed sources; the owner is the oracle.

**U2.5** NOT NULL migration
> Dispatch: opus · medium · owns one new migration, the missing-pattern check in `scripts/seed-catalog.ts` · reads `0001_init.sql` products · gate G-DB; HQ apply after U2.4's seed has run · deps U2.4 · why opus: migration.

**U2.6** Version exports
> Dispatch: sonnet · low · owns `packages/matcher/src/types.ts` or a new `version.ts` *(prov.)*, the `normalizer_version` write in ingest · reads D-47 · gate G-MATCHER + G-DENO · deps Phase 1 · why sonnet: two constants and one stored field.

**U2.7** C1 shapes
> Dispatch: opus · high · owns `packages/matcher/src/normalize.ts`, new synthetic fixtures, tests · reads `test/fixtures.test.ts` · gate G-MATCHER · deps U2.6 · why opus: CVE data shapes in the verdict path.

**U2.8** Version patterns
> Dispatch: sonnet · medium · owns matcher evaluate/compare files and tests · reads D-22, `catalog/vendors/*.json` patterns · gate G-MATCHER · deps U2.4, U2.6, matcher lane · why sonnet: rule is fully specified by D-22.

**U2.9** SonicWall train scoping
> Dispatch: opus · high · owns `packages/matcher/src/profiles.ts`, Gen6 and between-train fixtures · reads D-24 · gate G-MATCHER · deps U2.6, matcher lane · why opus: asymmetric heuristic that could hide an affected device.

**U2.10** Exact-only non-vendor records
> Dispatch: opus · high · owns matcher normalize/evaluate files, fixture from CVE-2026-92182 · reads D-26, `own_filer_org_ids` in the catalog · gate G-MATCHER · deps U2.4, U2.6, matcher lane · why opus: CVE data shapes; the PR must state what the `defaultStatus` check found.

**U2.11** Platforms
> Dispatch: sonnet · medium · owns matcher evaluate/types files and tests · reads D-25, catalog `platforms` · gate G-MATCHER · deps U2.4, U2.6, matcher lane · why sonnet: closed-list lookup with an `unverified` fallback.

**U2.12** Re-normalisation jobs
> Dispatch: sonnet · medium · owns the `renormalize_cve` job handler in `supabase/functions/worker/**` · reads U2.6 export, `claim_jobs` · gate G-DB + G-DENO · deps U2.6, U1.5 · why sonnet: batch enqueue on a settled queue.

**U2.13** Labelled set and property check
> Dispatch: opus · high · owns the labelled-set file and runner *(prov.)*, a CI step (U2.13 is the Phase 2 `ci.yml` owner) · reads D-45, vendor advisories named in labels · gate G-MATCHER + K-LABELS · deps U2.7 to U2.11 · why opus: accuracy method and interval maths are the D-45 oracle.

---

## 9. Phase 3: Publish rules and the safe-version table (OP-3)

| Wave | Units |
|---|---|
| W1 | U3.1, U3.3 |
| W2 | U3.2 (G-DB), U3.6 → U3.4 (U3.6 first; U3.4 reads its row shape for the `safe-versions.json` schema) |
| W3 | U3.5 |
| W4 | U3.7, U3.8 (starts BG-LAG) |
| site pivot | U3.9 after U3.4; then U3.10 (the owner checks sources) and U3.11 (also after U3.5, U3.6) in parallel. Added 2026-12-02 from `docs/plans/2026-12-02-site-pivot-plan.md` (sections 5 and 14), which holds unit content, files and model; wave numbers and dispatch headers are set in the phase prompt |

U3.6 → U3.5 is a shared-interface edge: `publish_safe_versions` in U3.5 calls U3.6's table builder (F-14). U3.6 → U3.4 is a second edge: the safe-versions schema follows the builder's rows, so U3.6 merges first and U3.4 reads it.

**U3.1** D-50 verify items
> Dispatch: sonnet · medium · owns `docs/research/phase-3-verify.md` *(prov.)* · reads D-50 · urls: supabase.com/docs (Storage, CDN, egress) · gate G-DOCS; hosted probes via HQ, with CORS tested against a placeholder origin (the real page origin exists only after K-NETLIFY and K-Q01; U6.1 re-checks it) · deps Phase 2 · why sonnet: measurements and doc reading.

**U3.2** Bucket setup
> Dispatch: opus · high · owns bucket config (migration or script, prov.), additions to `supabase/tests/access.sql` and `anon-check.yml` · reads D-50, U3.1 results · gate G-DB + G-WF; HQ apply · deps U3.1 · why opus: access control on the public write path.

**U3.3** Unknown-kind matcher change
> Dispatch: opus · high · owns matcher evaluate files, unknown-kind/status/profile fixtures · reads D-47 · gate G-MATCHER · deps Phase 2 · why opus: verdict-path contract.

**U3.4** JSON Schemas
> Dispatch: opus · high · owns `schemas/v1/*.json` *(prov.)*, schema check script, a CI step (U3.4 is the Phase 3 `ci.yml` owner) · reads D-47, D-53, D-54, ARCHITECTURE section 4 · gate G-NODE · deps U3.3 · why opus: the published data contract.

**U3.5** Publish jobs
> Dispatch: opus · high · owns publish handlers in `supabase/functions/worker/**` · reads U3.4 schemas, U3.6 builder, D-53, D-54 · gate G-DENO + G-DB; deploy via HQ · deps U3.2, U3.4, U3.6 · why opus: external contract and write-once hashed files.

**U3.6** Safe-version table
> Dispatch: opus · high · owns the table builder module and its property test *(prov.)* · reads D-39 (1), D-21 · gate G-MATCHER or G-NODE · deps U3.3 · why opus: a wrong "safe" version is a silent miss.

**U3.7** Hostile-record fixture
> Dispatch: sonnet · low · owns one fixture and its test · reads C23 · gate G-DENO + G-DB · deps U3.5 · why sonnet: one fixture.

**U3.8** Publish-lag measurement
> Dispatch: sonnet · low · owns `scripts/publish-lag.ts` *(prov.)*, report in `docs/` · reads `publish_log` schema, D-11 · gate G-NODE; result after BG-LAG · deps U3.5 · why sonnet: one query and a percentile.

---

## 10. Phase 4: CLI with CSV, and the pilot (OP-4)

| Wave | Units |
|---|---|
| W1 | U4.1, U4.2 |
| W2 | U4.3 |
| W3 | U4.4, U4.8 |
| W4 | U4.5 |
| W5 | U4.6, U4.7 (disjoint files; both plug into interfaces U4.5 leaves) |
| W6 | U4.9 |
| then | U4.10 (K-PILOT, BG-PILOT) |
| site pivot | U4.18 is U4.5's priority table (W4, same files lane as U4.5; opus). U4.13 after U4.5 and U4.7, before the first pilot session. After the first session: U4.14, U4.12, then U4.16; none gates OP-5 or OP-6. Added 2026-12-02 from `docs/plans/2026-12-02-site-pivot-plan.md` (sections 5, 6 and 14), which holds unit content, files and model; wave numbers and dispatch headers are set in the phase prompt |

**U4.1** CSV spec
> Dispatch: sonnet · medium · owns `docs/csv-spec.md` *(prov.)* · reads D-55 · gate G-DOCS + K-CSV · deps Phase 3 · why sonnet: writes down a decided spec.

**U4.2** CLI scaffold and directories
> Dispatch: sonnet · medium · owns `packages/cli/**` scaffold including stub command files, root `package.json` if the CLI joins workspaces · reads D-51, D-56 · gate G-CLI · deps Phase 3 · why sonnet: scaffold plus folder modes.

**U4.3** `sync`
> Dispatch: opus · high · owns `packages/cli/src/sync*` *(prov.)* · reads ARCHITECTURE 4.1, D-53, D-59, U3.4 schemas · gate G-CLI · deps U4.2 · why opus: published-data contract and the no-inventory-in-requests rule.

**U4.4** CSV and resolution
> Dispatch: sonnet · medium · owns `packages/cli/src/csv*` *(prov.)* · reads U4.1 spec · gate G-CLI · deps U4.1, U4.3 · why sonnet: spec-following parser.

**U4.5** `check`
> Dispatch: sonnet · medium · owns `packages/cli/src/check*` *(prov.)*, including empty state-writer and output-writer interfaces and the wiring that calls them, so U4.6 and U4.7 implement them in their own files and never edit `check*` · reads D-34, D-21, ARCHITECTURE 5.1 · gate G-CLI · deps U4.4 · why sonnet: wires matcher and priority table.

**U4.6** History and `ack`
> Dispatch: opus · high · owns `packages/cli/src/state*`, `ack*` *(prov.)* · reads D-35, D-56 · gate G-CLI · deps U4.5 · why opus: atomic writes and file permissions (security).

**U4.7** Output and exit codes
> Dispatch: opus · high · owns `packages/cli/src/output*` *(prov.)* · reads D-47, D-48, C23 · gate G-CLI · deps U4.5 · why opus: output contract, hostile names, no-secrets-in-logs.

**U4.8** `safe-versions`
> Dispatch: sonnet · low · owns `packages/cli/src/safe-versions*` *(prov.)* · reads U3.6 output shape · gate G-CLI · deps U4.3 · why sonnet: prints a published table.

**U4.9** Release workflow
> Dispatch: opus · high · owns `.github/workflows/release.yml`, first-run guide · reads D-51, C24 · gate G-WF + G-CLI; tag push after K-GO · deps U4.7 · why opus: supply chain, attestations, key scan.

**U4.10** Pilot
> Dispatch: none · gate K-PILOT · the owner only; the orchestrator files write-ups the owner provides in `docs/pilot/` and records Q-02 and the console answer as dated lines.

---

## 11. Phase 5: First console connector (OP-5, concurrent with OP-6)

Linear: U5.1 → U5.2 → U5.3 → U5.4 → U5.5. U5.1 may start at the console answer during BG-PILOT (source phase map, "Needs before starting"); U5.2 onward wait for Phase 4 exit (ROADMAP). Owns only connector files under `packages/cli`, disjoint from OP-6.

**U5.1** Console API re-check
> Dispatch: opus · medium · owns a dated section in `docs/research/console-apis.md` · reads that file · urls: the chosen vendor's public API documentation · gate G-DOCS · deps console answer from U4.10 · why opus: external contract (console APIs).

**U5.2** Key handling
> Dispatch: opus · high · owns `packages/cli/src/connectors/<vendor>/key*` *(prov.)* · reads D-56, D-57 · gate G-CLI · deps U5.1, Phase 4 · why opus: key handling.

**U5.3** Connector
> Dispatch: opus · high · owns `packages/cli/src/connectors/<vendor>/**` and scrubbed recorded responses · reads U5.1 notes · gate G-CLI · deps U5.2 · why opus: external contract.

**U5.4** Firmware map
> Dispatch: sonnet · medium · owns the firmware label map and its test · reads catalog versions for the vendor · gate G-CLI · deps U5.3 · why sonnet: table plus `unverified` fallback.

**U5.5** Real-account run
> Dispatch: none · gate K-CONSOLE · the owner with an MSP; orchestrator records counts and the CSV comparison.

---

## 12. Phase 6: In-browser page and coverage page (OP-6, concurrent with OP-5)

Needs K-Q01 and K-NETLIFY. Owns only `apps/web/**` plus one root `workspaces` entry in W1. Does not edit `packages/cli`; if the CLI's sync checks should be shared code, that extraction is a phase-prompt decision taken while OP-5 is idle on CLI files (F-13).

| Wave | Units |
|---|---|
| W1 | U6.1 |
| W2 | U6.2, U6.4 |
| W3 | U6.3 |
| W4 | U6.5 (K-TESTER, BG-TESTER) |
| site pivot | U6.11 after U3.5 and U3.7 (publish code, not `apps/web`); U6.7 after U6.1, U6.3 and U3.11; U6.9 after U6.2 and U6.11; U6.10 after U6.9. Added 2026-12-02 from `docs/plans/2026-12-02-site-pivot-plan.md` (sections 5 and 14), which holds unit content, files and model; wave numbers and dispatch headers are set in the phase prompt |

**U6.1** Web scaffold and CSP
> Dispatch: sonnet · medium · owns `apps/web/**` scaffold, root `package.json` workspaces entry, lock · reads C23, C24, U3.1's CORS results (re-check them against the real page origin here) · gate G-WEB · deps Phase 4, K-Q01, K-NETLIFY · why sonnet: standard Vite scaffold.

**U6.2** Browser sync
> Dispatch: opus · high · owns `apps/web/src/sync*` *(prov.)* · reads U4.3 sync, D-53 · gate G-WEB · deps U6.1 · why opus: privacy rule (same file set for any device list).

**U6.3** Device check and file
> Dispatch: sonnet · medium · owns `apps/web/src/check*` *(prov.)*, shared browser/CLI verdict test · reads U4.5 · gate G-WEB · deps U6.2 · why sonnet: UI over the matcher.

**U6.4** Coverage page
> Dispatch: sonnet · medium · owns `apps/web/src/coverage*` *(prov.)* · reads D-45, D-49 · gate G-WEB · deps U6.1 · why sonnet: static page.

**U6.5** Accessibility and first-time user
> Dispatch: sonnet · medium · owns accessibility fixes in `apps/web/**` · reads WCAG AA checker output · gate G-WEB + K-TESTER · deps U6.3 · why sonnet: checker-driven fixes; the human test is the oracle.

---

## 13. Phase 7: Hardening, accuracy and launch (OP-7)

| Wave | Units |
|---|---|
| W0 | U7.4 (may run any time after Phase 3 exit, e.g. during OP-4 to OP-6) |
| W1 | U7.1 and U7.3 first; U7.2 after U7.1 has merged |
| W2 | U7.5 |
| site pivot | U7.6, then U7.7, then U7.8 (the owner). They need U6.9 but not OP-5, so they may run beside OP-5. U7.7 is built against a fake model API; only its switch-on needs the owner's model API key. Added 2026-12-02 from `docs/plans/2026-12-02-site-pivot-plan.md` (sections 5 and 14), which holds unit content, files and model; wave numbers and dispatch headers are set in the phase prompt |

During U7.2, HQ is exclusive and no PR that changes the catalog, matcher or publish code merges (the before/after file comparison needs a frozen input). U7.1 owns the labelled set, which may sit under `packages/matcher`, so U7.1 merges before U7.2 starts.

**U7.1** Accuracy published
> Dispatch: opus · high · owns the labelled set and the coverage page accuracy section · reads D-45, U2.13 runner · gate G-MATCHER + G-WEB + K-LABELS · deps Phases 5, 6 · why opus: accuracy method.

**U7.2** Timed rebuild
> Dispatch: opus · high · owns a dated rebuild record in `docs/` · reads U1.7 backfill procedure · gate G-HQ + K-REBUILD · deps Phases 5, 6 · why opus: destructive hosted operation; the orchestrator runs the hosted steps.

**U7.3** Security review
> Dispatch: opus · high · owns `docs/reviews/<date>-security-review.md` · reads the surfaces listed in the source plan · gate G-DOCS · deps Phases 5, 6 · why opus: security. Fixes become follow-on units, one PR each, registered in §15.

**U7.4** Monitoring
> Dispatch: sonnet · medium · owns alert rules in `scripts/ops-check.ts` and its workflow · reads D-44, D-11 · gate G-NODE + G-WF · deps Phase 3 · why sonnet: extends the ops check.

**U7.5** Launch notes
> Dispatch: sonnet · medium · owns `docs/launch-notes.md` *(prov.)* · reads D-49, D-45, U7.1 output · gate G-DOCS + K-LAUNCH · deps U7.1 · why sonnet: prose from settled facts.

---

## 14. Cross-phase dependency map

```mermaid
flowchart LR
  P0[OP-0] --> P1[OP-1]
  P1 --> P2[OP-2]
  P2 --> P3[OP-3]
  P3 --> P4[OP-4]
  P3 --> U74[U7.4 early]
  P4 --> P5[OP-5]
  P4 --> P6[OP-6]
  PIL[BG-PILOT console answer] --> U51[U5.1]
  P5 --> P7[OP-7]
  P6 --> P7
  U74 --> P7
  U011[U0.11 KEV cadence] --> U16[U1.6]
  U011 --> U18[U1.8]
  U213[U2.13] --> U71[U7.1]
  U17[U1.7] --> U72[U7.2]
```

Sources: phase order D-46 and the source phase map; U7.4's Phase 3 dependency and U5.1's console-answer start are from the source tables; U0.11 edges from the source U1.6/U1.8 rows. Nodes with no inbound edge today: U0.10, U0.11, U0.12, and U0.1's merge.

---

## 15. Follow-on registry

| ID | Kind | Item | Blocker | Unblocked by |
|---|---|---|---|---|
| OD-1 | closed 2026-11-25 (the owner) | The pg_cron pausing test is cut; the daily keepalive is the mitigation (D-44 dated line). U0.11 still checks the 60-day rule's scope for a private repo, Supabase Free backups and KEV cadence. | none | Done |
| OD-2 | closed 2026-11-25 (the owner) | A phase exit may stay open on long waits (KEV cadence, publish lag, the pilot) while the next phase's code units start; each wait closes before the later phase's exit (DECISIONS). | none | Done |
| OD-3 | closed 2026-11-25 (the owner) | The orchestrator merges PRs (`--no-ff`) after an independent review is clean and CI is green. The owner-only steps and anything applied to the hosted project stay gated on the owner (G-MERGE, §1). | none | Done |
| OD-4 | closed 2026-11-25 (the owner) | The owner overturned the panel's phase-by-phase choice for execution: this overlay is the execution plan; the source plan stays the source of unit content. Not a gate. | none | Done |
| F-01 | buildable | Phase 0 prompt said "run the units in the order of the Phase 0 diagram"; it now points to §6 of this overlay (U0.2 runs in W1b). | none | Done (prompt and source plan updated) |
| F-02 | buildable (docs) | Source plan layout says `config.toml`: "public not in exposed schemas"; D-58's dated line keeps `public` exposed. Fix the source plan line. | none | Done (source plan fixed 2026-11-25) |
| F-03 | buildable (docs) | No source unit owns `supabase/config.toml`; assigned to U0.4 here. Recorded in the source plan layout. | none | Done |
| F-04 | buildable (docs) | Source graph has U0.2 → U0.8, but U0.2's steps include U0.8's check and U0.6's DB job. Resolved here by U0.2 owning all of `ci.yml` and running in W1b, after U0.4, U0.8 and U0.9 merge. | none | Done (noted in the source plan) |
| F-05 | buildable (docs) | `anon-check.yml` is described as "anon key only" yet carries the service-role `claim_jobs` row; under U0.8's rule that job must declare the reviewed environment, so it cannot run unattended. Split into two jobs (U0.6). | none | U0.6 |
| F-06 | buildable (docs) | U0.7 has no files of its own; it is the owner's settings plus read-backs of U0.6 and U0.8. | none | — |
| F-07 | blocked (verify) | Parallel local Supabase stacks: per-worktree `project_id` and port block via `env()` substitution in `config.toml`, if the CLI supports it for ports. Would remove the G-DB pipeline rule. | verify against Supabase CLI docs | A dated check |
| F-08 | owner decision | U1.3's shared secret in Vault and in function secrets is a secret, so the owner-only, but the source the owner-only list for Phase 1 named only the backfill. | The owner | Done (source plan Phase 1 row updated) |
| F-09 | owner decision | Netlify site creation and settings were not in the source the owner-only list for Phase 6. | The owner | Done (source plan Phase 6 row updated) |
| F-10 | buildable | Removal of `matcher-stub` ("when the Phase 1 worker exists") has no owner in the source; assigned to U1.5. | none | U1.5 |
| F-11 | owner decision | U0.12b (SecAlerts and OpenCVE per-device comparison) needs the owner's accounts in a session; an agent cannot open or use them alone. The owner also says whether `sample-watchlist.json` is his real gear. | K-SECALERTS | The owner |
| F-12 | buildable | Source layout lists `scripts` as a root workspace; PR #1 lists only `packages/*`. Added by U0.8. | U0.1 merge | U0.8 |
| F-13 | blocked (Phase 6 prompt) | Whether browser sync reuses CLI sync code; an extraction touches `packages/cli` while OP-5 edits it. | OP-5 schedule | Phase 6 prompt |
| F-14 | buildable | U3.5 depends on U3.6's builder interface; the source lists U3.6 only after U3.3. Edge added here as a shared interface. | none | Phase 3 prompt |
| F-15 | blocked (research) | GitHub's 60-day scheduled-workflow rule is stated for public repos; the repo is private (OQ-3). | U0.11 | Dated result |
| F-16 | buildable | Dependabot for pinned action SHAs (source "Deferred"). | after Phase 0 | — |
| F-17 | buildable | After-pilot items (npm/JSR matcher, second connector, Q-06 vendors, OSV lane, webhooks): see ROADMAP "After the pilot"; not duplicated here. | Phase 7 | — |
| F-18 | buildable | U7.3 findings: one follow-on unit and PR each. | U7.3 | — |
