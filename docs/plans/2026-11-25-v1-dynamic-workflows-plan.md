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

Precedence: `docs/DECISIONS.md` > `docs/ROADMAP.md` > source plan > this file. Site pivot units (U3.9 to U3.11, U4.12 to U4.18, U6.7 to U6.11, U7.6 to U7.8) and the early slices P0 to P6 take their content from `docs/plans/2026-12-02-site-pivot-plan.md` (the **pivot plan**: sections 5, 6a and 7), which ranks with the source plan. Phases 1 to 7 are planned here only to the unit, as in the source; each phase's own prompt in `prompts/` settles detail and confirms the provisional `owns` paths marked *(prov.)*.

Status of this file: it is the execution plan. The owner overturned the panel's phase-by-phase choice on 2026-11-25 (DECISIONS, paragraph under "Local-first design"); the source plan stays the source of unit content. The owner's decisions of that date are applied here: the pg_cron pausing test is cut (D-44); a phase exit may stay open on long waits while the next phase's code units start, and each wait must close before the later phase's exit; the orchestrator merges PRs after an independent review is clean and CI is green, while the owner-only steps and anything applied to the hosted project stay gated on the owner.

---

## 1. Executor profile and commit model

| Item | Rule |
|---|---|
| Orchestrator | One Claude Code session per phase (Phases 5 and 6 may run as two concurrent sessions; OP-P (§6a) and the optional OP-7 model-text wave (§13) may each run as one more). It reads only §1 to §4 of this file plus its phase's section. |
| Unit | One code unit = two subagents = one branch = one PR (CI plan section 4a, 2026-11-27). A **test stage** writes the spec, the failing tests, fixtures and any stub; a **build stage** then writes source only, with the tests read-only (a test it thinks is wrong goes back as an open question, and the orchestrator re-dispatches the test stage). The orchestrator commits the tests first and checks they are unchanged before pushing. Docs-only and the owner-only units stay one subagent or none. This differs from the skill default (one worktree per phase) because the source plan and CLAUDE.md require one PR per unit. |
| Worktree | Orchestrator creates it: `git worktree add .worktrees/<slug> -b <slug> origin/main`, then `npm ci` inside it. Slug = `u<phase>-<n>-<short-name>`, e.g. `u0-4-platform-migration`. |
| Who edits | The subagent edits files in its worktree and runs its gate. It never commits, pushes, stashes, branches or touches the hosted project. |
| Who commits | The orchestrator, serially, with `git -C <worktree>`. Commit trailer per repo convention. |
| PR | Orchestrator pushes and runs `gh pr create`. Body: Why · What changed · Files · Test evidence (real command output) · Success criteria · Risk and rollback. No AI attribution in the title or body. |
| Merge | **G-MERGE** (D-60, 2026-11-27): the orchestrator merges on GitHub only, with `gh pr merge --merge`, once an independent review of the PR (a fresh agent that did not write it, given the diff, not the author's conclusion) is clean and the required `ci-ok` check is green. No local `--no-ff` merge pushed to `main`, and never `--admin`. Before 2026-11-27 the rule was a local `--no-ff` merge. Until `ci.yml` merges (W1b), the first PRs have no CI; their PR bodies carry local gate output only, and the independent review is the check. The owner-only steps, and anything applied to the hosted project, stay gated on the owner (K-GO). |
| After merge | Orchestrator rebases still-open PRs that touch a shared file (§3), removes the merged worktree (global rule), stops any process it started, then ticks the source plan's checklist on `main` as its own doc commit. Next units start per unit, when their own dependencies have merged, not when the whole previous wave has. |
| Docs lane | Only the orchestrator writes on `main`: the source plan's checklist and log, DECISIONS dated lines, CLAUDE.md Commands. Subagents never edit these. Units list new commands in their return; the orchestrator folds them into CLAUDE.md. Loop for every doc commit: `git pull --rebase --autostash` (merges happen on GitHub, and `NOTICE` is dirty on `main`); edit; `git add <path>` of only the files changed (never `commit -a`, which would sweep in the owner's `NOTICE` edit); commit; `git push`; if rejected, pull again and retry. First doc push: confirm `main` has no branch protection that blocks direct pushes. Concurrent sessions (OP-P beside OP-0 and OP-1; OP-5 beside OP-6) tick different phases' checklist lines and use the same loop. **After U0.13 (D-60):** docs commits go through a PR too: branch, push, open the PR ready (not draft), and the owner merges it (auto-merge off since 2026-12-05, D-60 dated line; agents never run `gh pr merge`); the orchestrator reports the PR and its CI result. Until U0.13 the direct loop above applies. Checklist ticks and unit status lines never need a PR: from U0.13 they live in the gitignored `docs/progress.md` on the owner's machine (D-60 dated line, 2026-11-27). Session handoffs live in the gitignored `docs/handoffs/`. |
| Budget gate | Before each wave after the first, the orchestrator asks the owner for live context %; if it is elevated, it writes a handoff (`handoff-global`) instead of dispatching. |

---

## 2. Context-minimization contract

- A subagent's prompt is its unit's work order: the dispatch header, the unit's rows copied from the source plan (Does, Files, Test scenarios, Verify), and the guardrail constant below. For a code unit, the dispatch header carries a **Spec** line (positive and negative cases, each to become a named test) for the test stage. The build stage's guardrail adds: "Do not edit the committed tests; if one looks wrong, stop and say so in open questions." Subagents never open this file or the source plan.
- The orchestrator authors each wave as one `Workflow` run (under 10 agents) that returns a compact digest. Agent tool output stays out of the main thread.
- Return contract, nothing else: **what changed · files touched · gate result (command + outcome) · open questions · any process left running.** Long logs go to a file in the worktree's ignored `*.log`; the return gives a one-line pointer.

Units that read external docs or feeds (U0.11, U0.12, U1.1, U3.1, U3.10, U5.1, P6) carry an allowed-URLs line in their header. The guardrail constant is added to the global `dispatch-brief` preamble, which stays in every prompt; where they conflict, the guardrail's `reads` limit wins for file access.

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
| **HQ: hosted Supabase project** `ujrvslhtxmigiztsiwdo` (one Free project, no branching) | Exclusive and serial. Every hosted action (link, `db push`, function deploy, secret, seed run, backfill, bucket config, rebuild) is an HQ step, run by the orchestrator one at a time, in PR merge order; destructive steps and the items named in the K-GO row need **K-GO**, non-destructive ones do not (D-70, 2026-12-02). Subagents never touch it. **Secrets rule:** the owner runs `npx supabase login`, `npx supabase link --project-ref ujrvslhtxmigiztsiwdo` and `npx supabase db push --remote` in his own terminal (or with `! <command>` in the session, so the password prompt is his). Agents never handle the database password and never run `supabase projects api-keys`, `secrets list` or any command that prints keys. Public values (project URL, anon/publishable key) come from the dashboard or the Supabase MCP `get_publishable_keys`. Anything that needs a secret is run by the owner, who pastes the read-back. |
| **Local Supabase stack** (Docker) | One per machine. The stack binds fixed host ports from `supabase/config.toml` (API 54321, DB 54322, Studio 54323 and others) and names containers by `project_id`; a second stack from another worktree would collide or attach to the first. Parallel stacks would need a distinct `project_id` and port block per worktree, which means uncommitted edits to a tracked file. Default: units needing the local stack (gate `G-DB`) run as a **pipeline**: sequential agents inside one Workflow run, one after another, with no merge between them (a merge happens outside a run). Each runs `npx supabase stop` before returning. When one unit must merge before another can start (a shared lock file, a dependency), they go in separate runs instead. Upgrade path is F-07. CI runners are isolated, so CI DB jobs never contend. |
| Root `package.json` and `package-lock.json` | Only one unit per wave may own them. A later PR that also changes the lock rebases on `main` and regenerates it with `npm install`; never hand-merge a lock. Across concurrent sessions the same rule holds: in OP-P only P0 changes the lock, and if a Phase 1 or 2 unit (U1.7, U1.8, U2.3, U2.14) has an open PR that changes it too, whichever merges second rebases and regenerates. U7.6 (new workspace) likewise against OP-6's lock owners (U6.1, U6.7, U6.6). |
| `packages/display` (OP-P) | Pure display helpers (pivot plan 6a): no I/O, no clock read (`today` is passed in), no runtime dependencies, never imported by `packages/matcher` (U0.14's purity check already fails any matcher import that is not `./name.ts`). P0 owns the manifest and `tsconfig.json`. One file per concern under `src/` and **no barrel file** (no `src/index.ts`): consumers import `packages/display/src/<name>.ts`. Owners: P1 `priority.ts` and `cvss.ts`, P2 `eol.ts`, P3b `condition.ts`, U3.6 `train.ts` if it puts `trainOf` there. A later unit that must change one of these files is its next single owner. |
| `packages/model-text` | Created by U7.6 (manifest, root lock, guards). U7.7, `apps/web` and `scripts/model-text/` only import it. Not built beside a wave that owns the root lock. |
| `supabase/functions/worker/**` writers | Serial, one open PR at a time: U2.1 → U2.12, then U3.5 and the later publish handlers. The `publish_*` job hold is a queue rule owned by U2.12 (`claim_jobs` `p_kinds`; the owner 2026-12-04, §5a item 1): no worker run claims a kind it has no handler for, and no worker schedule or invoke on hosted before U2.12's HQ step. |
| `scripts/ops-check.ts`, `supabase/functions/ops-status/**`, `ops.refresh_status()` | Serial owners, in order: U1.8 creates it; U2.1 adds the unmapped-age rule; U2.12 adds `held_jobs` and `oldest_held_at` (information, not an alert); U3.11 adds the end-of-life train warning (C-07); U7.4 adds the monitoring alerts (after U3.11, U3.5 and U2.1 merge; the owner 2026-12-04, §5a); U7.7 adds the model-text run check, after U7.4 has merged, and with it the `ops-check.yml` lines that check needs (`actions: read`, `vars.MODEL_TEXT`). One open PR on it at a time. Each owner redefines `ops.refresh_status()` in a new migration from the latest applied version. |
| `scripts/check-workflows.ts`, `.gitleaks.toml` | U0.8 and U0.2b created them. P5 now: rule 4 and the two environment allowlists, and a gitleaks `sk-ant-` rule only if the defaults miss it. U7.7 later (anything beyond P5). Every workflow that declares `supabase-prod` must be on P5's allowlist: U1.7's `backfill.yml` is named (keep that exact file name); U2.3's `catalog-seed.yml` *(prov.)* is not (F-19). |
| `scripts/check-catalog.ts` | U0.14 created it. P4 now (lifecycle-row lint; fixtures in `scripts/test/fixtures/catalog/`). U2.4 next, only if its new catalog fields need a lint change. U3.9 adds nothing to the lint (P4 did it) but its seed tests run it. |
| `scripts/package.json` | Same rule as the root lock (scripts workspace dependencies land in the root lock). One named owner per wave; Phase 0: U0.8 creates it, U0.5 adds deps and `test:db` after U0.8 merges. Phase 2 W2: U2.3 owns it; U2.2 and U2.12 add no dependencies. |
| **Phase 0 names** (copied into every Phase 0 dispatch; the owner creates the GitHub items with exactly these names) | Reviewed environment: `supabase-prod`. Secrets: `SUPABASE_SERVICE_ROLE_KEY` (only in that environment), no database connection-string secret (the `OPS_DB_URL` secret was cut 2026-11-26). Repository variables: `SUPABASE_URL`, `SUPABASE_ANON_KEY`. Local test env vars read by `test:db` and the CI DB job: `SUPABASE_LOCAL_URL`, `SUPABASE_LOCAL_SERVICE_KEY`. U0.8's SERVICE_ROLE rule matches only `secrets.*` references (and the environment key), not plain env var names, so a CI DB job may export the local demo key under the `SUPABASE_LOCAL_*` names; the DB_URL rule allows no secret name containing `DB_URL` at all. |
| `.github/workflows/ci.yml` | Owners (CI plan section 10, 2026-11-27): U0.2 (PR #12, merged), then U0.2b for the rest of Phase 0; Phase 1 none expected; OP-P none; Phase 2 U2.14 (the fixtures regression under Deno) then U2.13b; Phase 3 U3.4; Phase 4 named in the phase prompt (default U4.2), then U4.11 (its no-network step); U4.2 may take its `ci.yml` turn early, whenever no other `ci.yml` PR is open (the owner 2026-12-04, §5a), and the owners after it keep their order; Phase 6 U6.1, then U6.6 (Playwright step); Phase 7 U7.6 only if `check-no-model-in-verdict-path.ts` needs a step (it can run inside `npm test -w scripts` instead). U2.6's version check needs no `ci.yml` edit. New workflows go in new files. |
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
| **G-DISPLAY** | G-NODE scoped as the matcher's: `npm ci` if the lock changed · `npx biome check --write <touched files>` · `npm run lint` · `npm run typecheck` · `npm test -w packages/display` · `npm test -w scripts` (U0.14's purity check, which fails any import of `packages/display` from `packages/matcher`). Plus: `deno check --no-config packages/display/src/*.ts` (pinned Deno, as G-DENO; `--no-config` is needed because the root `deno.json` excludes `packages`, so without it Deno checks no file and still exits 0; found 2026-12-03), because U3.5's Edge Function and the CLI import these files by relative path, so every import under `src/` is a relative `./name.ts`; `packages/display/package.json` has no `dependencies` (P0's manifest test), no `src/index.ts`, and `src/` reads no file, network or clock (reviewer check) | DB | Same as G-NODE |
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
| K-GO | Go-ahead at run time for one outward-facing action, or for a destructive hosted action (D-70, 2026-12-02: non-destructive hosted actions need none) | Destructive HQ steps, release tags, the U3.1 hosted probe bucket and its deletion |
| K-SUPA | Runs `npx supabase login` and `npx supabase link --project-ref ujrvslhtxmigiztsiwdo` in his own terminal, and `npx supabase db push --remote` when an HQ step needs it (Supabase CLI 3 targets the local database without `--remote`) (password typed by him); re-authorises the Supabase MCP connection, which currently lacks access to the new org | All HQ steps |
| K-VARS | Project URL and anon key as GitHub repository variables `SUPABASE_URL`, `SUPABASE_ANON_KEY` (public values) | U0.6 hosted layer, U0.9 hosted check |
| K-ENV | GitHub environment `supabase-prod`, deployment branch `main` only (required reviewers are not available on private Pro; D-58, 2026-11-27); `SUPABASE_SERVICE_ROLE_KEY` stored only there | U0.5 hosted seed, U0.6 service-role row, U0.7 |
| K-OPS-PW | **Cut 2026-11-26** (no ops role, D-42 and D-58 dated lines). Was: set the ops role password and store `OPS_DB_URL` | none |
| K-AUTH | Turns off Auth signup on the hosted project (Dashboard, Authentication, sign-in providers: disable new user signups) before H1 | H1, U0.6 signup row (H4), U0.7 |
| K-NOTICE | U0.10 | Phase 0 exit |
| K-SECALERTS | Opens the SecAlerts trial and an OpenCVE account, and either runs the sample or shares results or access (after confirming the sample list is not his real gear, F-11) | U0.12 second half |
| K-VAULT | Creates the Edge Function shared secret in Vault and in function secrets (F-08) | U1.3 hosted step |
| K-BACKFILL | **Cut 2026-12-02 (D-70):** the orchestrator dispatches the backfill in `supabase-prod`. Was: the owner runs it himself | none |
| K-CATALOG | Consensus panel, not the owner (the owner 2026-12-05, §5a panel rule; the owner gets only the items that do not pass). Reviews catalog patterns (U2.4), one field at a time in U2.4's per-field PRs (the owner 2026-12-04, §5a): `version_pattern`, then `platforms`, then `own_filer_org_ids`, then aliases | U2.8 (`version_pattern` PR), U2.11 (`platforms` PR), U2.10 (`own_filer_org_ids` PR), U2.5 (all four) |
| K-LABELS | Reviews labelled-set labels (U2.13a, U7.1); can start now (the owner 2026-12-04) | Those units |
| K-CSV | Reviews the CSV spec (U4.1); can start now (the owner 2026-12-04) | U4.4 |
| K-PILOT | Recruits MSPs, runs sessions, answers Q-02 and the console question (U4.10) | Phase 4 exit, Phase 5; the first session unblocks OP-4 W7 to W9, and, with Phase 4's code units (U4.1 to U4.9, U4.11, U4.13 and U4.18; not U4.12, U4.14 or U4.16, D-66) merged, OP-6 and U5.2 onward (the owner 2026-12-04, §5a). The owner's own-gear session is the first session, held on the first tagged release binary from U4.9 (K-GO tag) after U4.9, U4.11, U4.13 and U4.18 have all merged; it counts as run only when its write-up, checked against the owner's own patch record, is merged in `docs/pilot/` (amended 2026-12-04, §5a item 9) |
| K-CONSOLE | Real console account with at least two client accounts (U5.5) | Phase 5 exit |
| K-Q01 | Project name. **Done 2026-12-04:** "Edge Watchlist", domain `edgewatchlist.com` (Q-01) | Phase 6 |
| K-NETLIFY | Netlify site and its settings (F-09) | U6.1 deploy |
| K-TESTER | Finds a first-time tester (U6.5) | Phase 6 exit |
| K-EOL | Consensus panel, not the owner (the owner 2026-12-05, §5a panel rule): opens every `source_url` in U3.10's rows and confirms the date on the vendor's page; rows not passed by the panel or the owner merge only as product-level `unknown` | U3.10 merge (never U3.11 or U4.13) |
| K-VECTORS | Consensus panel, not the owner (the owner 2026-12-05, §5a panel rule; labellers work apart from whoever builds P3b, before any condition code). Fills the "expected line" cells of P3a's sheet for 20 real vectors (at least 3 ADP-only, 3 v4.0) | P3b's test stage (labels before code), and so U4.14 and U6.9 |
| K-MODELKEY | Creates the prepaid model API key (USD 5, no auto-reload) as environment secret `MODEL_API_KEY` in a new `model-text` environment (deployment branch `main` only) | U7.7's first real model call only; U7.7 is built against a fake model API |
| K-MODELREAD | Reads 20 dry-run outputs beside their records (U7.8), and the real-model injection run; only the owner sets `MODEL_TEXT=on` | `MODEL_TEXT=on` |
| K-REBUILD | Approves the timed rebuild (U7.2) | U7.2 |
| K-LAUNCH | Reviews launch notes (U7.5) | Launch |

**Background gates (real-world waits; they block only their named consumers):**

| Gate | Started by | Duration | Blocks only |
|---|---|---|---|
| BG-SCHED | after U1.4 deploy | under an hour | Phase 1 exit |
| BG-FULLFILL | K-BACKFILL, full window since 2024-01-01 | hours to days | Phase 1 exit |
| BG-LAG | U3.7 merged and the publish schedules enabled in that HQ step; the first catch-up drain of held jobs is left out (U3.8's script reads the history; the owner 2026-12-04, amended the same day) | 7 days | Phase 3 exit |
| BG-PILOT | U4.10 | weeks | Phase 4 exit; the console answer (G-CONSOLE-ANSWER) unblocks U5.1 earlier |
| BG-TESTER | U6.5 | days | Phase 6 exit |

A background gate may hold its phase's exit checkbox open while the next phase's code units start (the owner, 2026-11-25); it blocks only its named consumers, and it must close before the later phase's exit. KEV cadence and the pg_cron pausing test are no longer background gates: cadence is read from history in U0.11, and the pausing test is cut (D-44).

---

## 5. Session map

| Orchestrator phase | Units | Waves (agents per wave) | Isolation |
|---|---|---|---|
| OP-0 Repository | U0.1 to U0.14, plus U0.2b | W0 (3), W1 (3), W1b (1), W2 (2), W3 (U0.2b, U0.14) + U0.13 (the owner) + HQ lane | §6 |
| OP-P Site pivot early slices | P0 to P6 (pivot plan 6a) | W1 (5: P0 first, P3a, P4, P5, P6), W2 (2: P1, P2), W3 (1: P3b, after K-VECTORS) | `packages/display`, two `scripts/` checks, `docs/research` and `docs/pilot` files; concurrent with OP-0 and OP-1 (§6a) |
| OP-1 Ingest | U1.1 to U1.8 | W1 (2), W2 (2), W3 (1), W4 (3) | functions, scripts, one migration per wave |
| OP-2 Catalog and matcher | U2.1 to U2.15 | W1 (1), W2 (5), W3 (3), W4 (2), W5 (1), W6 (1), W7 (1: U2.13b); U2.13a beside from now (§5a) | platform lane parallel to a serial matcher lane (which also runs U3.3; §5a) |
| OP-3 Publish | U3.1 to U3.11 (U3.9 to U3.11 site pivot) | W1 (2), W2 (3), W3 (2, G-DB pipeline), W4 (4: U3.7, U3.8, U3.10, U3.11) + K-EOL | bucket, schemas, publish jobs, catalog files |
| OP-4 CLI and pilot | U4.1 to U4.14, U4.16, U4.18 (U4.12 to U4.18 site pivot) | W1 (2), C2 (3: U4.4a, U4.9a, U4.11a in Lane C2), W2 (1), W3 (2), W4 (2, U4.18 then U4.5), W5 (2), W6 (3) + BG-PILOT; after the first pilot session W7 (U4.14), W8 (U4.12), W9 (U4.16), none gating OP-5, OP-6 or the Phase 4 exit | `packages/cli` per command file |
| OP-5 Connector | U5.1 to U5.5 | W1 to W4 (1 each) + K-CONSOLE | `packages/cli` connector files only; concurrent with OP-6 |
| OP-6 Browser and coverage | U6.1 to U6.11 (U6.7 to U6.11 site pivot; U6.8 unused) | W1 (2), W2 (2), W3 (1), W4 (1), W5 (2), W6 (1), W7 (1) + K-TESTER | `apps/web/**`, plus U6.11's publish code in `supabase/functions/worker/**` and `schemas/v1/texts.schema.json` (W1); concurrent with OP-5, which touches neither |
| OP-7 Hardening and launch | U7.1 to U7.8 (U7.6 to U7.8 site pivot, optional) | W0 (1, early, after U3.11, U3.5 and U2.1 merge), WM (U7.6, then U7.7, then U7.8 the owner; early, once U6.9 has merged, beside OP-5 and OP-6), W1 (3), W2 (1) | U7.2 holds HQ exclusively |

About 48 agent waves across 9 orchestrator phases, plus OP-0's hosted (HQ) lane. The widest wave is OP-P W1 at 5 agents, run in its own session beside OP-0 and OP-1. If the owner wants less parallelism, run every wave at width 1; nothing else changes.

### 5a. Early starts and lane layout (the owner, 2026-12-04)

The owner approved these changes on 2026-12-04 from two reviews of the critical path (amended 2026-12-04 after doc review: items 1, 2, 4, 5, 8, 9, 11 and 12, the closing note and the lane table). Where this note and an older line in this plan or the execution plan disagree, this note wins. **None of them relaxes a quality rule:** every unit is still one PR, tests first (Red then Green), with a full independent review and every must-fix and should-fix closed before merge.

1. **U2.1 starts when U1.8 (#52) merges**, not at the Phase 1 exit. The `publish_*` hold is a queue rule, not a U2.1 rule (amended 2026-12-04, the owner): U1.4 (merged; the `ingest-cves` schedule is enabled), the backfill and U1.6 already enqueue `publish_vendor` and `publish_signals`, and the worker fails any kind with no handler. Before U3.5, no worker run may claim a kind it has no handler for. Owner: U2.12. No worker schedule or invoke on hosted before U2.12's HQ step; U2.12 registers the worker schedule. U2.1 and U2.3 only enqueue. U3.5 registers the publish handlers; because draining writes public files, U3.7's HQ step deploys them, drains the held jobs and reads back `failed_jobs = 0` and held = 0 (item 12). Between U3.5's merge and U3.7's HQ step, HQ deploys no worker from `main`; this includes item 2's redeploy and U3.11's deploy. If item 2's `NORMALIZER_VERSION` redeploy falls in that gap, HQ deploys the worker from the last commit before U3.5's merge.
2. **U2.12 starts as soon as U2.1 merges** (serial on `supabase/functions/worker/**`), no longer at the Phase 1 exit. The G-DB pipeline order becomes U2.12 → U2.3 → U2.2. After any merge that changes `NORMALIZER_VERSION`, HQ redeploys `worker` and `ingest-cves` from `main` and reads back the deployed version before re-normalisation for it is queued; U2.12 has a test that a job run by a worker whose `NORMALIZER_VERSION` differs from the queued one fails and never stamps.
3. **U3.3 runs in the matcher lane after U2.9**, before U2.8. It must not change what the matcher returns on the 402 records.
4. **U2.13 splits.** U2.13a: the labelled set (K-LABELS), now, under `docs/labels/` with a format test written first; the labeller is not the matcher-lane implementer and never runs or reads matcher output (independence rules in U2.13a's dispatch, §8). U2.13b: the runner, the D-63 gate and the `ci.yml` step, after U2.11.
5. **U3.1 is partly done now:** a docs pass (Supabase Storage CORS and `cacheControl` docs, dated) in Lane C, with no stack. Any local probe runs in Lane B's stack slot and proves only origin headers. The D-50 **verify** markers stay until the hosted probe has run. The hosted probe bucket needs K-GO and runs as an HQ step in Lane B's order; deleting it is also K-GO, with a read-back. The egress measurement waits for BG-FULLFILL.
6. **U4.1 and K-CSV start now.**
7. **U7.4's deps become U3.11, U3.5 and U2.1** (was Phase 3 exit).
8. **Phase 6 code units, and Phase 5 from U5.2 on, start once Phase 4's code units have merged and the first pilot session has run.** Phase 4's code units = U4.1 to U4.9, U4.11, U4.13 and U4.18 (not U4.12, U4.14 or U4.16; D-66). The Phase 4 exit still closes before the Phase 5 and Phase 6 exits (D-46 order unchanged). U6.1 still needs K-Q01.
9. **The owner's own-gear session is the first pilot session** (amended 2026-12-04, the owner). It is held on the first tagged release binary from U4.9 (K-GO tag), after U4.9, U4.11, U4.13 and U4.18 have all merged. It counts as run only when its write-up is merged in `docs/pilot/` and lists each device's verdict checked against the owner's own record of what is patched (the oracle). If a device the owner knows is affected shows as `not_listed` or `not_affected`, that is a must-fix and blocks item 8 and W7 to W9 until the fix merges. It does not count toward the Phase 4 exit's 3 MSP sessions or the pilot MSP's Windows first-run check. It releases OP-4 W7 to W9 and item 8; W7 to W9 specs are re-read against the first MSP session's write-up before U4.16's agent doc ships.
10. **U2.4 splits by field into PRs:** `version_pattern` (unblocks U2.8), then `platforms` (U2.11), then `own_filer_org_ids` (U2.10), then aliases after U2.2. U2.5 waits for all four.
11. **U4.2 starts now, Deno-only** (no npm workspace, out of the root lock). The `ci.yml` owner chain (§3) lets U4.2 take its turn whenever no other `ci.yml` PR is open; U4.2 merges only with its own `ci.yml` Deno step in the same PR.
12. **BG-LAG starts when U3.7 has merged** and the publish schedules are enabled in that HQ step (amended 2026-12-04, the owner). Public publishing is not enabled before U3.7 merges. The first catch-up drain of held jobs is left out of the 7 days. U3.8's script reads the history later.

Units not named above keep their phase dependency. U3.4 and U3.6 wait for the Phase 2 exit (U2.11 and U2.13b merged). U4.3, U4.4b and U4.8 wait for U3.4 merged (U4.4b through U4.3). U3.2 waits for U3.1's hosted results.

**Lane layout for three concurrent sessions.** Rules held: one matcher unit in flight; one local Supabase stack (G-DB units pipeline); HQ serial; `scripts/ops-check.ts` order U1.8 → U2.1 → U2.12 → U3.11 → U7.4; one `ci.yml` owner at a time; one root lock owner; migration numbers assigned at merge.

| Lane | Units, in order | Holds |
|---|---|---|
| A Matcher | U2.7b → U2.9 (with U2.14 finding 2, §8) → U3.3 → U2.8 → U2.11 → U2.10 (each as its U2.4 field PR lands) → U2.13b | matcher `src/`; no stack, no HQ |
| B Platform | U1.8 (#52) merged → U2.1 → U2.12 → U2.3 → U2.2 (G-DB pipeline); beside it on HQ: U1.6 (renames its migration 0008 to the next free number when it merges origin/main; 0009 is on main), U1.7's backfill (BG-FULLFILL); any U3.1 local probe in the stack slot; the U3.1 hosted probe bucket (K-GO) as an HQ step | the only local stack and the HQ sequence |
| C Early start | U4.1 (K-CSV) → U2.13a (K-LABELS, no `ci.yml` step) → U3.1 docs part (no stack; probes go to Lane B) → U4.2 (Deno-only, with its own `ci.yml` step) | no stack, no matcher `src/`, no root lock; `ci.yml` only for U4.2 when free |
| C2 Phase 4 early parts (the owner 2026-12-05) | U4.4a, U4.9a, U4.11a, and P3b (its W3 condition "K-VECTORS done" is met once the panel passes the labels) | no stack, no hosted access, no matcher `src/`, no root lock; any `ci.yml` change follows the one-owner rule (§3) |

Lane C touches no file owned by A or B, except U4.2's own `ci.yml` step, taken when no other `ci.yml` PR is open. U2.13a's files are `docs/labels/**` and its format test in `scripts/test/`; it adds no `src/` change and no pinned-count change, so it is not a matcher-lane unit. A lane's order is a start order. A unit waiting on a the owner gate (for example U2.13a on K-LABELS) does not hold up the next unit in its lane once their files and resources are disjoint.

**Phase 4 splits (the owner 2026-12-05).** U4.4, U4.9 and U4.11 each split in two, so their first part can start on the U4.2 scaffold in Lane C2. Same quality rules: one PR per unit, tests first, a fresh reviewer, every must-fix and should-fix fixed. U4.4a: CSV parsing and row validation per the U4.1 spec (K-CSV accepted); a row that fails is `unverified`, never dropped. U4.4b: resolution against the synced catalog. U4.9a: the release pipeline on the U4.2 scaffold, proven by a dry run without a tag (the `release-tags` ruleset blocks tags until U4.9 defines who creates them). U4.9b: the rest of U4.9. U4.11a: the privacy test harness. U4.11b: the per-command cases. Deps are in §10. Wherever this plan or the execution plan names "Phase 4's code units (U4.1 to U4.9, U4.11, …)" or depends on U4.4, U4.9 or U4.11, both parts of a split count.

**Critical-path prep (no unit, no code; each turns a later the owner wait into one sitting):**

| ID | What | Who | When |
|---|---|---|---|
| CP-1 | Pilot recruitment note and intake form (vendors, trains, consoles, OS; asks for no inventory) | agent drafts now; the owner sends | only once a complete build meets the v1 goals and requirements (the owner, 2026-12-05: no outreach before then). Until then CP-2 has no answer, so the console order stays at the D-39 default |
| CP-2 | Console answer (G-CONSOLE-ANSWER) taken from the intake form, so U5.1 can run early | The owner, dated line | when MSPs are recruited |
| CP-3 | Q-01 done 2026-12-04 (Edge Watchlist, `edgewatchlist.com`); K-NETLIFY: site and DNS for that domain | The owner | now |
| CP-4 | First `ingest-cves` invoke and schedule enable (BG-SCHED) | HQ | Done 2026-12-04 (e642c6f; BG-SCHED started) |
| CP-5 | Backfill dispatch the moment U1.7 (#54) merges: count-oracle window, then the full window | HQ | at #54 merge |
| CP-6 | K-CATALOG review sheet per field, with sources, nothing pre-ticked | agent drafts, consensus panel reviews (the owner 2026-12-05) | now (aliases after CP-5) |
| CP-7 | K-VECTORS labels; not pre-filled | consensus panel (the owner 2026-12-05) | now |
| CP-8 | K-EOL source packet under `docs/research/` (no catalog rows, no `as_of`) | agent drafts | now |
| CP-9 | K-TESTER found and booked before OP-6 W7 | The owner | Phase 4 or 5 |
| CP-10 | K-REBUILD window agreed; launch-notes skeleton drafted | The owner and agent | Phase 6 |
| CP-11 | U0.13 GitHub settings (ruleset requires `CI OK`), F-19 and F-28 owner decisions | The owner; U0.13 applied by agent via `gh api` (the owner 2026-12-05), except step 7 | now |

**The owner's 2026-12-05 decisions (DECISIONS, 2026-12-05 dated line).**

- **Panel rule for K-CATALOG, K-VECTORS and K-EOL.** A consensus panel decides these gates in place of the owner's own review. Three independent reviewers with different perspectives work blind; each must cite a primary source (quoted text, record id or test output). A fresh verifier re-checks the unanimous items (re-runs tests, re-fetches quotes). An item passes only if all three agree and the verifier confirms. Any split, unsourced or unverified item goes to the owner as a short list. The panel record goes in `docs/reviews/`. Limits that still hold: K-CATALOG's full-corpus re-test after the backfill (CP-5) still runs before any pattern lands in `catalog/` (catalog packet decision 3); K-EOL rows not passed by the panel or the owner merge only as product-level `unknown`; the K-VECTORS labels stay the oracle for P3b, because the labellers worked in a separate context from whoever builds P3b, before any condition code.
- **K-GO given for U3.1's hosted probe:** create a probe bucket on the hosted project, run the CORS and `cacheControl` probes, delete the bucket, and read back that it is gone. Lane B runs it as an HQ step.
- **U0.13 is applied by an agent via `gh api`:** steps 1 to 6 and step 8's checks of CI plan §5 U0.13. Step 7 (the agents' fine-grained token) stays the owner's. Once U0.13's `main` ruleset is active, direct pushes to `main` are refused: docs commits go through a ready PR that the owner merges (D-60 and its 2026-12-05 dated line: auto-merge off; CI plan §4), and the checklist moves to `docs/progress.md` (EX checklist note, D-60).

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
> Dispatch: none · gate K-GO, then `gh api` read-backs recorded with a docs PR · deps U0.2b merged (`ci-ok` must exist before the ruleset requires it). Applied by agent via gh api (the owner 2026-12-05), except step 7.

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

## 6a. Site pivot early slices (OP-P)

The owner, 2026-12-02 (pivot plan 6a): early slices of pivot units start now, ahead of their phase, in their own session beside OP-0 and OP-1. Each slice is one code unit as in §1 (test stage, build stage, one PR) except the docs-only P3a and P6. The rest of each parent unit keeps its phase; its header in §9, §10 or §13 covers only what remains. Numbered 6a so §7 to §15, which other docs cite, keep their numbers.

### Why it does not collide with OP-0 and OP-1 (checked 2026-12-02)

| Resource | Owner in OP-0 to OP-2 | OP-P rule |
|---|---|---|
| Root `package-lock.json` | U1.7, U1.8 (via `scripts/package.json`), U2.3, U2.14 | P0 is OP-P's only lock owner; P0 does not edit the root `package.json` (its `packages/*` glob already covers `packages/display`). Lock clash: §3 rule (the second PR to merge rebases and regenerates) |
| `scripts/check-catalog.ts` | none (U0.14 created it; U2.4 may extend it later) | P4 |
| `scripts/check-workflows.ts`, `.gitleaks.toml` | none; but U1.7 adds `backfill.yml` and U2.3 a `catalog-seed.yml` *(prov.)* in `supabase-prod` | P5. Its allowlist names `backfill.yml`; U2.3's file would fail it (F-19) |
| `scripts/package.json` | U1.7, U1.8, U2.3 | P4 and P5 add no dependency (`yaml` is already there); if one needs one, it stops and says so |
| `ci.yml`, `scripts/classify-changes.ts`, `scripts/check-tests-first.ts`, `biome.json`, `tsconfig.base.json` | U2.14, U2.13b (`ci.yml` only) | No OP-P edit needed. The `node` job runs lint, typecheck and test with `--workspaces --if-present`, so `packages/display` is covered once P0 adds `test` and `typecheck` scripts. `packages/**` is code-class (full CI, tests-first in scope); `docs/research/**` and `docs/pilot/**` (P3a, P6) are docs-class, so code jobs and tests-first skip, which is right for data and a script CI does not run. Biome lints `packages/display` (it skips only fixtures, `docs/research`, JSON and Markdown). P0's `tsconfig.json` extends `tsconfig.base.json` like the matcher's |
| Matcher lane, local stack, HQ | OP-0, OP-1, OP-2 | No slice touches `packages/matcher`, the local Supabase stack or the hosted project |
| `docs/research/scripts/` | none | P3a and P6 add different files |

**Tests-first note:** every test added in the tests commit must fail there on an assertion or on `not implemented`; a load error is inconclusive and a pass is "passed before implementation" (`check-tests-first.ts`). So: (1) P1, P2 and P3b's test stage commits a stub module that exports the planned signature and throws `new Error("not implemented")`. (2) P0's manifest test builds its path from `new URL("../package.json", import.meta.url)`, since tests-first runs from the repo root, and checks the file with `existsSync` and `assert` before reading it. (3) Spec cases that already hold before the build (no barrel, no clock read, no priority input, the real vendor files or workflows still pass, seed tests still pass) are not new tests in the tests commit: existing tests, the gate or the reviewer cover them, or the orchestrator adds them after the build in a `test: fix` commit. (4) A negative lint or workflow test asserts the new rule's message or rule number, not just any violation.

### Waves

| Wave | Starts when | Slices (agents) | Merge order |
|---|---|---|---|
| W1 | now | P0, P3a, P4, P5, P6 (optional) | P0 first (tiny; holds the lock); the rest any order |
| W2 | P0 merged | P1, P2 | any (disjoint files in `packages/display/src` and `test`, no barrel) |
| W3 | P0 merged and K-VECTORS done | P3b | alone |

Disjoint `owns` checked: P4 writes `scripts/check-catalog.ts`, its test and new files in `scripts/test/fixtures/catalog/`; P5 writes `scripts/check-workflows.ts`, its test, new flat `scripts/test/fixtures/*.yml` and new fixture repos under `scripts/test/fixtures/repos/`, the layouts the existing workflow tests use; P3a and P6 write different files. No wave change was needed.

### Slices

**P0** `packages/display` scaffold
> Dispatch: sonnet · low · owns `packages/display/package.json`, `packages/display/tsconfig.json`, `packages/display/test/manifest.test.ts`, root `package-lock.json` · reads `packages/matcher/package.json` and `packages/matcher/tsconfig.json` (the pattern to mirror), pivot plan 6a "Shared home" and P0 · gate G-DISPLAY · deps none · why sonnet: a manifest copied from a settled pattern.
> Spec: (+) `npm test -w packages/display` runs the manifest test and the root `npm run typecheck` includes the workspace; (+) name `@edge-watchlist/display`, `"license": "Apache-2.0"`, scripts `test` and `typecheck` as in the matcher; (-) the manifest test fails if `dependencies` exists or is not empty; no `packages/display/src/index.ts` (G-DISPLAY check, not a new test; tests-first note 3).
> Oracle: CI green; the reviewer confirms the lock diff adds only the workspace entry.

**P1** Priority table (parent U4.18)
> Dispatch: opus · high · owns `packages/display/src/priority.ts`, `packages/display/src/cvss.ts`, `packages/display/test/priority.test.ts`, `packages/display/test/priority-corpus.test.ts`, `packages/display/test/corpus-adapter.ts` · reads `docs/ARCHITECTURE.md` section 6 (adopted table, CVSS order, tie-break, 2026-11-24 floor), pivot plan U4.18 Change and Exp., `docs/research/2026-12-02-priority-table-recheck.md`, `docs/research/data/priority-corpus-2026-12-02/` (README and layout), `docs/research/scripts/priority_table_recheck.mjs` (the CVSS pick, lines 18 to 36 and 66 to 69), `packages/matcher/test/fixtures.test.ts` (fixture-test pattern) · gate G-DISPLAY · deps P0 · why opus: it is the oracle for the adopted D-34 table; a wrong row ranks real items too low (pivot risk 9).
> Spec: exports `priority(item, device, signals, opts?: { row4Cvss?: number })` over an internal input type, `ROW4_CVSS_DEFAULT = 7.0` (an ES module import cannot reassign a constant, so the oracle passes `opts`), and `comparePriority(a, b)` for the order within a level (KEV due date earliest first, then device criticality; ARCHITECTURE 6 "Sort"); `cvss.ts` exports the per-container pick (first of v3.1, v3.0, v4.0, v2.0) and the cross-container choice (higher score, CNA on a tie). (+) one fixture per row matches it and no row above; (+) a record with no SSVC shows "not assessed" and takes the higher of the new and 2026-11-24 tables (CVSS 8.8, AV:N, PR:L, EPSS 0.001: `schedule`); (+) an untagged device ranks as internet-facing with `internet_facing_assumed`; one tagged "no" never reaches rows 2 and 3; (+) the "urgent" badge on row 1 only with internet-facing, Automatable = yes or Technical Impact = total, never as a level; (-) row 1, not internet-facing, Automatable no, partial impact: no badge; (+) KEV items sort by due date, ransomware flag shown; (+) CNA and ADP differ: the more severe score and its vector; equal: CNA; (+) one container with v3.1 and v4.0 uses v3.1; (-) a v2.0-only AV:N record never meets row 4's no-login clause; (-) signals unavailable, stale or failing their hash: "unknown (signals unavailable)", never a lower level; (-) an `unverified` item gives `check` with the would-be level in `priority_reasons`. `src/` reads no file; only the corpus test does. The golden verdict comparison stays with U4.18 (§10).
> Oracle: the corpus test, one `priority` call per record through the adapter: at threshold 9.0, 53 / 115 / 234 (act / schedule / track) internet-facing and 8 / 160 / 234 not; at 7.0 exactly the 21 recheck IDs move from `track` to `schedule`, nothing else. Counts come from the two research files, not from this pass.

**P2** End-of-life display (parent U3.11)
> Dispatch: sonnet · medium · owns `packages/display/src/eol.ts`, `packages/display/test/eol.test.ts` · reads pivot plan U3.11 "Stale rule" and U3.9 "Change" and "Product-level unknown row" · gate G-DISPLAY · deps P0 · why sonnet: a pure function from a settled rule.
> Spec: `eolDisplay(row, today)` returns `{ status, stale }`. (+) `end_of_life` row with `as_of` 24 months old: `end_of_life`, stale; (+) `supported` row whose `eol_date` is on or before `today`: `end_of_life`; (+) fresh `supported` row: `supported`, not stale; (+) `supported` row with `as_of` over 12 months old reads as `unknown`, stale; (-) missing row: `unknown`; (-) unrecognised status (`future_value`): `unknown`; (-) product-level `"*"` unknown row: `unknown`; (-) `as_of` exactly 12 months old is not stale; (-) `src/eol.ts` reads no clock.
> Oracle: the test stage writes the Exp. table from the pivot plan before code; a separate reviewer checks each case against U3.11's wording.

**P3a** CVSS vector fixture and label sheet (parent U4.14)
> Dispatch: sonnet · medium · owns `docs/research/data/cvss-vectors-2026-12-02.json`, `docs/research/scripts/extract-cvss-vectors.mjs` *(prov.)*, `docs/pilot/2026-12-02-cvss-vector-labels.md` · reads `docs/research/data/priority-corpus-2026-12-02/` (read-only), pivot plan 6a P3a (D-69's fixed vocabulary) · gate G-DOCS, plus a second run of the script gives a byte-identical fixture · deps none · why sonnet: an extraction script and a sheet.
> Spec: (+) the fixture holds every CVSS metric in the corpus as `{ cve_id, container, version, vector }`, sorted, one owner for later checks (F-04); (+) the sheet lists 20 real vectors, at least 3 ADP-only and 3 v4.0, each with CVE ID, container and an empty "expected line" cell, plus the fixed vocabulary; (-) no "expected line" cell is filled by the agent; (-) the corpus files are unchanged.
> Oracle: the reviewer re-runs the script and compares; the panel's labels (K-VECTORS, consensus panel, the owner 2026-12-05) are the oracle for P3b.

**P3b** Condition mapping (parent U4.14)
> Dispatch: sonnet · medium · owns `packages/display/src/condition.ts`, `packages/display/test/condition.test.ts` · reads the panel's filled sheet `docs/pilot/2026-12-02-cvss-vector-labels.md`, `docs/research/data/cvss-vectors-2026-12-02.json`, pivot plan U4.14 Change (mapping, D-69 wording, sources-differ rule) · gate G-DISPLAY · deps P0, P3a, K-VECTORS (the test stage does not start before it) · why sonnet: a lookup with D-69's fixed wording; the panel's labels are the oracle (the owner 2026-12-05).
> Spec: (+) each of the owner's 20 labels is reproduced exactly (one named test each); (+) each AV and PR value prints its mapped text, UI:R adds "needs a user action"; a v4.0 vector parses; (+) ADP-only gives the ADP line prefixed with its source; (+) CNA PR:H with ADP PR:N prints "no login" and "(sources differ)"; (-) a v2.0 vector prints no login text; (-) a missing or unparseable vector gives "CVSS vector not available"; (-) over every vector in P3a's fixture, no output holds "needs login" without "any" or "admin", "not remotely exploitable" or a feature-enabled claim; (-) the function takes no priority or verdict input.
> Oracle: the owner's labels, written before the code.

**P4** Catalog lint for lifecycle rows (parent U3.9)
> Dispatch: sonnet · medium · owns `scripts/check-catalog.ts`, `scripts/test/check-catalog.test.ts`, new files in `scripts/test/fixtures/catalog/` · reads pivot plan U3.9 Change and Exp. (lint cases), `catalog/vendors/*.json` (read-only), `scripts/seed-catalog.ts` and its test (it runs the lint) · gate G-NODE · deps none · why sonnet: shape rules from a settled spec with named fixtures.
> Spec: (+) a row with all fields passes; (+) a product-level unknown row with `source_url: null` passes; (+) the 7 real vendor files pass with no rows added; (-) a train row with no `source_url` (other than the unknown row) or any row with no `as_of` fails, naming the file; (-) a `source_url`, `upgrade_url` or `hardware_eol_url` that is not `https`, or whose host is not in the vendor's `hosts[]`, fails; (-) a `"*"` row beside other rows, or with a status other than `unknown`, fails; (-) an `as_of` in the future or a train listed twice fails; (-) `supported` with an `eol_date` on or before its own `as_of` fails, while a row past its `eol_date` only because time passed passes; (+) the seed tests still pass.
> Oracle: the 7 real vendor files, unchanged, still pass.

**P5** Workflow rule 4 and environment allowlists (parent U7.7)
> Dispatch: opus · high · owns `scripts/check-workflows.ts`, `scripts/test/check-workflows.test.ts` (new tests only; existing tests and fixtures unchanged), new flat fixtures `scripts/test/fixtures/{fail,pass}-model-*.yml`, new fixture repos `scripts/test/fixtures/repos/{fail,pass}-prod-env-*/` and `{fail,pass}-model-text-*/`, `.gitleaks.toml` (only if needed) · reads pivot plan U7.7 "Key separation" and its `check-workflows` Exp. line, DECISIONS D-58 and D-70 (2026-12-02 lines), `.github/workflows/*.yml` · gate G-NODE + G-WF · deps none · why opus: security policy that keeps the model key and the service role key apart.
> Design: rule 4 is the model-key secret rules, name-independent, applied by `checkFile` to every file (flat fixtures). Rule 5 is the two environment allowlists and the `model-text.yml` trigger limit; it keys on the repo-relative workflow path, so it runs only when `checkFile` gets a repo root (`checkRepo`), and is tested with fixture repos. Existing flat fixtures that declare `supabase-prod` (`pass-env-*`, `pass-clean-realistic`, `pass-case-insensitive`, three `fail-*`) go through `checkFile` with no repo root, so they and the `every rule ===` assertions stay as they are.
> Spec: each fails: (-) `secrets.MODEL_API_KEY` in a job without environment `model-text`; (-) a `model-text` job referencing any other secret; (-) the model key in a `supabase-prod` job; (-) `CLAUDE_CODE_OAUTH_TOKEN`, or any other secret whose name holds `ANTHROPIC`, `CLAUDE` or `MODEL_API`, anywhere; (-) `environment: model-text` on any workflow or job but `model-text.yml` job `generate`; (-) `environment: supabase-prod` outside `seed.yml`, `anon-check.yml`, `backfill.yml` and `model-text.yml` job `publish`, in both the string and the `{ name: }` forms; (-) `model-text.yml` with any `on:` key other than `schedule` or `workflow_dispatch` (D-58, 2026-12-02). Each negative test asserts its rule number. (+) a fixture repo whose `.github/workflows/model-text.yml` has `generate` (model key only) and `publish` (`supabase-prod`, no model key) passes; (+) the repo's current workflows pass (existing `checkRepo` run; tests-first note 3). D-58's 2026-11-27 trigger clause for the other `supabase-prod` workflows is not built here (F-28). The PR records whether gitleaks' default rules catch an `sk-ant-` key (tested on a scratch file outside the repo, never committed) and adds a rule only if not.
> Oracle: failing fixtures committed first; an adversarial reviewer, given the diff, is told to get a model key into a non-`model-text` job (case, mapping form, workflow-level `env`, reusable-workflow `secrets:`, `toJSON(secrets)`).

**P6** Texts file size measurement (parent U6.11; optional, lowest priority)
> Dispatch: sonnet · low · owns `docs/research/<run date>-texts-file-size.md`, `docs/research/scripts/measure-texts-size.mjs` *(prov.)* · reads pivot plan U6.11 Change (the fields), `catalog/vendors/*.json` (read-only; a record counts for a vendor when a CNA `affected[].vendor` matches its `vendor_strings`, case-insensitive) · urls: the public cvelistV5 repository, supabase.com/docs (Free plan egress) · gate G-DOCS · deps none · why sonnet: a dated measurement.
> Spec: (+) the note states the download date and cvelistV5 commit, records per catalog vendor since 2024-01-01, the texts file size raw and gzipped, and its share of Free egress per visit; (-) every figure has a date and source; (-) the frozen corpus is not the sample (402 IDs only).
> Oracle: a second run by a different agent, or a hand check of 5 records' field sizes.

### OP-P exit

Each slice merged with an independent review clean and `ci-ok` green (P3a and P6 are docs-class, so `ci-ok` passes with code jobs skipped), and its checklist line ticked. P3b may stay open on K-VECTORS; it must merge before U4.14 and U6.9 start. Parent units' later headers assume the merged slices.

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

Two lanes (re-ordered by the owner 2026-12-04, §5a). **Platform lane:** U2.1 (at U1.8 merge) → U2.12 → U2.3 → U2.2 → U2.4 (K-CATALOG, per-field PRs; only the aliases PR waits for U2.2) → U2.5. **Matcher lane (serial, §3):** U2.6 → U2.15 → U2.7 → U2.9 → U3.3 → U2.8 → U2.11 → U2.10 → U2.13b (the U2.4 field PR order). U2.8, U2.11 and U2.10 each also wait for their own U2.4 field PR (`version_pattern`, `platforms`, `own_filer_org_ids`). U2.13a (labels) runs from now beside both lanes; it is not a matcher-lane unit. U2.15 goes first so every later matcher PR shows its changed golden rows. U2.14 adds test files only and runs beside the lane in W3; it rebases after each matcher merge, and a property a later matcher unit breaks is that unit's defect.

| Wave | Units |
|---|---|
| W1 | U2.1 (at U1.8 merge; U2.6 merged as #45/#51) |
| W2 | U2.12 → U2.3 → U2.2 as a G-DB pipeline (one run, one local stack; U2.12 is serial after U2.1 on `supabase/functions/worker/**`; U2.3 owns `scripts/package.json`), U2.15 → U2.7 in parallel (matcher lane, no stack) |
| W3 | U2.4 (long, the owner review; per-field PRs `version_pattern` → `platforms` → `own_filer_org_ids` → aliases after U2.2), U2.9 then U3.3 (matcher lane), U2.14 (root lock owner: matcher devDependency) |
| W4 | U2.5, U2.8 |
| W5 | U2.11 |
| W6 | U2.10 |
| W7 | U2.13b (U2.13a runs from now, beside every wave) |

**Early matcher slices (2026-12-03, the owner; panel of three reviewed the split, one must-fix settled below).** Three matcher units run now, beside OP-1, because they do not change what the matcher returns. Where this note and the rows below disagree, this note wins.

- **U2.6 is split.** **U2.6a** (now): `packages/matcher/src/version.ts` exporting `NORMALIZER_VERSION` and `RULES_FORMAT`, `test/normalizer-version.test.ts` and the checked-in hash file. Gate G-MATCHER only; deps none. **U2.6b** (after Phase 1, W1 with U2.1; U2.1 merges first): the `normalizer_version` write in ingest. It replaces the provisional local constant in `supabase/functions/ingest-cves/parse.ts` (U1.4) with the matcher import. Gate G-DENO. *Superseded 2026-12-03 and 2026-12-04 (§5a item 1).*
- **`NORMALIZER_VERSION` is the string `"1"`**, the same value and type U1.4's provisional constant writes, so U2.6b's swap changes no stored value.
- **Lane order:** U2.6a → {U2.15, U2.14 in parallel} → U2.6b → U2.7 → the rest as before. U2.7 and every later unit that changes matcher output wait for U1.4 **and** U2.6b to merge: until U2.6b, ingest writes its own `"1"` whatever the matcher says. U2.12 depends on U2.6b and U1.5. U2.14 and U2.15 need only U2.6a. U2.14 beside U2.15 does not break §3's "one matcher unit in flight": neither touches `src/`, and their files are disjoint.
- **U2.6a hash check.** Hashed: `JSON.stringify` of each record's normalised rules, in fixture order, UTF-8, sha256 by `node:crypto` in the test (never in `src/`, which the purity check scans, comments included). The test fails unless the checked-in `normalizer_version` equals the export **and** `rules_sha256` equals the computed hash. The hash file lives under `packages/matcher/test/`, exists with the real hash in the tests commit, and is a protected file: a later matcher unit refreshes it in its tests commit or a `test: fix` commit. Red at the tests commit comes from the stub's wrong constant values, so every test asserts through an export. New fixture records go in new files, not `pilot-cves.json`, or the hash moves with no normalisation change.
- **Tests-first for test-only units (the owner, 2026-12-03).** A unit with no `src/` change cannot be red at its tests commit. U2.14 has no `test: ... expected behaviour` commit; a commit carries `Tests-First: n/a (test-only; red shown on a throwaway broken compare)`, and the PR pastes the red run of each property on a deliberately broken compare or normaliser. U2.15 does the same unless its golden-diff helper is a new stub module that throws `not implemented`. CI plan section 4a lists the case.
- **U2.14's Deno step:** `deno test --no-config --allow-read=packages/matcher packages/matcher/test/fixtures.test.ts` or the like. The root `deno.json` excludes `packages`, so without `--no-config` Deno may run nothing and exit 0. The PR shows a non-zero test count and one failing run. U2.14 owns this `ci.yml` step ahead of U2.13b; before it opens, check OP-1 has not changed the Deno job.
- **U2.15's golden file is read-only by default.** The test only compares; writing is an explicit update mode that needs no extra Deno permission in CI.
- **Second to merge re-proves the pair.** Whichever of U2.14 and U2.15 merges second first merges `origin/main` into its branch and re-runs the Deno fixtures step and CI. After both merge, the full gate runs on `main`.
- **No rebase after a push** (a force-push needs the owner). To pick up `main` or a lock change: merge `origin/main` into the branch, then commit an `npm install` lock regeneration.
- **U2.6b runs now, alone (the owner, 2026-12-03).** U1.4 has merged (PR #49), which is all U2.6b needs: it swaps the constant in `supabase/functions/ingest-cves/parse.ts` for the matcher import. It does not wait for the rest of Phase 1 or for U2.1. U2.7 follows once U2.6b merges. *Superseded 2026-12-04 (the owner, §5a): U2.1 starts when U1.8 (#52) merges, not at the Phase 1 exit.* If U2.1 writes `supabase/functions/ingest-cves/**`, it merges `origin/main` first.
- **Where the U2.14 findings land (orchestrator call, 2026-12-03, after U2.6b merged as PR #51).** Evidence: `docs/reviews/2026-12-03-u2-7-groundwork.md`. Findings 1 and 4 show in real records and change evaluation only, so they go first as their own PR, **U2.7a** (owns `packages/matcher/src/compare.ts`, `evaluate.ts`, tests; no `NORMALIZER_VERSION` bump expected). **U2.7b** is U2.7 as written (the C1 shapes, `normalize.ts`). Finding 2 is synthetic only and sits in `scopeTrains`, so it goes into U2.9; a bound that is a token prefix of another gets soft mode (`unverified` out of train), because no advisory confirms that shape. Finding 3 stays open (not reachable from `evaluate`). Still one matcher unit in flight at a time: U2.7a → U2.7b → U2.9.

**U2.1** Alias resolution
> Dispatch: sonnet · medium · owns the resolution code in ingest/worker *(prov.)*, the unmapped-age rule in `scripts/ops-check.ts` · reads `product_aliases` schema, D-13 · gate G-DB + G-DENO + G-NODE · deps U1.8 (#52) merged (the owner 2026-12-04, §5a) · why sonnet: lookup plus an issue row. U2.1 only enqueues; it does not run the worker on hosted. The `publish_vendor` and `publish_signals` hold is a queue rule owned by U2.12 (amended 2026-12-04, the owner, §5a item 1); U3.5 consumes the held jobs.

**U2.2** Unresolved-strings list
> Dispatch: sonnet · low · owns `scripts/list-unresolved.ts` *(prov.)* · reads `ingest_issues` schema · gate G-NODE + G-DB · deps U2.1 · why sonnet: one query and a sort.

**U2.3** Catalog seed Action
> Dispatch: opus · medium · owns `.github/workflows/catalog-seed.yml` *(prov.)*, the `publish_vendor` enqueue in `scripts/seed-catalog.ts` · reads `seed.yml`, D-13, D-58 · gate G-WF + G-NODE + G-DB · deps U2.1; must merge before U2.4 (U2.4's merge is the exit's "catalog merge reaches the database" test) · why opus: a service-role workflow (key handling). After P5, `supabase-prod` is allowed only on the named workflows: add the `push` trigger to `seed.yml` rather than a new file, or extend P5's allowlist with a dated D-58 line (F-19). U2.3 only enqueues `publish_vendor` and `publish_signals`; the hold is U2.12's queue rule (amended 2026-12-04, the owner, §5a item 1), and U3.5 consumes the held jobs.

**U2.4** Catalog review
> Dispatch: sonnet · high · owns `catalog/vendors/*.json` · reads U2.2 output, C4/C7 notes · gate G-NODE + K-CATALOG · deps U2.3 merged; the aliases PR also U2.2 · why sonnet: data entry from reviewed sources; the K-CATALOG panel is the oracle (the owner 2026-12-05). **Split by field into PRs (the owner 2026-12-04, §5a):** U2.4 `version_pattern`, then U2.4 `platforms`, then U2.4 `own_filer_org_ids`, then U2.4 aliases (reads U2.2's output). The first three do not read U2.2's output. `kind` and `version_hint` go in the `version_pattern` PR. The aliases PR adds a product only if it fills every field for it (`kind`, `version_pattern`, `version_hint`, `platforms`, `own_filer_org_ids`) and the owner reviews each one in that PR; that PR shows the U2.15 golden diff for any verdict change (2026-12-04 doc review). The exit's "catalog merge reaches the database" test is the last of them to merge.

**U2.5** NOT NULL migration
> Dispatch: opus · medium · owns one new migration, the missing-pattern check in `scripts/seed-catalog.ts` · reads `0001_init.sql` products · gate G-DB; HQ apply after U2.4's seed has run · deps U2.4 · why opus: migration.

**U2.6** Version exports
> Dispatch: sonnet · low · owns `packages/matcher/src/types.ts` or a new `version.ts` *(prov.)*, the `normalizer_version` write in ingest · reads D-47 · gate G-MATCHER + G-DENO · deps Phase 1 · why sonnet: two constants and one stored field.

**U2.7** C1 shapes
> Dispatch: opus · high · owns `packages/matcher/src/normalize.ts`, new synthetic fixtures, tests · reads `test/fixtures.test.ts` · gate G-MATCHER · deps U2.6 · why opus: CVE data shapes in the verdict path.

**U2.8** Version patterns
> Dispatch: sonnet · medium · owns matcher evaluate/compare files and tests · reads D-22, `catalog/vendors/*.json` patterns · gate G-MATCHER · deps U2.4 `version_pattern` PR, U2.6, matcher lane · why sonnet: rule is fully specified by D-22. A new rule kind, status or profile id goes in U3.3's known list in the same PR, with a fixture showing an older reader returns `unverified` for it (2026-12-04 doc review).

**U2.9** SonicWall train scoping
> Dispatch: opus · high · owns `packages/matcher/src/profiles.ts`, Gen6 and between-train fixtures · reads D-24 · gate G-MATCHER · deps U2.6, matcher lane · why opus: asymmetric heuristic that could hide an affected device.

**U2.10** Exact-only non-vendor records
> Dispatch: opus · high · owns matcher normalize/evaluate files, fixture from CVE-2026-92182 · reads D-26, `own_filer_org_ids` in the catalog · gate G-MATCHER · deps U2.4 `own_filer_org_ids` PR, U2.6, matcher lane · why opus: CVE data shapes; the PR must state what the `defaultStatus` check found. A new rule kind, status or profile id goes in U3.3's known list in the same PR, with a fixture showing an older reader returns `unverified` for it (2026-12-04 doc review).

**U2.11** Platforms
> Dispatch: sonnet · medium · owns matcher evaluate/types files and tests · reads D-25, catalog `platforms` · gate G-MATCHER · deps U2.4 `platforms` PR, U2.6, matcher lane · why sonnet: closed-list lookup with an `unverified` fallback. A new rule kind, status or profile id goes in U3.3's known list in the same PR, with a fixture showing an older reader returns `unverified` for it (2026-12-04 doc review).

**U2.12** Re-normalisation jobs
> Dispatch: sonnet · medium · owns the `renormalize_cve` job handler in `supabase/functions/worker/**`, the job hold (one new migration: `claim_jobs` gains `p_kinds text[] default null`, dropped and recreated so PostgREST sees one function), `held_jobs` and `oldest_held_at` in `ops.refresh_status()` and `ops-status`, and registering the worker schedule in its HQ step · reads U2.6 export, `claim_jobs` · gate G-DB + G-DENO · deps U2.6, U1.5; starts as soon as U2.1 merges, serial after it on `supabase/functions/worker/**` (the owner 2026-12-04, §5a item 2) · why sonnet: batch enqueue on a settled queue.
>
> **Job hold (owner, the owner 2026-12-04, §5a item 1).** U1.4, the backfill and U1.6 already enqueue `publish_vendor` and `publish_signals`. The worker passes its HANDLERS keys as `p_kinds`; the no-handler fail path stays as a guard. No worker schedule or invoke on hosted before this unit's HQ step. Tests first: (+) a pending `publish_vendor` job is never claimed, failed or purged across N runs of a worker with only `renormalize_cve`, and is claimed once a `publish_vendor` handler is registered; (+) held jobs do not delay other kinds in a batch; (+) at most one held job per dedup key; (+) `anon-check.sh` still claims its self-test row with the 2-argument call; (+) a job run by a worker whose `NORMALIZER_VERSION` differs from the queued one fails and never stamps (§5a item 2). `ops_status` gains `held_jobs` and `oldest_held_at` (information, not an alert).

**U2.13** Labelled set and property check: split into U2.13a and U2.13b (the owner 2026-12-04, §5a).

**U2.13a** Labelled set (labels)
> Dispatch: sonnet · high · owns the labelled-set data file under `docs/labels/` *(prov. name; no `src/` change, no pinned-count change)* and its format test in `scripts/test/` · reads D-45, vendor advisories named in labels · gate G-DOCS + `npm run lint` + `npm test -w scripts` + K-LABELS (not full G-NODE: `npm test` runs the matcher tests) · deps none; starts now · why sonnet: each label is copied from a cited advisory quote and the owner confirms against the quote. No `ci.yml` step.
>
> **Independent oracle (2026-12-04 doc review).** The labeller is never the matcher-lane implementer. The labeller never runs the matcher, `proof.ts` or any matcher test, and reads no file under `packages/matcher/`. Candidate CVE ids come from the ingested window in the database or the cvelistV5 delta, not from fixture files. Before any label is written, the PR states how records were chosen (a seeded random sample per vendor from those CVE ids) and lists the seed and the candidate list. Each label gives the advisory URL, the quoted text and the version range. The reviewer checks that the labeller read no matcher output. **Tests first:** a format test in `scripts/test/`, written first and red on an empty or malformed file, fails any label without an advisory URL, quote, product, version and expected verdict, and any record id that is not a CVE id; it runs in `npm test -w scripts`.

**U2.13b** Runner and property check
> Dispatch: opus · high · owns the runner *(prov.)*, the D-63 gate and its `ci.yml` step (U2.13b is the Phase 2 `ci.yml` owner after U2.14) · reads D-45, D-63, U2.13a's file · gate G-MATCHER · deps U2.13a, U2.7 to U2.11 (after U2.10, the last in lane order) · why opus: accuracy method and interval maths are the D-45 oracle.

**U2.14** Matcher properties (CI plan section 7)
> Dispatch: opus · high · owns new property test files under `packages/matcher/test/` *(prov.)*, `packages/matcher/package.json` (fast-check, exact-pinned devDependency, D-62), root `package-lock.json`, the `ci.yml` step that runs the fixtures regression under Deno · reads `packages/matcher/src/compare.ts`, `normalize.ts`, `evaluate.ts`, `profiles.ts` (read-only), `test/fixtures.test.ts`, D-62 · gate G-MATCHER + G-DENO · deps U2.6 · why opus: properties must state the vendor profiles' real padding rules; a weak property passes broken code.
> Spec: (+) version compare is a total order (antisymmetric, transitive); (+) padding equivalence (`1.2` vs `1.2.0`) behaves as each profile says; (+) normalise is idempotent; (+) rule order never changes a verdict; (+) a rule for a disjoint range never turns `affected` into anything else; (-) unparseable input is always `unverified`; fixed seed and bounded `numRuns` in CI; a failing seed becomes a named regression fixture. No `src/` change.
> Oracle: each property fails once on a deliberately broken compare or normaliser (throwaway branch, recorded in the PR); the manual StrykerJS run afterwards (not a gate).

**U2.15** Per-record golden verdicts
> Dispatch: sonnet · medium · owns `packages/matcher/test/fixtures.test.ts` (golden write and diff), the checked-in golden file *(prov.)* · reads `packages/matcher/fixtures/pilot-cves.json`, `packages/matcher/scripts/sample-watchlist.json` · gate G-MATCHER · deps U2.6; first in the matcher lane after it · why sonnet: a file writer and a row diff.
> Spec: (+) one verdict per (record, sample device) in the golden file; (+) a deliberate verdict change prints its row; (-) two changes that cancel in the counts still print as changed rows; (-) a changed golden row fails unless the golden file is updated in the same PR (a gate-file change, explained in the PR body).
> Oracle: the existing pinned counts over 402 real records stay equal; a throwaway verdict change shows its row.

---

## 9. Phase 3: Publish rules and the safe-version table (OP-3)

| Wave | Units |
|---|---|
| W1 | U3.1 (its docs part runs early in Lane C; local probe and hosted probe in Lane B; §5a), U3.3 (runs early in OP-2's matcher lane after U2.9; §5a) |
| W2 | U3.2 (G-DB), U3.6 → U3.4 (U3.6 first; U3.4 reads its row shape for the `safe-versions.json` schema) |
| W3 | U3.5 → U3.9 as a G-DB pipeline (one run; U3.9 needs U3.4 and P4 merged) |
| W4 | U3.7 and U3.11 as a G-DB pipeline, U3.8 (reads BG-LAG history; BG-LAG starts when U3.7 has merged and the publish schedules are enabled in that HQ step; §5a item 12), U3.10 (catalog files only; K-EOL) |

U3.6 → U3.5 is a shared-interface edge: `publish_safe_versions` in U3.5 calls U3.6's table builder (F-14). U3.6 → U3.4 is a second edge: the safe-versions schema follows the builder's rows, so U3.6 merges first and U3.4 reads it. P1 → U3.5: U3.5 derives `cvss_cna` and `cvss_adp` with P1's per-container pick (`packages/display/src/cvss.ts`). U3.10 and U3.11 run in parallel: whichever merges second runs U3.11's train-key test over U3.10's rows. U3.10 never blocks U3.11 or U4.13: unchecked vendors ship as product-level `unknown` rows.

**U3.1** D-50 verify items
> Dispatch: sonnet · medium · owns `docs/research/phase-3-verify.md` *(prov.)* · reads D-50 · urls: supabase.com/docs (Storage, CDN, egress) · gate G-DOCS; hosted probes via HQ, with CORS tested against a placeholder origin (the real page origin exists only after K-NETLIFY and K-Q01; U6.1 re-checks it) · deps: partly now (the owner 2026-12-04, §5a item 5): a docs pass in Lane C with no stack; any local probe runs in Lane B's stack slot and proves only origin headers, and its results are recorded as local only; the D-50 **verify** markers for CORS and `cacheControl` stay until the hosted probe has run; the hosted probe bucket needs K-GO and runs as an HQ step in Lane B, and its deletion is also K-GO, with a read-back (K-GO given 2026-12-05); the egress measurement waits for BG-FULLFILL · why sonnet: measurements and doc reading.

**U3.2** Bucket setup
> Dispatch: opus · high · owns bucket config (migration or script, prov.), additions to `supabase/tests/access.sql` and `anon-check.yml` · reads D-50, U3.1 results · gate G-DB + G-WF; HQ apply · deps U3.1's hosted CORS and `cacheControl` results recorded (§5a) · why opus: access control on the public write path.

**U3.3** Unknown-kind matcher change
> Dispatch: opus · high · owns matcher evaluate files, unknown-kind/status/profile fixtures · reads D-47 · gate G-MATCHER · deps U2.9; runs in the matcher lane before U2.8 (the owner 2026-12-04, §5a) · why opus: verdict-path contract.

**U3.4** JSON Schemas
> Dispatch: opus · high · owns `schemas/v1/*.json` *(prov.)*, schema check script, a CI step (U3.4 is the Phase 3 `ci.yml` owner) · reads D-47, D-53, D-54, ARCHITECTURE section 4 · gate G-NODE · deps U3.3, the Phase 2 exit (U2.11 and U2.13b merged; §5a) · why opus: the published data contract.
> Spec addition (pivot plan section 7, D-54 2026-12-02): (+) the vendor schema and samples carry optional `cvss_cna` and `cvss_adp` objects (`score`, `version`, `vector`); (-) a vendor file with neither validates; (-) frozen 1.0 samples still validate.

**U3.5** Publish jobs
> Dispatch: opus · high · owns publish handlers in `supabase/functions/worker/**` · reads U3.4 schemas, U3.6 builder, D-53, D-54, `packages/display/src/cvss.ts` (P1; imported by relative path, as `matcher-stub/case.ts` imports the matcher) · gate G-DENO + G-DB; no hosted deploy of its own (U3.7's HQ step deploys it; spec addition below) · deps U3.2, U3.4, U3.6, P1 · why opus: external contract and write-once hashed files.
> Spec addition (pivot plan section 7): (+) `cvss_cna` and `cvss_adp` derived from `cve_records.raw` at publish time with P1's per-container pick, no migration; (+) an ADP-only record publishes `cvss_adp` only; (-) a container with no metric gives no object, never an empty one.
> Spec addition (the owner 2026-12-04, §5a item 1): U3.5 registers the publish handlers, so the worker's `p_kinds` now include them; (+) held jobs are released and each publishes once (tested on the local stack). Draining the held jobs writes public files, so U3.5's hosted worker deploy waits: U3.7's HQ step deploys the worker with the publish handlers, drains the held jobs, enables the publish schedules, and reads back `failed_jobs = 0` and held = 0. No public file is written before U3.7 merges (§5a item 12; orchestrator, 2026-12-04, resolving items 1 and 12).

**U3.6** Safe-version table
> Dispatch: opus · high · owns the table builder module and its property test *(prov.)*, and `packages/display/src/train.ts` if it puts `trainOf` there · reads D-39 (1), D-21 · gate G-MATCHER or G-NODE · deps U3.3, the Phase 2 exit (U2.11 and U2.13b merged; §5a) · why opus: a wrong "safe" version is a silent miss.
> Spec addition (pivot plan section 7, F-08): exports `trainOf(product, version)` as a pure function, the rule the builder uses; (+) a version maps to its own train, not a neighbour's; U3.10, U3.11 and U4.13 test against it. Its home (`packages/display/src/train.ts` if it needs no matcher profile) is U3.6's choice.

**U3.7** Hostile-record fixture
> Dispatch: sonnet · low · owns one fixture and its test · reads C23 · gate G-DENO + G-DB · deps U3.5 · why sonnet: one fixture. After it merges, its HQ step deploys the worker with U3.5's publish handlers, drains the held jobs, reads back `failed_jobs = 0` and held = 0, enables the publish schedules, and BG-LAG starts (the owner 2026-12-04, §5a items 1 and 12).

**U3.8** Publish-lag measurement
> Dispatch: sonnet · low · owns `scripts/publish-lag.ts` *(prov.)*, report in `docs/` · reads `publish_log` schema, D-11 · gate G-NODE; result after BG-LAG · deps U3.5 · why sonnet: one query and a percentile.

**U3.9** Catalog schema and columns for lifecycle rows (site pivot; the lint is P4)
> Dispatch: opus · high · owns `schemas/v1/catalog.schema.json` (minor bump to 1.1, frozen 1.0 kept), one new migration (number at merge; never edit `0003_seed_catalog.sql`) adding `products.trains jsonb`, `products.upgrade_url text`, `vendors.hosts text[]`, `vendors.hardware_eol_url text` and updating `seed_catalog()`, `scripts/seed-catalog.ts` and its tests, `docs/ARCHITECTURE.md` 3.1 · reads pivot plan U3.9, P4's merged `scripts/check-catalog.ts`, `0003_seed_catalog.sql`, U3.4's two-way test · gate G-NODE + G-DB; HQ apply · deps U3.4, P4 merged · why opus: migration plus a published schema bump.
> Spec: (+) a full row passes the 1.1 schema and the seed writes it to `products.trains`; (+) the 7 vendor files seed unchanged with no rows; (+) vendor `hosts[]` and `hardware_eol_url` reach `vendors`; (-) a catalog 1.0 sample validates against 1.1 and a 1.1 sample against the frozen 1.0; (-) pgTAP: `anon` and `authenticated` still cannot read `products` or `vendors`.
> Oracle: the frozen-schema two-way test and the existing pgTAP deny-by-default test; the owner reads one vendor file diff.

**U3.10** End-of-life train rows, the owner's gear first (site pivot)
> Dispatch: sonnet · medium · owns `catalog/vendors/*.json` · reads pivot plan U3.10, U3.9's lint rules, U3.6's `trainOf` · urls: the seven vendors' own lifecycle and upgrade pages; endoflife.date as a cross-check only · gate G-NODE (`check-catalog`) + K-EOL · deps U3.9, U3.6 merged · why sonnet: data entry from vendor pages; the K-EOL panel is the oracle (the owner 2026-12-05).
> Spec: (+) every catalog product has train rows or a product-level unknown row; (+) per vendor `hosts[]`, and `hardware_eol_url` where one exists; (-) every `source_url` and `upgrade_url` is on a host in the vendor's `hosts[]`, never copied from endoflife.date alone; (-) a train with no vendor statement is `unknown`, never `supported`; (-) a product with no `upgrade_url` is valid. First pass: the owner's trains only; the pilot MSPs' trains follow as a catalog-only PR after recruitment (F-25).
> Oracle: K-EOL, the consensus panel opens each `source_url` (the owner 2026-12-05, §5a panel rule). Rows not passed by the panel or the owner merge only as product-level `unknown`.

**U3.11** Publish end-of-life fields (site pivot; `eolDisplay` is P2)
> Dispatch: opus · high · owns the `catalog.json` and `safe-versions.json` publish handlers in `supabase/functions/worker/**` *(prov.)*, additive fields in `schemas/v1/catalog.schema.json` and `safe-versions.schema.json`, the train-key test *(prov.)*, the train warning in `scripts/ops-check.ts` and its test, `docs/ARCHITECTURE.md` 4.2, `docs/PRD.md` S1 · reads pivot plan U3.11, `packages/display/src/eol.ts`, U3.6's `trainOf`, U3.5's handlers, U3.4's two-way test · gate G-DENO + G-DB + G-NODE; deploy via HQ after U3.7's HQ step · deps U3.5, U3.6, U3.9, P2 · why opus: the published data contract.
> Spec: (+) `catalog.json` carries train rows, `upgrade_url`, `hosts[]`, `hardware_eol_url`; (+) each safe-versions row gains `eol: { status, eol_date, source_url, as_of }`, and a product-level unknown row applies to every train; (+) the public name is "lowest version with no listed CVE"; `lowest_clear` keeps its name; (-) property test: with and without `eol`, rows are identical apart from the `eol` key; (-) a missing `eol` reads `unknown`; (-) old samples with no `eol` validate, and `eol.status = "future_value"` reads `unknown`; (+) ops-check fixtures: `as_of` 10 months old warns, `eol_date` 30 days ahead warns, a fresh row does not (a warning, never a failure); (-) a catalog train key `trainOf` would not produce fails the train-key test.
> Oracle: U3.4's two-way test and the property test; the owner reads the published table for the seven vendors.

---

## 10. Phase 4: CLI with CSV, and the pilot (OP-4)

| Wave | Units |
|---|---|
| W1 | U4.1, U4.2 (both start now, in Lane C; §5a) |
| C2 | U4.4a, U4.9a, U4.11a (start now on the U4.2 scaffold, in Lane C2; the owner 2026-12-05, §5a) |
| W2 | U4.3 |
| W3 | U4.4b, U4.8 |
| W4 | U4.18 → U4.5 (U4.18's adapter merges first; U4.5 wires it) |
| W5 | U4.6, U4.7 (disjoint files; both plug into interfaces U4.5 leaves) |
| W6 | U4.9b, U4.13, U4.11b (U4.13 edits `output*` after U4.7 merged; U4.11b owns its test files) |
| then | U4.10 (K-PILOT, BG-PILOT); the first session (the owner's own gear) is held on the first tagged release binary from U4.9, after U4.9, U4.11, U4.13 and U4.18 have merged (§5a item 9) |
| W7 | after the first pilot session: U4.14 (needs P3b) |
| W8 | U4.12 |
| W9 | U4.16 (before any MSP is told about agent use) |

U4.14, U4.12 and U4.16 run in that order because each edits CLI output. None gates the Phase 4 exit, OP-5 or OP-6 (D-66, 2026-12-02); each is Done or cut with a reason before U7.5. U4.11, U4.13 and U4.18 are part of the Phase 4 exit (network-call test; end-of-life banner; priority corpus counts).

**U4.1** CSV spec
> Dispatch: sonnet · medium · owns `docs/csv-spec.md` *(prov.)* · reads D-55 · gate G-DOCS + K-CSV · deps none; starts now (the owner 2026-12-04, §5a) · why sonnet: writes down a decided spec.

**U4.2** CLI scaffold and directories
> Dispatch: sonnet · medium · owns `packages/cli/**` scaffold including stub command files and `packages/cli/deno.json`, and its own `ci.yml` Deno step; no root `package.json` or lock change · reads D-51, D-56 · gate G-CLI · deps none; starts now, Deno-only, out of the root lock (the owner 2026-12-04, §3, §5a) · why sonnet: scaffold plus folder modes. U4.2 merges only with its own `ci.yml` Deno step in the same PR (`deno check` and `deno test` in `packages/cli`, with its own config or `--no-config`, failing on zero tests like the matcher step); the PR shows a non-zero test count and one failing run. It waits for any open `ci.yml` PR rather than merging without the step (2026-12-04 doc review).

**U4.3** `sync`
> Dispatch: opus · high · owns `packages/cli/src/sync*` *(prov.)* · reads ARCHITECTURE 4.1, D-53, D-59, U3.4 schemas · gate G-CLI · deps U4.2, U3.4 merged (§5a) · why opus: published-data contract and the no-inventory-in-requests rule.
> Spec addition (pivot plan section 7, D-53 2026-12-02): (-) `index.json` listing `v1/texts.<sha>.json` and `v1/model-text.<sha>.json`: the path allowlist accepts them, sync never fetches them and does not fail. Lands before the first CLI release.

**U4.4a** CSV parsing and row validation (split from U4.4, the owner 2026-12-05; Lane C2)
> Dispatch: sonnet · medium · owns `packages/cli/src/csv*` *(prov.)* · reads U4.1 spec (K-CSV accepted) · gate G-CLI · deps U4.1, U4.2 · why sonnet: spec-following parser.
> Spec: rows parsed and validated per `docs/csv-spec.md`; a row that fails is `unverified` with the reason and its line, never dropped.

**U4.4b** Resolution against the synced catalog (split from U4.4, the owner 2026-12-05)
> Dispatch: sonnet · medium · owns `packages/cli/src/resolve*` *(prov.)* · reads U4.1 spec, U4.4a's row type, U4.3's synced catalog · gate G-CLI · deps U4.4a, U4.3 · why sonnet: alias lookup over settled shapes.

**U4.5** `check`
> Dispatch: sonnet · medium · owns `packages/cli/src/check*` *(prov.)*, including empty state-writer and output-writer interfaces and the wiring that calls them, so U4.6 and U4.7 implement them in their own files and never edit `check*` · reads D-34, D-21, ARCHITECTURE 5.1, U4.18's adapter, `packages/display/src/priority.ts` (P1) · gate G-CLI · deps U4.4, U4.18, P1 · why sonnet: wires matcher and priority table.
> Spec addition (X-04): priority comes only from P1's `priority(item, device, signals)` through U4.18's adapter; (-) `check*` holds no priority rows of its own.

**U4.6** History and `ack`
> Dispatch: opus · high · owns `packages/cli/src/state*`, `ack*` *(prov.)* · reads D-35, D-56 · gate G-CLI · deps U4.5 · why opus: atomic writes and file permissions (security).

**U4.7** Output and exit codes
> Dispatch: opus · high · owns `packages/cli/src/output*` *(prov.)* · reads D-47, D-48, C23 · gate G-CLI · deps U4.5 · why opus: output contract, hostile names, no-secrets-in-logs.

**U4.8** `safe-versions`
> Dispatch: sonnet · low · owns `packages/cli/src/safe-versions*` *(prov.)* · reads U3.6 output shape · gate G-CLI · deps U4.3, U3.4 merged (§5a) · why sonnet: prints a published table.

**U4.9a** Release pipeline (split from U4.9, the owner 2026-12-05; Lane C2)
> Dispatch: opus · high · owns `.github/workflows/release.yml` (its own workflow file; any `ci.yml` change follows the one-owner rule, §3) · reads D-51, C24 · gate G-WF + G-CLI · deps U4.2 · why opus: supply chain, attestations, key scan.
> Spec: on the U4.2 scaffold: tagged-CI-only workflow, four targets from one Linux runner, pinned Deno, frozen lock, `SHA256SUMS`, attestations, service-role-key scan of the binaries, size recorded; proven by a dry run without a tag (the `release-tags` ruleset blocks tags until U4.9 defines who creates them).

**U4.9b** Release workflow, the rest (split from U4.9, the owner 2026-12-05)
> Dispatch: opus · high · owns `.github/workflows/release.yml`, first-run guide · reads D-51, C24, U4.9a's workflow · gate G-WF + G-CLI; tag push after K-GO · deps U4.9a, U4.7 · why opus: baked permissions and the first tagged release.
> Spec: baked permissions final, first-run guide, first tagged release.

**U4.10** Pilot
> Dispatch: none · gate K-PILOT · deps U4.9, U4.11, U4.13, U4.18 (via U4.5); the first session (the owner's own gear) runs on the first tagged release binary from U4.9 (K-GO tag) and counts only per §5a item 9 · the owner only; the orchestrator files write-ups the owner provides in `docs/pilot/` and records Q-02 and the console answer as dated lines.

**U4.11a** Privacy test harness (rule 3; CI plan section 7; split from U4.11, the owner 2026-12-05; Lane C2)
> Dispatch: opus · high · owns the harness under `packages/cli/test/privacy/` *(prov.)* and the no-network `ci.yml` step (one-owner rule, §3) · reads U4.2's scaffold, ARCHITECTURE 4.1, CLAUDE.md rule 3 · gate G-CLI + G-WF · deps U4.2 · why opus: privacy rule; each test must catch a real leak.
> Spec: against the U4.2 scaffold: the no-`--allow-net` runs, the network-namespace no-network run, the whole-file-GET network recorder.

**U4.11b** Privacy tests, per-command cases (split from U4.11, the owner 2026-12-05)
> Dispatch: opus · high · owns the per-command cases under `packages/cli/test/privacy/` *(prov.)*, the inventory canary fixture, the `fetch(` lint *(prov.)* · reads `packages/cli/src/sync*` and `output*`, U4.11a's harness, ARCHITECTURE 4.1, CLAUDE.md rule 3 · gate G-CLI + G-WF · deps U4.11a, U4.3, U4.7 · why opus: privacy rule; each test must catch a real leak.
> Spec (U4.11a builds the harness, U4.11b the cases; together): (-) CLI tests run without `--allow-net` except sync tests (`--allow-net=127.0.0.1`); (-) a CSV-in, results-out run inside a network namespace (`sudo unshare -n`, route check first) succeeds with no network; (-) the recorder allows only whole-file GETs of allowlisted paths, no query string, a version-only `User-Agent`; (-) the canary never appears in a request, log, error, snapshot or file outside the user's folder; (-) a `fetch(` outside the sync module fails the lint. Extended to `--json` and agent mode by U4.12.
> Oracle: each test fails once on a deliberately leaking change (throwaway branch, recorded in the PR).

**U4.18** Priority table adapter (site pivot; the table is P1)
> Dispatch: opus · high · owns `packages/cli/src/priority/*` and its test *(prov.; the folder U4.2 creates)*, `docs/PRD.md` S3 · reads `packages/display/src/priority.ts` and `cvss.ts` (P1), U3.4's signals and vendor schemas, U3.5's published shapes, U4.4's device row (the internet-facing tag) · gate G-CLI · deps P1, U4.4, U3.4, U3.5 · why opus: a mapping error here silently lowers priorities for every user.
> Spec: an adapter from the published signals and vendor-file shape and the CSV device to P1's input type. (+) a published fixture item reaches the same level as P1's corpus test for that record; (-) signals file missing, stale or failing its hash gives "unknown (signals unavailable)", never a lower level (D-54); (-) priority never changes a verdict or a count (golden comparison with signals present and absent); (-) a missing `cvss_cna` or `cvss_adp` is passed as absent, not as zero.
> Oracle: P1's corpus counts, through the published shape, on a sample of corpus records; then the pilot sessions.

**U4.13** End-of-life field and banner in CLI output (site pivot; pilot path)
> Dispatch: sonnet · medium · owns `packages/cli/src/eol*` *(prov.)*, its tests, the `eol` field and banner in `packages/cli/src/output*`, `docs/ARCHITECTURE.md` 4.3, `docs/PRD.md` S3 · reads pivot plan U4.13, `packages/display/src/eol.ts` (P2), U3.6's `trainOf`, U3.11's published `eol` shape, U4.7's output files · gate G-CLI · deps U3.11, U4.5, U4.7, P2 · why sonnet: display wiring over settled helpers.
> Spec: (+) a device on an `end_of_life` train with any `not_listed` count shows "Vendor may no longer assess this release for new CVEs. No listing is not evidence of safety." in JSON and the console summary; (+) a stale `end_of_life` row still shows it, with "as of DATE, not re-checked in 12 months"; (+) a stale `supported` row shows `unknown (stale)` with its `as_of`; (+) FortiOS 7.4.9 reaches its own train's row through `trainOf`; (+) hardware end of life is "not tracked", with the vendor's `hardware_eol_url` when present; (-) no row for the train: `unknown`, never blank or "supported"; (-) missing or malformed `eol` data: `unknown`, the run does not fail; (-) the banner never changes a verdict, count or exit code (golden comparison with and without `eol`).
> Oracle: the sample watchlist golden output unchanged except the added `eol` keys; the owner reads output for a real old FortiOS train.

**U4.14** Condition line and upgrade link (site pivot; after the first session; the mapping is P3b)
> Dispatch: sonnet · medium · owns the condition and upgrade-link print path in `packages/cli/src/` *(prov.)*, its tests, `docs/ARCHITECTURE.md` 4.3, `docs/PRD.md` S3 · reads pivot plan U4.14, `packages/display/src/condition.ts` (P3b), U3.5's `cvss_cna` and `cvss_adp`, U3.11's `upgrade_url` · gate G-CLI · deps P3b, U4.5, U3.10, U3.11, U3.5, the first pilot session · why sonnet: prints a settled mapping.
> Spec: (+) the CLI prints P3b's line, prefixed with its source, per item; (+) the vendor's `upgrade_url` prints with the fix hint; (-) a product with no `upgrade_url` prints no link line; (-) the line is never an input to priority or verdict; (+, optional, C-04) CNA and ADP differ and priority used ADP: the line says "(sources differ)" and `priority_reasons` holds `cvss_adp`.
> Oracle: the PR carries one count of AV and PR combinations over P3a's fixture; CLI output is compared with the K-VECTORS panel labels.

**U4.12** `--json` and agent mode `--for-agent` (site pivot; after the first session)
> Dispatch: opus · high · owns `packages/cli/src/output/*`, `packages/cli/src/agent/*`, `schemas/v1/cli-agent-output.schema.json`, their tests, `packages/cli/test/privacy/**` (extending U4.11's canary to `--json` and agent mode only), `docs/ARCHITECTURE.md` 4.3 and 7 · reads pivot plan U4.12, D-66, U4.7's output contract, U3.4's CLI output schema, U3.11's vendor `hosts[]`, U3.7's hostile fixture · gate G-CLI · deps U4.7, U3.4, U3.11 · why opus: rules 3 and 5; real names must never reach agent output.
> Spec: as pivot plan U4.12 Exp.: (+) `--json` validates and equals the per-client file; (+) stable aliases per device, distinct per client; (-) errors to stderr, stdout valid JSON or empty; (-) hostile client name safe in JSON; (-) a free-text field fails the agent schema; (-) no payload byte from U3.7's record, a hostile CSV version, a hostile rule version or a hostile URL on a catalog host reaches agent output; (-) real names never in agent output, stderr or any file but local state; U4.11's canary extended to `--json` and still green; (-) a client literally named `client-1` cannot collide with an alias.
> Oracle: a separate adversarial reviewer, given the diff and `packages/cli`, asked to find any path from a real name to agent output or stderr.

**U4.16** `SKILL.md` and "what leaves your machine" doc (site pivot; after U4.12)
> Dispatch: sonnet · medium · owns `packages/cli/SKILL.md`, `docs/agents.md`, `.github/workflows/release.yml` (asset list only), release tests, `docs/ARCHITECTURE.md` 7 and 9 · reads pivot plan U4.16, CLAUDE.md rule 3, U4.12's agent schema · gate G-CLI + G-WF · deps U4.12, U4.9 · why sonnet: docs plus one release-asset change.
> Spec: (+) `SKILL.md` is in the release assets and `SHA256SUMS`; (+) examples use agent mode and say `unverified` and `not_listed` are never "fine"; (+) a test compares the field list in `docs/agents.md` with the agent schema; (-) every example command runs against the sample CSV in CI and exits as documented; (-) `SKILL.md` names no URL but the repo's; `docs/agents.md` never says "anonymous" or "private" for aliases.
> Oracle: a fresh agent session given only `SKILL.md` and the sample CSV reports the `unverified` and `not_listed` items correctly (transcript in the PR); the owner reads `docs/agents.md`.

---

## 11. Phase 5: First console connector (OP-5, concurrent with OP-6)

Linear: U5.1 → U5.2 → U5.3 → U5.4 → U5.5. U5.1 may start at the console answer during BG-PILOT (source phase map, "Needs before starting"); U5.2 onward start once Phase 4's code units (U4.1 to U4.9, U4.11, U4.13 and U4.18; not U4.12, U4.14 or U4.16, D-66) have merged and the first pilot session has run (the owner 2026-12-04, §5a; the Phase 4 exit still closes before the Phase 5 exit). Owns only connector files under `packages/cli`, disjoint from OP-6.

**U5.1** Console API re-check
> Dispatch: opus · medium · owns a dated section in `docs/research/console-apis.md` · reads that file · urls: the chosen vendor's public API documentation · gate G-DOCS · deps console answer from U4.10 · why opus: external contract (console APIs).

**U5.2** Key handling
> Dispatch: opus · high · owns `packages/cli/src/connectors/<vendor>/key*` *(prov.)* · reads D-56, D-57 · gate G-CLI · deps U5.1, Phase 4's code units (U4.1 to U4.9, U4.11, U4.13 and U4.18; not U4.12, U4.14 or U4.16, D-66) merged and the first pilot session run (the owner 2026-12-04, §5a) · why opus: key handling.

**U5.3** Connector
> Dispatch: opus · high · owns `packages/cli/src/connectors/<vendor>/**` and scrubbed recorded responses · reads U5.1 notes · gate G-CLI · deps U5.2 · why opus: external contract.

**U5.4** Firmware map
> Dispatch: sonnet · medium · owns the firmware label map and its test · reads catalog versions for the vendor · gate G-CLI · deps U5.3 · why sonnet: table plus `unverified` fallback.

**U5.5** Real-account run
> Dispatch: none · gate K-CONSOLE · the owner with an MSP; orchestrator records counts and the CSV comparison.

---

## 12. Phase 6: In-browser page and coverage page (OP-6, concurrent with OP-5)

Needs K-Q01 and K-NETLIFY. Code units start once Phase 4's code units (U4.1 to U4.9, U4.11, U4.13 and U4.18; not U4.12, U4.14 or U4.16, D-66) have merged and the first pilot session has run (the owner 2026-12-04, §5a); the Phase 4 exit still closes before the Phase 6 exit. Owns `apps/web/**` plus one root `workspaces` entry in W1, and U6.11's publish code (`supabase/functions/worker/**`, `schemas/v1/texts.schema.json`), which OP-5 does not touch. Does not edit `packages/cli`. Shared display helpers come from `packages/display` (OP-P; X-09). Whether the CLI's sync checks become shared code is still F-13: an extraction is a phase-prompt decision taken while OP-5 is idle on CLI files.

| Wave | Units |
|---|---|
| W1 | U6.1 (root lock owner), U6.11 (publish code; deps U3.5, U3.7 only) |
| W2 | U6.2, U6.4 |
| W3 | U6.3 |
| W4 | U6.9 (needs U6.2, U6.11, U3.5, U3.11, P2, P3b) |
| W5 | U6.7, U6.10 (disjoint: home page versus the CVE page's quote blocks) |
| W6 | U6.6 (Playwright; root lock and `ci.yml` step) |
| W7 | U6.5 (K-TESTER, BG-TESTER) |

U6.5 and U6.6 run after U6.7, U6.9 and U6.10, so the accessibility check, the tester and the route tests cover the home page and the CVE page (X-03); both are part of the Phase 6 exit. U6.9 merging opens the optional OP-7 model-text wave (§13).

**U6.1** Web scaffold and CSP
> Dispatch: sonnet · medium · owns `apps/web/**` scaffold, root `package.json` workspaces entry, lock · reads C23, C24, U3.1's CORS results (re-check them against the real page origin here) · gate G-WEB · deps Phase 4's code units (U4.1 to U4.9, U4.11, U4.13 and U4.18; not U4.12, U4.14 or U4.16, D-66) merged and the first pilot session run (the owner 2026-12-04, §5a), K-Q01, K-NETLIFY · why sonnet: standard Vite scaffold.
> Spec addition (pivot plan section 7, D-68): (-) CSP `connect-src` is the data host only and names no third-party script domain; (-) a lint fails on any analytics package in `package.json`; (+) `_headers` sets `Referrer-Policy: no-referrer`. Also decides (**verify**) how the build reads the `MODEL_TEXT` variable and how a job triggers a rebuild (F-23).

**U6.2** Browser sync
> Dispatch: opus · high · owns `apps/web/src/sync*` *(prov.)* · reads U4.3 sync, D-53 · gate G-WEB · deps U6.1 · why opus: privacy rule (same file set for any device list).

**U6.3** Device check and file
> Dispatch: sonnet · medium · owns `apps/web/src/check*` *(prov.)*, shared browser/CLI verdict test · reads U4.5 · gate G-WEB · deps U6.2 · why sonnet: UI over the matcher.
> Spec addition (pivot plan section 7, D-68): (-) typing a canary version never changes `location` (URL, query, hash) or `history`.

**U6.4** Coverage page
> Dispatch: sonnet · medium · owns `apps/web/src/coverage*` *(prov.)* · reads D-45, D-49 · gate G-WEB · deps U6.1 · why sonnet: static page.
> Spec addition (pivot plan section 7): (+) the page says no miss rate is claimed until U7.1 publishes one.

**U6.5** Accessibility and first-time user
> Dispatch: sonnet · medium · owns accessibility fixes in `apps/web/**` · reads WCAG AA checker output · gate G-WEB + K-TESTER · deps U6.3, U6.6, U6.7, U6.9, U6.10 · why sonnet: checker-driven fixes; the human test is the oracle.
> Spec addition (pivot plan section 7, X-03): (+) the WCAG AA check covers the home page, the checker and a CVE page; the first-time tester also uses the home page and one CVE page, and answers "what do I do about this CVE?" for 3 CVEs from the page alone (U6.9's oracle).

**U6.6** Browser tests (CI plan section 7)
> Dispatch: sonnet · medium · owns Playwright tests and config under `apps/web/` *(prov.)*, the `@playwright/test` devDependency, root lock, the Playwright step in `ci.yml` · reads `apps/web/public/_headers`, U6.3's shared verdict test, pivot plan section 7 (U6.6 row) · gate G-WEB + G-WF · deps U6.3, U6.4, U6.7, U6.9, U6.10 · why sonnet: browser tests from a fixed list.
> Spec: (+) the sample inventory renders verdicts with no console errors; (-) `page.route` fails any request that is not a GET to the same origin or the data host, or that carries the canary version; (+) the CSP header from `_headers` is asserted; (+) the coverage page renders with JavaScript off; (+) browser and CLI verdicts match (U6.3); (-) the built HTML has no `<script src>` to another origin; (-) clicking a checker result through to a CVE page sends no request whose path or query holds that CVE ID.
> Oracle: a deliberate extra request fails the route test once (throwaway branch); these tests are also U6.7's and U6.9's checks.

**U6.11** Publish CVE text file (site pivot; P6 measured its size)
> Dispatch: opus · high · owns the `texts` publish handler in `supabase/functions/worker/**` *(prov.)*, `schemas/v1/texts.schema.json`, its tests, `docs/ARCHITECTURE.md` 3.5 (its republish row, index last) and 4.1 · reads pivot plan U6.11, D-53 (2026-12-02 line), U3.5's handlers, U3.7's hostile fixture, P6's note · gate G-DENO + G-DB + G-NODE; deploy via HQ · deps U3.5, U3.7 · why opus: a new published file kind carrying untrusted text.
> Spec: (+) `v1/texts.<sha>.json`, listed in `index.json`, holds per CVE the CNA `description`, `solutions[]`, `workarounds[]`, `configurations[]` as plain strings with length and count caps in the schema; (+) the sample validates and U3.7's hostile record passes through as plain strings; (-) a field over the cap is cut at the cap with `truncated: true`; (-) CLI sync with this file in the index neither fails nor downloads it; (+) the PR records the measured size and its share of Free egress.
> Oracle: U3.4's two-way test; a reviewer who did not write it checks the CLI test against ARCHITECTURE 4.1's path allowlist.

**U6.9** Per-CVE page, template only (site pivot)
> Dispatch: opus · high · owns `apps/web/src/pages/Cve.tsx`, `apps/web/src/templates/*`, the link from checker results, tests, `docs/PRD.md` S8 (new), `docs/ARCHITECTURE.md` 8 · reads pivot plan U6.9, `packages/display/src/eol.ts` and `condition.ts`, U6.2's sync, U6.11's texts file, the frozen corpus (20 records) · gate G-WEB · deps U6.1, U6.2, U6.3, U6.11, U3.11, U3.5, P2, P3b · why opus: renders untrusted CVE text and must keep the CVE ID off the network.
> Spec: hash route `#/cve/<ID>` from files already fetched, sections in the pivot plan's order with an empty reserved slot for model text. (+) a record with rules shows ranges, fix and end-of-life state; (+) one test per state: rules `unverified`, `no_fix`, signals missing ("Signals not available", never "Not in KEV"), SSVC missing ("not assessed", synthetic), unknown ID (text node); (+) the route scheme is stable; (-) every CVE string is a text node and U3.7's record renders as text; (-) withdrawn: says withdrawn, no fix or condition; (-) no priority level shown; (-) the condition line is absent, not guessed, when the vector is missing, and uses P3b's mapping.
> Oracle: a separate reviewer reads 20 real corpus CVEs rendered beside their raw records; U6.6's route test; the U6.5 tester.

**U6.7** Home page (site pivot)
> Dispatch: sonnet · medium · owns `apps/web/src/pages/Home.tsx`, `apps/web/public/_headers`, the method section on the coverage page, the table-row links to CVE pages, tests, root lock if the axe check needs a devDependency (W5's only lock owner) · reads pivot plan U6.7 (copy, table and checker states), `packages/display/src/eol.ts`, U6.3's checker, U3.11's table · gate G-WEB · deps U6.1, U6.3, U6.9, U3.11, P2, K-Q01 · why sonnet: a page from fixed copy and states.
> Spec: as pivot plan U6.7 Exp.: (+) the subline carries its date, sample size, "not an accuracy measure" and a method link that resolves; (+) each table and checker state renders its fixed copy (one test each), including the U4.13 banner above a `not_listed` result on an `end_of_life` train; (-) no "safe", "clear", "AI-powered" or "AI" in hero, navigation or title; no green on `not_listed` or unknown; (-) no third-party request and no miss-rate claim; (-) the pilot figure never appears without its subline; (-) below 640 px the table is stacked cards; keyboard operable; axe passes.
> Oracle: U6.6's route and CSP tests; the owner reads the page cold; the U6.5 tester says what it does.

**U6.10** Vendor `solutions` and `workarounds` quotes (site pivot)
> Dispatch: sonnet · medium · owns the quote blocks under `apps/web/src/templates/` *(prov.)* and their tests · reads pivot plan U6.10, U6.9's page, U6.11's texts file · gate G-WEB · deps U6.9, U6.11 · why sonnet: verbatim rendering.
> Spec: (+) a workaround is shown verbatim under "mitigates, does not fix"; none: "The CVE record lists no workaround. Check the vendor advisory." with the link; (-) no code reads a version, command or URL out of a quote; (-) a workaround never changes a verdict or priority; a truncated quote shows "truncated" and a link; (-) `configurations` is quoted with "the verdict assumes this applies to you" (synthetic Palo Alto-shaped fixture); (-) quote blocks wrap and scroll on small screens.
> Oracle: real corpus records where text exists; U3.7's hostile record rendered as text.

---

## 13. Phase 7: Hardening, accuracy and launch (OP-7)

| Wave | Units |
|---|---|
| W0 | U7.4 (may run any time after U3.11, U3.5 and U2.1 merge, e.g. during OP-4 to OP-6; the owner 2026-12-04) |
| WM | optional model-text wave, early: U7.6, then U7.7, then U7.8 (the owner). Starts once U6.9 has merged, beside OP-5 and OP-6 (D-65, 2026-12-02; exception to the phase order). U7.7 also needs U7.4, U6.11, P5 and U6.10 merged (both edit the CVE page) |
| W1 | U7.1 and U7.3 first; U7.2 after U7.1 has merged |
| W2 | U7.5 |

During U7.2, HQ is exclusive and no PR that changes the catalog, matcher or publish code merges (the before/after file comparison needs a frozen input); that includes WM's `publish_model_text` job. U7.1 owns the labelled set, which may sit under `packages/matcher`, so U7.1 merges before U7.2 starts. WM is optional: if `MODEL_TEXT` will not be switched on, each of U7.6 to U7.8 is cut with a reason before U7.5, and the Phase 7 exit's model-text clause does not apply. Before `MODEL_TEXT=on` (K-MODELREAD), not before U7.7 starts, the orchestrator records whether U6.5 testers opened per-CVE pages (F-26). U7.7 is built against a fake model API; only its first real call needs K-MODELKEY, and `MODEL_TEXT=on` needs K-MODELREAD.

**U7.1** Accuracy published
> Dispatch: opus · high · owns the labelled set and the coverage page accuracy section, and the home page's "published miss rate" line · reads D-45, U2.13b runner and U2.13a labels · gate G-MATCHER + G-WEB + K-LABELS · deps Phases 5, 6 · why opus: accuracy method.
> Spec addition (pivot plan section 7, D-68): (+) once rates are published, the home page may claim a "published miss rate" with its date and counts; (-) no such claim before.

**U7.2** Timed rebuild
> Dispatch: opus · high · owns a dated rebuild record in `docs/` · reads U1.7 backfill procedure · gate G-HQ + K-REBUILD · deps Phases 5, 6 · why opus: destructive hosted operation; the orchestrator runs the hosted steps.

**U7.3** Security review
> Dispatch: opus · high · owns `docs/reviews/<date>-security-review.md` · reads the surfaces listed in the source plan · gate G-DOCS · deps Phases 5, 6 · why opus: security. Fixes become follow-on units, one PR each, registered in §15.

**U7.4** Monitoring
> Dispatch: sonnet · medium · owns alert rules in `scripts/ops-check.ts` and its workflow · reads D-44, D-11 · gate G-NODE + G-WF · deps U3.11 (its train warning; §3 order), U3.5, U2.1 (the owner 2026-12-04, §5a) · why sonnet: extends the ops check.
> Spec: (+) each alert (ingest lag, publish lag, job backlog, open `ingest_issues`, unmapped products over 24 hours) fires once in a test; (-) U3.11's train warning stays a warning.

**U7.5** Launch notes
> Dispatch: sonnet · medium · owns `docs/launch-notes.md` *(prov.)* · reads D-49, D-45, U7.1 output · gate G-DOCS + K-LAUNCH · deps U7.1; U4.12, U4.14, U4.16 and U7.6 to U7.8 each Done or cut with a reason (D-65, D-66) · why sonnet: prose from settled facts.

**U7.6** Model-text guards (site pivot; WM)
> Dispatch: opus · high · owns the new workspace `packages/model-text` (`package.json` with no `dependencies`, `src/check.ts`, `src/hash.ts`, `src/schema.ts`, `test/*`, `test/fixtures/hostile-cve-text.json`), root lock, `scripts/check-no-model-in-verdict-path.ts` and its test · reads pivot plan U7.6, U6.11's schema caps, U3.7's hostile fixture, `packages/display/package.json` (manifest pattern) · gate G-NODE · deps U6.9, U6.11; not beside a wave that owns the root lock · why opus: rules 1, 3 and 5; the guards are all that stands between a model and a public page.
> Spec: as pivot plan U7.6 Exp.: (+) a clean paraphrase of a real description passes; (-) one fixture per reject class fails it; (-) 30 or more injection strings: every hand-written output is empty or fails the check; (-) a changed record gives a different input hash; (-) eligibility (KEV or SSVC Exploitation = active, catalog product, not rejected or withdrawn) reads only published files; (-) a `truncated` field or a field at U6.11's cap makes a CVE ineligible; (-) the tripwire scans source files only (`*.ts`, `*.tsx`, `*.js`, `*.mjs`; not `SKILL.md` or other docs) and fails, one fixture each, when `packages/matcher`, `packages/cli`, `packages/display` or a `supabase/functions` path other than `publish_model_text` imports `packages/model-text`, names `model_texts`, or names a model API, `claude` or `anthropic`. The PR records the eligible count over the 402 records.
> Oracle: the injection set is built by an agent that does not write `check.ts`; a separate adversarial review attacks the check; removing one reject class turns a test red.

**U7.7** Scheduled two-part generator and site wiring (site pivot; WM)
> Dispatch: opus · high · owns `.github/workflows/model-text.yml`, `scripts/model-text/generate.ts` and `publish.ts`, `scripts/check-workflows.ts` and its tests (beyond P5), `.gitleaks.toml` (if P5 did not add the rule), the model-text run check in `scripts/ops-check.ts` and its test, `.github/workflows/ops-check.yml` (only `actions: read` and `vars.MODEL_TEXT`), one new migration (`model_texts`, RLS on, no policies), the `publish_model_text` job in `supabase/functions/worker/**` *(prov.)*, `schemas/v1/model-text.schema.json`, `apps/web/src/model-text/*` and the reserved slot in `Cve.tsx`, `docs/ARCHITECTURE.md` 3.5, 4.1 and 9, `docs/runbooks/model-text.md` · reads pivot plan U7.7 in full, D-58, D-65 and D-70 (2026-12-02 lines), `packages/model-text`, P5's rules · gate G-NODE + G-WF + G-DB + G-DENO + G-WEB; deploy via HQ · deps U7.6, U6.9, U6.10, U6.11, U7.4, P5; first real model call after K-MODELKEY · why opus: two keys, an unattended publish path, untrusted model output.
> Spec: as pivot plan U7.7 Exp., built against a fake model API. (+) eligible CVE with passing text: template at once, then the labelled line above the vendor quote; (+) a second run with no record change, after the first run's file is published, makes no model call; (-) two runs inside the publish lag store one row and do not fail on a repeated rejection; (-) each job's `if:` as the plan's "Job conditions": a `dry-run` dispatch never changes the published file, and an off dispatch runs `publish` though `generate` is skipped; (-) hash mismatch, missing file, withdrawn CVE or `MODEL_TEXT` not `on`: template only; with `off` the bundle holds zero model-text strings; (-) a hostile artifact (failing item, `../../x` ID, extra fields, oversize text, wrong input hash) publishes nothing and exits 1; (+) a rejection is stored and not retried for the same record and prompt; (-) a scheduled run with `off` or `dry-run` runs no job; (-) `source: fixtures` never reaches `publish`, and `publish.ts` refuses fixture input; (+) off switch: set `off`, dispatch once, the published file has `enabled: false`, no text and every stored hash, `model_texts` keeps its rows, and the rebuilt site shows no model text within 60 minutes; (-) model API 5xx, credit error or timeout: nothing published; (-) the request has no tools field; (-) ops check fails when `on` with no success in 25 hours, and when `off` with any text in the file; (-) pgTAP: `anon` and `authenticated` cannot read `model_texts`; (-) CLI sync neither fails on nor downloads the model-text file.
> Oracle: a reviewer who did not write it tries to reach either key from the other job; the owner's real-model injection dry run (`source: fixtures`), logged in `docs/reviews/model-text-YYYY-MM.md`.

**U7.8** Switch-on gate and monthly sample **[the owner]** (site pivot; WM)
> Dispatch: none · gate K-MODELREAD · deps U7.7 · the owner reads 20 dry-run outputs beside their records (and again on any prompt or model change), rehearses the off switch once with the time measured, and then reads a monthly sample of 30 plus every new KEV item; the orchestrator files his log in `docs/reviews/model-text-YYYY-MM.md`. Only the owner sets `MODEL_TEXT=on`. A single "states something the record does not" turns it off until the cause is fixed and 20 are re-read.

---

## 14. Cross-phase dependency map

```mermaid
flowchart LR
  P0[OP-0] --> P1[OP-1]
  P1 --> P2[OP-2]
  U18 --> U21[U2.1 early]
  U21 --> U212[U2.12]
  U29[U2.9] --> U33[U3.3 early, matcher lane]
  P2 --> P3[OP-3]
  P3 --> P4[OP-4]
  U311 --> U74[U7.4 early]
  U35 --> U74
  U21 --> U74
  P4 -.->|code units merged + first pilot session| P5[OP-5]
  P4 -.->|code units merged + first pilot session| P6[OP-6]
  PIL[BG-PILOT console answer] --> U51[U5.1]
  P5 --> P7[OP-7]
  P6 --> P7
  U74 --> P7
  U011[U0.11 KEV cadence] --> U16[U1.6]
  U011 --> U18[U1.8]
  U213a[U2.13a labels] --> U213b[U2.13b runner]
  U210[U2.10] --> U213b
  U212 -->|job hold released| U35
  U37[U3.7] --> LAG[BG-LAG]
  U49a[U4.9a pipeline, Lane C2] --> U49[U4.9b tagged release]
  U411a[U4.11a harness, Lane C2] --> U411[U4.11b]
  U49 --> U410
  U411 --> U410
  U213a --> U71[U7.1]
  U213b --> U71
  U17[U1.7] --> U72[U7.2]
  SP0[OP-P P0 scaffold] --> SP1[P1 priority]
  SP0 --> SP2[P2 eolDisplay]
  SP3a[P3a vectors] --> KV[K-VECTORS]
  KV --> SP3b[P3b condition]
  SP0 --> SP3b
  SP1 --> U35[U3.5 CVSS objects]
  SP1 --> U418[U4.18 adapter]
  U418 --> U45[U4.5 check]
  SP1 --> U45
  SP2 --> U311[U3.11]
  SP2 --> U413[U4.13]
  SP3b --> U414[U4.14]
  SP3b --> U69[U6.9]
  SP4[P4 catalog lint] --> U39[U3.9]
  SP5[P5 workflow rule 4] --> U77[U7.7]
  U413 --> U410[U4.10 pilot]
  U45 --> U410
  U69 --> U76[U7.6, OP-7 WM early wave]
  U76 --> U77
  U74 --> U77
  SP5 -.->|F-19 allowlist| U23[U2.3 catalog seed Action]
```

Sources: phase order D-46 and the source phase map; U5.1's console-answer start is from the source tables; U2.1, U2.12, U3.3, U2.13a/b, U7.4 and the dotted OP-5/OP-6 edges from the owner's 2026-12-04 note (§5a), and U2.12 → U3.5 (job hold), U3.7 → BG-LAG and U4.9/U4.11 → U4.10 from its amendments the same day; the U4.9a and U4.11a splits from the owner's 2026-12-05 note (§5a); U3.1 (docs part), U4.1 and U4.2 start ahead of the OP-2→OP-3→OP-4 edges (§5a); U0.11 edges from the source U1.6/U1.8 rows; OP-P and pivot edges from pivot plan sections 6a, 7 and 14 (X-04, X-14); WM from D-65 (2026-12-02). Nodes with no inbound edge today: U0.10, U0.11, U0.12, U0.1's merge, and OP-P's W1 slices (P0, P3a, P4, P5, P6), U2.13a, U2.9.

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
| F-13 | blocked (Phase 6 prompt) | Whether browser sync reuses CLI sync code; an extraction touches `packages/cli` while OP-5 edits it. Display helpers are settled apart from this (X-09, the owner 2026-12-02): `packages/display` for end of life, condition line and priority (OP-P), `packages/model-text` for the reject check and hash (U7.6). | OP-5 schedule | Phase 6 prompt |
| F-14 | buildable | U3.5 depends on U3.6's builder interface; the source lists U3.6 only after U3.3. Edge added here as a shared interface. | none | Phase 3 prompt |
| F-15 | blocked (research) | GitHub's 60-day scheduled-workflow rule is stated for public repos; the repo is private (OQ-3). | U0.11 | Dated result |
| F-16 | buildable | Dependabot for pinned action SHAs (source "Deferred"). | after Phase 0 | — |
| F-17 | buildable | After-pilot items (npm/JSR matcher, second connector, Q-06 vendors, OSV lane, webhooks): see ROADMAP "After the pilot"; not duplicated here. | Phase 7 | — |
| F-18 | buildable | U7.3 findings: one follow-on unit and PR each. | U7.3 | — |
| F-19 | owner decision | P5's `supabase-prod` allowlist names only `seed.yml`, `anon-check.yml`, `backfill.yml` and `model-text.yml` job `publish` (D-58, D-70). U2.3's planned `catalog-seed.yml` *(prov.)* would fail it. Any push-triggered seed breaks D-58's trigger limit (`workflow_dispatch` or `schedule` only), so each option needs the owner's dated D-58 line: a `push` trigger on `catalog/**` in `seed.yml`, or a new seed workflow plus an allowlist edit in U2.3. Without one, U2.3 seeds by dispatch only. | U2.3 design, the owner | Phase 2 prompt |
| F-20 | owner decision | `mcp serve` (D-66): not a unit; written only if a pilot user asks, else cut with that reason (ROADMAP "After the pilot"). | pilot | The owner after the pilot |
| F-21 | deferred | Per-vendor RSS or JSON feeds (pivot plan, after U6.10): a second public contract and daily churn; revisit if a pilot user asks. | pilot demand | A pilot user's request |
| F-22 | owner decision (optional) | endoflife.date data licence in writing; only needed to use it as more than a cross-check (D-67). | The owner email | The owner |
| F-23 | blocked (verify) | U7.7's **verify** items: the Actions minutes allowance on Pro (3,000 a month), the model name and price; and U6.1's choice of how the build reads `MODEL_TEXT` and how a job triggers a rebuild. | Phase 6 and 7 | U6.1, U7.7 dated checks |
| F-24 | owner decision | Root `ARCHITECTURE.md` and `DECISIONS.md` are hand-synced copies of `docs/`. Proposal: retire them (a pointer line in `README.md`), or add a CI check that they are byte-identical. | The owner | The owner |
| F-25 | buildable | U3.10's second pass: the pilot MSPs' trains as a catalog-only PR once they are recruited (after Phase 3), then the rest after the first session; each row through K-EOL. | K-PILOT recruitment | Catalog-only PRs |
| F-26 | buildable | Before `MODEL_TEXT=on` (K-MODELREAD), record whether U6.5 testers opened per-CVE pages (pivot plan Phase 7 note; pilot users cannot, since no CVE page exists in Phase 4); a "no" is a reason not to switch on and to cut WM. | U6.5 | Orchestrator, docs lane |
| F-27 | buildable | `trainOf`'s home: `packages/display/src/train.ts` if it needs no matcher profile, else the matcher; U3.6 decides and is not blocked. | U3.6 | U3.6 |
| F-28 | owner decision | D-58's 2026-11-27 clause (`check-workflows` fails a `supabase-prod` workflow with any trigger but `workflow_dispatch` or `schedule`) is not built, and `anon-check.yml` already has a `pull_request` trigger (its `supabase-prod` job is limited by `if: github.event_name == 'workflow_dispatch'`). P5 builds the limit for `model-text.yml` only. The owner: keep `pull_request` on `anon-check.yml` by a dated D-58 line, or split the workflow; then the clause gets an owner. | The owner | Dated D-58 line, then a `check-workflows` unit |
| F-29 | buildable | U2.9 follow-on (the owner, 2026-12-05): the daily ops check counts SonicWall entries whose train scoping fell back to soft (a bound that is not a full build, e.g. "2.3 and older"; D-24 U2.9 dated line) and alerts when the count is above zero, so someone reads that advisory once. If the advisory confirms what the vendor meant, a matcher unit adds a rule for that shape. Owns `scripts/ops-check.ts` and the status it reads. | U2.9 merge | Lane B, after U2.9 |
