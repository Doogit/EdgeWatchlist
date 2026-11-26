# Phase 0: Repository

Kickoff prompt for the session that runs Phase 0. Detail lives in `docs/plans/2026-11-25-v1-execution-plan.md` (section "Phase 0"); this prompt does not repeat it.

## Context

- The design is settled. `docs/DECISIONS.md` is the source of truth; where any doc disagrees with it, DECISIONS wins.
- Only `packages/matcher` exists. Its 13 tests and typecheck pass.
- Read first: `CLAUDE.md`, `docs/DECISIONS.md` (D-38 onward, and D-42, D-44, D-58), `docs/ROADMAP.md` Phase 0, `docs/ARCHITECTURE.md` sections 2, 3 and 9, `supabase/migrations/0001_init.sql`, and the plan file above.
- `Cn` items refer to section C of `docs/reviews/2026-11-24-design-review.md`.

## Scope

Units U0.1 to U0.12 in the plan:

| Unit | What |
|---|---|
| U0.1 | Monorepo and tooling (npm workspaces, Biome, root commands) |
| U0.2 | CI workflow |
| U0.3 | Supabase Free project, link, apply `0001_init.sql` |
| U0.4 | Migration enabling pg_cron and pg_net (no ops role, D-58 2026-11-26) |
| U0.5 | Catalog seed script |
| U0.6 | Access tests (anon, authenticated, login roles, signup, service role, Data API) |
| U0.7 | Key handling (D-58) |
| U0.8 | Workflow policy check (SHA pins, secret references) |
| U0.9 | Stub Edge Function importing the matcher (C22) |
| U0.10 | `NOTICE` text (Q-07, C28) |
| U0.11 | Dated C29 verify tasks |
| U0.12 | Wedge note (C30) |

Out of scope: ingestion, schedules, publishing, the CLI, the web app. Do not create `packages/cli` or `apps/web`.

## Constraints

- Follow `CLAUDE.md`'s rules that do not bend, especially rules 1, 4 and 8.
- `packages/matcher` source, tests and fixtures do not change.
- Do not edit a migration after it has been applied; add a new one.
- One unit = one subagent = one PR, in `.worktrees/<branch-slug>` from `origin/main`. `sonnet` by default; `opus` for migrations, access tests and key handling.
- **The owner only:** creating the GitHub remote, the Supabase account and project, any secret, variable or GitHub environment, turning off hosted Auth signup, the SecAlerts trial account, and the `NOTICE` text. Each is an outward-facing action; ask the owner before it, every time. No subagent writes the CVE Terms of Use text.
- The service role key never appears in a workflow job outside the reviewed environment, in logs, or in test output. No `postgres` connection string is stored anywhere and no custom Postgres LOGIN role exists (D-42, D-58, 2026-11-26).
- Anything not checked against a primary source stays marked **verify** until checked.
- Start U0.11 on day one. The pg_cron pausing test is cut (D-44, 2026-11-25); the daily keepalive is the mitigation.

## Steps

1. Confirm the branch is `main` and the tree is clean. Read the files under Context.
2. Already done: U0.1 (PR #1, merged), the GitHub remote (private, Pro) and the Supabase project (`ujrvslhtxmigiztsiwdo`, us-west-1). Ask the owner only for what is still missing (see the overlay's human gates).
3. Run the units in the order and waves of section 6 of `docs/plans/2026-11-25-v1-dynamic-workflows-plan.md` (the execution order; it supersedes the plan's Phase 0 diagram). U0.10, U0.11 and U0.12 run alongside.
4. OQ-1 and OQ-2 are settled (D-58 dated line): `public` stays on the Data API; Edge Functions and CI use supabase-js with the service role key.
5. After each merged unit, tick it in the plan's progress checklist and add a log line, on `main`.
6. Record the D-44 60-day mitigation as a dated line on D-44.
7. Keep `CLAUDE.md`'s Commands section current as units add root scripts (the four root commands landed in U0.1).

## Verification

Each unit's verify line in the plan, plus:

- From a fresh clone: `npm ci`, `npm run lint`, `npm run typecheck`, `npm test` each succeed; the matcher's 13 tests are reported.
- CI is green on `main`.
- The access tests fail when a grant to `anon` is added on purpose (shown once, then reverted).
- The workflow policy check fails on a tag-pinned action (shown once, then reverted).
- `git diff` against the start of the phase shows no change under `packages/matcher/src`, `test` or `fixtures`.

## Exit criteria (from `docs/ROADMAP.md` Phase 0)

- [ ] A fresh clone runs install, typecheck and test with one command each, and CI runs them.
- [ ] The seeded database holds 7 vendors and their products.
- [ ] The anon-key test passes.
- [ ] The stub Edge Function returns a verdict from the matcher.
- [ ] pg_cron and pg_net are enabled.
- [ ] `service_role` can call `claim_jobs` over RPC and the anon key cannot.
- [ ] No custom Postgres LOGIN role exists, and hosted Auth signup is off.
- [ ] No workflow references the service role key outside the reviewed environment.
- [ ] `NOTICE` has no TODO.
- [ ] Each C29 item has a dated result in the docs.
- [ ] The wedge note exists in `docs/research/`.
