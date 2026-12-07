# CI and testing rollout plan

Status: **Accepted (D-60, D-b to D-e decided 2026-11-27; D-f decided by the owner 2026-11-27 as D-64).** D-b to D-e were amended by the panel; where this plan and D-61 to D-63 or the D-58 line disagree, DECISIONS wins. Proposed 2026-11-26. Reviewed the same day by a five-persona panel (feasibility, security, scope, adversarial, coherence) with an independent verifier. The review is in `docs/reviews/2026-11-26-ci-testing-plan-review.md`.

This file adds to `2026-11-25-v1-execution-plan.md` (unit content) and `2026-11-25-v1-dynamic-workflows-plan.md` (execution). It does not replace either. Where it disagrees with `docs/DECISIONS.md`, DECISIONS wins. The decisions it needs are in section 9. The edits it makes to other files are in section 10.

## 1. Why

- **No CI on `main` yet.** PR #12 (U0.2) is open and green. PRs #6 to #11 merged on local gate output and one review each, and the W1 single-reviewer pass missed must-fixes (EP log, 2026-11-26).
- **No repo-level controls.**
  - No ruleset or required checks.
  - No dependency or secret scanning.
  - No workflow lint beyond the U0.8 policy checker.
  - No limit on what the agents' GitHub identity can do.
- **The product fails quietly.** A wrong `not_listed` hides a vulnerability, and a leaked write credential or an inventory leak breaks the product's main promise. Tests must enforce the rules that do not bend (CLAUDE.md rules 1 to 6), not only pass.

## 2. Sources

- **External research, 2026-11-26.** Primary sources are listed in section 12. Items marked **verify** were not confirmed against a primary source; check them before anything depends on them.
- **Repo inventory, 2026-11-26.** Taken at `main` `e8fd474` and PR #12 head `e9e52ba`, from CLAUDE.md, PRD, ARCHITECTURE, ROADMAP, DECISIONS, both plans, `docs/reviews/nits.md`, handoff C and the code.

## 3. Principles

1. **CI is the authority; local gates are a courtesy.** A PR merges only on a green required check.
2. **One required check, with explicit skip rules.**
   - The ruleset requires one aggregator job, `ci-ok`.
   - `ci-ok` passes only if every needed job is `success`. The exception is a named list of jobs that are allowed to be `skipped`.
   - It fails on `failure` or `cancelled`, and on `skipped` for any job not on that list. (Inside `needs.<job>.result`, a job skipped by `if:` reads as `skipped`, not `success`.)
   - The workflow has no `paths:` filter. Conditional work uses job-level `if:` fed by a `changes` job, so required checks are never left pending.
3. **Gates are code in the PR, so a PR can weaken them.** A PR that edits a gate file gets the stricter review (section 4). The gate files are:
   - `.github/**`
   - `scripts/check-*.ts` and their tests
   - `.gitleaks.toml`
   - `biome.json`
   - the root and workspace `package.json` scripts
   - `supabase/config.toml`
   - matcher golden files, pinned counts and labels
4. **Independent oracles for correctness.** Tests the implementer wrote against fixtures the implementer invented only show the code agrees with itself. The matcher's oracles are:
   - real CVE records
   - the labelled set from vendor advisories (D-45, U2.13), labelled by the owner
   - metamorphic properties
5. **Rules become tests.** Each rule that does not bend gets at least one test that fails when the rule is broken (section 6).
6. **No secrets in PR CI.** CI uses the local stack's demo keys only. Hosted checks run on demand or on a schedule, in the `supabase-prod` environment (D-58).
7. **Fail loudly; never retry silently.** No automatic test retries. A flaky test is quarantined the same day, logged in `nits.md` with an owner, and then fixed or deleted with a reason.
8. **Cheap enough for one maintainer.** Linux runners for PR CI, and heavy jobs skipped on docs-only changes. Windows and macOS runners only where the CLI's behaviour differs (Phase 4). Mutation testing runs by hand, not as a gate.

## 4. Merge procedure (target state)

1. Work in `.worktrees/<slug>` from `origin/main`.
2. **Expected behaviour first** (section 4a): write the spec, write tests that fail, then implement until they pass. The code-and-test change stays local until its gates pass.
3. Push. The `pre-push` hook runs `npm run verify` and blocks the push if it fails. Open a **draft** PR from `.github/pull_request_template.md`, with the spec in the body and a link to the CI Red log.
4. CI runs, and `ci-ok` must be green. Fix on the branch; never weaken a test to get there.
5. **Independent review.**
   - One lens checks the spec against the unit's Test scenarios: is every scenario covered, and does every rule the change touches have a negative case?
   - Two adversarial lenses for any PR that touches the matcher, migrations, gate files (principle 3), the CLI's network or file code, or secrets handling.
   - For gate files, one lens confirms that no check was weakened.
   - One lens for other PRs.
   - Reviewers get the diff, not the author's summary.
6. Fix every must-fix and should-fix on the branch. Log nits in `docs/reviews/nits.md`. Write the Independent review section last, with counts per severity.
7. Mark the PR ready and merge it on GitHub with `gh pr merge --merge`, which creates the merge commit G-MERGE asks for.
   - Never merge locally and push.
   - Never pass `--admin`.
   - The ruleset has no bypass (D-60), so a red or pending `ci-ok` stops every merge.
8. After the merge, `main` CI must go green. A red `main` is fixed before anything else merges.

**Docs lane (D-60, decided by the owner 2026-11-27).** Once U0.13 is done, docs commits go through a PR too: branch, push, open the PR **ready, not draft**, then `gh pr merge --auto --merge`. *Changed 2026-12-05 (D-60 dated line): auto-merge is off; the owner merges every PR, and agents do not run `gh pr merge`.*
- GitHub cannot auto-merge a draft. This is the one exception to the global "open PRs as draft" rule.
- `--auto` is allowed only on a PR whose `changes` output is `code=false`. Code and gate-file PRs follow steps 2 to 7.
- Docs PRs need no spec or tests (section 4a does not apply).
- Edits to CLAUDE.md outside "Where we are" and "Commands" are reviewed before merge, like a gate file.
- The agent watches until the PR is merged (`gh pr checks --watch`, then `gh pr view --json state`) before treating the doc as landed. If the PR fails, the agent tells the owner, and the session does not end with the PR still open.
- A docs-only change skips the heavy jobs (`changes` job).
- `ci-ok` then needs about 2 minutes, and the PR merges by itself.
- "Require branch up to date" is off (U0.13), so concurrent docs PRs from two sessions only collide on a real textual conflict.
- A docs PR still runs `secrets-scan`. That closes the hole where handoffs and plans reached `main` unscanned.

## 4a. Expected behaviour first

**Applies to** every PR that changes code, SQL or a gate file. Docs PRs are exempt. A pure refactor states "no behaviour change" in its spec, and the existing tests are its tests.

**Step 1. Write the spec.**
- Before any implementation, the spec goes into the PR body's *Expected behaviour* section. It starts as the unit's Test scenarios.
- Each line is one case: given, when, then, and the test name that will prove it.
- **Positive cases** state what the change must do.
- **Negative cases** state what it must refuse, reject, or report as `unverified`.
- Each rule the change touches (section 6) needs at least one negative case:
  - matcher: unparseable or unknown input → `unverified`
  - input boundaries (CSV, fetched files, console responses): a malformed row → `unverified`, named
  - access: `anon` and `authenticated` denied
  - CLI or web network code: no request outside the allowlist, and no inventory in any request
  - secrets: the key never appears in output, logs or snapshots
- A bug fix's spec names the bug as a negative case, and its test reproduces the bug (DoD item 3).

**Step 2. Write tests that fail, then commit them.**
- Write the tests from the spec.
- For a new module, add a stub that exports the planned signature and throws `not implemented`. The tests then fail on an assertion, not on an import error.
- Run the gate and confirm every new test fails **for the stated reason**.
- Commit the tests, their fixtures and any stub as the first commit on the branch, with the subject `test: <unit> expected behaviour`. The stub is the only source allowed in that commit.

**Step 3. Implement until green, without weakening the tests.**
- Files from the tests commit may change later only in commits whose subject starts `test: fix <name> (<reason>)`. The check is `git log --format=%s <tests-commit>..HEAD -- <those files>`, and every subject it prints must start with `test: fix`.
- The reviewer must accept each fix reason. Weakening a test to get green is a must-fix.
- Deleting a test file is a gate-file-level change (principle 3).

**Step 4. Push only when green.** `.githooks/pre-push` (`#!/bin/sh`, executable bit set in git) blocks the push if a check fails:
- It runs `npm run verify` (lint, typecheck, Node tests, `check-workflows`).
- It refuses to run with uncommitted tracked changes outside the docs class, so the working tree matches the pushed commit.
- It exits 0 with no checks if the pushed range is docs-only (same classifier as `changes`).
- On Windows it retries once, only if the output shows tsx `spawn EPERM` (the G-NODE rule).
- `npm ci` turns it on through a `prepare` script (`git config core.hooksPath .githooks`). The path is relative, so it works in every worktree and in Git Bash. In CI it is harmless, because CI does not push.
- `--no-verify` is never used; the global rule already forbids it.
- The hook does not run DB or Deno tests, which are slow and need Docker. For units that touch `supabase/`, the orchestrator runs G-DB and G-DENO before pushing and pastes the output.
- CI stays the authority. The hook only keeps red code off GitHub.

**Who writes the tests.** For agent-written code, the test author is a different agent from the implementer (global rule: the pass that wrote code is never its only grader). A code unit becomes two subagents.
- **Test stage.** Owns the unit's test files, fixtures and stub, and works from the spec and the interface. If the unit has no interface stated, the test stage proposes one in the stub, and the orchestrator accepts it before the build stage starts.
- **Build stage.** Owns the source, and reads the tests but does not edit them. A test it believes is wrong goes back to the orchestrator as an open question. The orchestrator re-dispatches the test stage, which writes the `test: fix` commit.

**CI check, `tests-first` (U0.2b, Node tests only).** CI enforces "red before green" on the branch's own tests commit, not the base. That avoids moving tests and fixtures onto old code, and it gives the stub its purpose.
- It applies to a PR that changes source under `packages/`, `scripts/` or `supabase/functions/`.
- It finds the tests commit by its subject in `git log --format=%s <base>..HEAD`, checks out that commit, runs `npm ci` and the Node tests, and reads the TAP output.
- It requires that **every test added in that commit fails**, and that none fails on a missing module or file. Such a failure is *inconclusive*, and the check fails.
- At HEAD, the normal `node` job requires everything to pass.
- The CI log of that run is the *Red* evidence. The PR body links to it and does not paste it.
- A PR with no tests commit fails, unless a commit on the branch has a trailer `Tests-First: n/a (<reason>)`. A trailer needs no PR-body parsing and no `edited` trigger.
  - Expected n/a cases: pure refactors, config-only or workflow-only changes, gate-file changes with no runtime behaviour, and dependency bumps.
  - Also n/a (the owner, 2026-12-03): a PR that only adds tests over existing code (U2.14, U2.15). Its new tests pass on today's code, so no tests commit can be red. The PR body pastes a red run of each new test against a deliberately broken throwaway change; that run replaces the CI Red log.
  - SQL-only or Deno-only changes use `Tests-First: manual (G-DB)` or `manual (G-DENO)`, and the PR body pastes that gate's red output.
  - Review checks every n/a reason.
- **Limits.**
  - The check proves the new tests fail before the implementation and pass after it. It does not prove that each test tests its spec line.
  - Review checks each spec line against its test and its failure message in the Red log.

**Negative-case depth.** The section 6 tests, the U2.14 properties and the manual StrykerJS run (Phase 2) check that negative cases really catch broken code. A mutant that survives a unit's tests is a missing negative case.

## 5. Phase 0 units

### U0.2 CI workflow (PR #12, in review)

PR #12 runs handoff C's scope unchanged. It already has `permissions: contents: read`, `persist-credentials: false`, per-job timeouts, and cancel-in-progress on PRs only. This plan does not change PR #12. Everything below lands after it merges.

### U0.2b CI follow-up (sonnet; opus for the security review)

- **Owner:** U0.2's owner. `ci.yml` ownership for Phase 0 extends to this PR.
- **Files:**
  - `.github/workflows/ci.yml`
  - `.github/workflows/weekly.yml`
  - `.github/dependabot.yml`
  - `.github/pull_request_template.md`
  - `.gitleaks.toml`
  - `scripts/check-migrations.ts` and `scripts/check-tests-first.ts`, with tests in `scripts/test/`
  - `.githooks/pre-push`
  - root `package.json` (`verify` and `prepare` scripts only)
- **`ci.yml` changes:**

  | Change | Detail |
  |---|---|
  | `workflow_dispatch` trigger | Manual re-runs |
  | Concurrency | `group: ci-${{ github.event_name == 'push' && github.sha \|\| github.ref }}`. Push runs are never cancelled or replaced. PR #12's `ci-${{ github.ref }}` would replace a pending push run |
  | `changes` job | `git diff --name-only --no-renames` against `github.event.pull_request.base.sha` on PRs and `github.event.before` on push, with `fetch-depth: 0`. `--no-renames` makes a rename list both paths, so moving source into `docs/` cannot look docs-only. Outputs `code` and later `cli`. **Fails safe:** `code=true` unless the base resolves, the diff succeeds, the list is non-empty, and every path is under `docs/**`, is `NOTICE`, or is a `*.md` outside `.github/**` and `packages/**`. `workflow_dispatch`, an all-zeros `before`, or any error gives `code=true` |
  | `if:` on heavy jobs | `node`, `deno` and `db` run only when `changes.outputs.code == 'true'`. A docs PR skips them |
  | `static` job | One runner, always runs, `fetch-depth: 0`, same base rule as `changes`: `check-workflows`; `actionlint` (with shellcheck); `zizmor .github/`; `gitleaks git --log-opts=<base>..<head>` (full history if the base is missing); `scripts/check-migrations.ts` (fails if a migration file that exists at the base commit is modified or deleted, or if two files share a number) |
  | `tests-first` job | PRs only, gated on `changes.outputs.code`: section 4a's check at the branch's tests commit, `fetch-depth: 0`, setup-node 22, `npm ci` at that commit, trailer read with `git log`. `scripts/check-tests-first.ts` holds the logic, with tests in `scripts/test/`. About 2 extra minutes per code PR |
  | `ci-ok` job | `needs:` every job; `if: always()`. Fails on any `failure` or `cancelled`. Accepts `skipped` only for a gated job whose gate output is exactly `'false'` (for example `needs.changes.outputs.code == 'false'`). `changes` itself must be `success` |

- **Tool binaries:**
  - `actionlint`, `zizmor` and `gitleaks` are downloaded at a pinned version.
  - Each sha256 is **hard-coded in `ci.yml`** and checked with `sha256sum -c` before the binary runs. A checksum downloaded at run time would not catch a tampered release.
  - Sources: the release `checksums.txt` for actionlint and gitleaks, and the release asset digest for zizmor (it publishes no checksums file).
  - Dependabot cannot bump these. A monthly manual bump is logged as a recurring item in `nits.md`.
- **gitleaks:**
  - The MIT-licensed CLI. The gitleaks-action wrapper is not used.
  - The allowlist starts **empty**. An entry is added only by exact value, with a comment naming the file that needs it.
  - The first run scans full history once and records the result in the PR.
  - D-61 (2026-11-27): `.githooks/pre-push` also runs gitleaks on the commits being pushed (full history with no upstream) and stops the push on a finding. Session F acknowledged this the same day.
- **Dependabot:**
  - `github-actions` and `npm` (dev dependencies), weekly and grouped.
  - `cooldown` of 7 days, with security updates exempt where the config allows.
  - Security updates on. This moves F-16 into Phase 0.
  - Review uses the code diff, not the changelog: `gh api repos/<owner>/<repo>/compare/<old>...<new>` for an action, and the tarball diff for npm. The tj-actions compromise did not show in any changelog.
  - Dependabot PRs never auto-merge.
- **`weekly.yml`:**
  - `schedule` plus `workflow_dispatch`.
  - Job `scan` has `contents: read` and runs `osv-scanner` (pinned, sha256 hard-coded) on `package-lock.json`, and on `deno.lock` once it exists. Its output is pass or fail only.
  - Job `notify` has `needs: scan`, `if: failure()` and `issues: write`. It runs no third-party code and opens an issue with a fixed body that links to the run. Scanner text never goes into `run:` or into the issue.
  - It is not a PR gate.
- **`npm run verify`:** runs lint, typecheck, test and `check-workflows`.
- **PR template sections:** Why · Expected behaviour (positive and negative cases, each with its test name) · Red (link to the `tests-first` log, or pasted G-DB/G-DENO output) · Green (the `ci-ok` run) · What changed · Files · Success criteria · Risk and rollback · Independent review (counts per severity).
- **PR template checkboxes:**
  - gate files changed?
  - fixture counts or golden rows changed? (explain each)
  - migration added, never edited?
  - decision touched? (dated line)
- **Verify:**
  - Every job is green on the PR.
  - On one throwaway branch:
    - an edited `0001_init.sql` turns `static` and `ci-ok` red
    - a fake key string turns them red
    - `${{ github.event.pull_request.title }}` inside a `run:` turns them red
    - a cancelled job turns `ci-ok` red
    - renaming a matcher source file to `docs/x.md` runs `node`
    - a tests commit with a new test that already passes turns `tests-first` red
    - a tests commit whose new test fails on a missing import turns it red (inconclusive)
    - a source change with no tests commit turns it red, and a `Tests-First: n/a (<reason>)` trailer turns it green
    - a later non-`test: fix` commit that edits a tests-commit file turns it red
  - A failing `npm run verify` blocks `git push` through the hook.
  - A docs-only PR is green with `node`, `deno` and `db` skipped. A `workflow_dispatch` run runs every job.

### U0.13 Repository settings **[the owner]**

Done once in the GitHub UI after U0.2b merges. Each item is read back with `gh api`, and the result is recorded with a docs PR.

1. **Actions → General.** Workflow permissions: read repository contents. Turn off "allow GitHub Actions to create and approve pull requests".
2. **Pull requests.** Allow auto-merge. The docs state no plan limit (checked 2026-11-27). It is off today (`allow_auto_merge: false`).
3. **Ruleset `main`** on the default branch:
   - **empty bypass list**
   - block force pushes
   - block deletion
   - require a pull request with 0 approvals (GitHub does not let an author approve their own PR)
   - require status check `ci-ok`, **pinned to the GitHub Actions app** (integration id 15368, **verify**). Without the pin, anyone with write access can post a fake `ci-ok` commit status through the API
   - "require branch up to date": **off** (each docs push would otherwise make every open PR stale; step 7 of section 4 covers it)
   - no linear history (it conflicts with merge commits)
   - no merge queue
4. **Ruleset `release-tags`** on `refs/tags/v*`:
   - restrict creation, update and deletion
   - empty bypass list
   - until U4.9 defines who creates release tags, nobody can, so a tag push cannot trigger a release build
5. **Environment `supabase-prod`.** Deployment branches: `main` only, selected branches, no tags.
   - Confirmed 2026-11-27: on Free, Pro and Team, required reviewers are only available for public repositories (docs.github.com).
   - D-58's dated line (2026-11-27) sets the gate: `main` only, the no-bypass ruleset, a `check-workflows` allowlist, and the owner dispatches every `supabase-prod` run. Whether rulesets enforce on a user-owned private Pro repo is **verify**; step 8's refused direct push settles it.
6. **Dependabot** alerts and security updates: on.
7. **Agent identity (recommended).** A fine-grained token for the agents' `gh`, limited to this repo:
   - Contents RW, Pull requests RW, Workflows RW, Actions RW (needed for `workflow_dispatch` and re-runs), Issues RW
   - **no Administration and no Commit statuses**
   - so agents cannot edit rulesets, environments or settings, or post statuses, whatever a hook allows
   - The owner keeps the admin account for the UI
   - The token has an expiry date. The owner records the date in the docs lane and renews it before it lapses.
   - **Until this step is done, the controls in this plan guard against mistakes, not against a misbehaving agent.** The agents act as the owner's admin account and could turn any control off through the API.
8. **Verify:**
   - `gh api repos/Doogit/EdgeWatchlist/rulesets` shows both rulesets with empty bypass lists and `ci-ok` pinned to the Actions app.
   - A direct push to `main` is refused.
   - `gh pr merge` on a PR with red `ci-ok` is refused, and so is the same with `--admin`.
   - A forged `ci-ok` status posted through the API does not unblock that PR.
   - A docs PR auto-merges after `ci-ok`.
9. **Break-glass (the owner only).** Use this if CI cannot pass for a reason outside the PR: Actions minutes used up (Pro's default spending limit is $0), a GitHub outage, or a broken tool download.
   1. Set the `main` ruleset's enforcement to Disabled in the UI.
   2. Merge the fix.
   3. Set enforcement back to Active.
   4. Read it back with `gh api`.
   5. Add a dated line to DECISIONS that says what was merged without `ci-ok` and why.

### U0.14 Repo policy checks in `scripts/` (sonnet)

These need no matcher source change, so they fit the Phase 0 freeze on `packages/matcher`. They run through `npm test -w scripts` in the `node` job.

- **Matcher purity tripwire.** This is a regex scan, so it catches accidents, not deliberate evasion.
  - It fails if `packages/matcher/src/**` imports anything except relative `./*.ts`.
  - It fails if the source contains any of these:
    - `fetch`, `XMLHttpRequest`, `WebSocket`
    - `Deno.`, `process.`, `require(`, `import(`, `globalThis[`, `node:`
    - `Date`, `Math.random`, `crypto`
    - `localeCompare`, `toLocale`, `Intl`
  - It fails if `packages/matcher/package.json` gains `dependencies`.
  - It supports rule 1 (offline, dependency-free, locale- and clock-independent).
- **Catalog lint** of `catalog/vendors/*.json`:
  - checks the shape
  - checks that slugs are unique
  - checks that aliases are unique within a vendor and do not collide across vendors
  - names the failing file
- **Verify:** each check has a failing fixture and passes on the real tree.

Not included:
- **A lint warning ratchet.** The 13 warnings are tracked by nits.md (#12 `biome.json` row) and end in Phase 2 with `--error-on-warnings`.
- **A root-copy check.** the owner's open re-sync-or-retire decision is in nits.md.

**Phase 0 exit.** U0.2b, U0.13 and U0.14 join the exit criteria: `ci-ok` is required on `main` with no bypass, and the checks above pass (section 10).

## 6. Rules that do not bend → enforcing tests

| Rule | Test that fails when it breaks | Owner | Status |
|---|---|---|---|
| 1 No model in the verdict path; deterministic, dependency-free, offline | Purity tripwire (U0.14). Determinism property: the same input, run twice and with the rules shuffled, gives identical verdicts (U2.14). From Phase 2, the fixtures regression also runs under Deno | U0.14, U2.14 | New |
| 2 Never fail silently | Existing "never silently dropped" test and the zero-`unparsed` guard. U2.13 property check. U4.4 row errors become `unverified` | Matcher, U2.13, U4.4 | Partly built |
| 2b No wrong `not_listed` on records that parse cleanly | **Labelled-record regression gate** (U2.13, D-c): CI fails if any labelled-`affected` record that is `affected` or `unverified` on `main` becomes `not_listed` or `not_affected`, unless it is on the dated, expiring exception list, with each entry approved by the owner himself (D-63) | U2.13 | New |
| 3 Inventory never leaves the user | CLI canary, network recorder and no-network run (U4.11). Browser egress and CSP tests (U6.6). Secret redaction (U4.7, U5.2). gitleaks on every PR, docs PRs included (U0.2b) | U4.11, U6.6 | New |
| 4 Deny by default | U0.6 pgTAP. **Added:** every `public` table has RLS on and zero policies. `claim_jobs` is executable by `service_role` only. U3.2 bucket write test | U0.6 | Add 2 assertions |
| 5 Fetched data is data | U1.4 `javascript:` drop, U3.7 hostile record, U4.7 formula and name fixtures, U6.1 CSP. **Added:** a lint ban on `innerHTML`, `dangerouslySetInnerHTML`, `eval` and `new Function` in `apps/web` and `packages/cli` | U4.7, U6.1 | Add lint rule |
| 6 Data contract (D-47) | U3.4 schemas. **Added:** two-way compatibility. New output must validate against every frozen 1.x schema, and frozen 1.x samples must validate against the new schema. Unknown fields and enum values are tolerated, except in the verdict path, where they become `unverified` | U3.4 | Add to U3.4 |
| Service role key scarce (D-58) | U0.8 checker. U0.13 read-only default token, `supabase-prod` limited to `main`, agent token without admin rights. U4.9 and U6.1 scans for the key's name and the JWT `role` claim pattern | U0.8, U0.13 | Built, plus settings |
| Release integrity | U0.13 tag ruleset. U4.9 release job: no caches, `--frozen` lock, publish-job-only `contents: write` and `id-token: write`, zizmor | U0.13, U4.9 | New |

## 7. Additions to later phases

Each item goes into the named unit's Test scenarios when its phase prompt is written. Every `ci.yml` change has a named owner; section 10 lists the ownership change.

**Phase 1**
- **U1.2:** the `static` job's migration check applies.
- **U1.8 ops check:**
  - The staleness rule is a pure function with an injectable clock.
  - Unit tests cover fresh, stale, missing and unparseable status files. Missing and unparseable fail closed.
  - Every scheduled workflow has `workflow_dispatch` and a separate `notify` job that opens an issue on failure (the `weekly.yml` pattern). That issue is the alert channel.
- **U1.4 and U1.6:** each test runs the same recorded batch twice from the same cursor and compares table state, against the local stack through `test:db`.

**Phase 2** (matcher changes allowed)
- **U2.6, normalizer version check (output-based).**
  - A test in `packages/matcher/test` re-normalises the 402 fixture records.
  - It compares a sha256 of the serialised rules with a checked-in `{ normalizer_version, rules_sha256 }` file.
  - If the hash changes and `NORMALIZER_VERSION` does not, the test fails.
  - It needs no path list or PR-body escape, and it catches changes made through `compare.ts`.
  - It runs in the `node` job, so it needs no `ci.yml` edit.
- **U2.13 labelled-record regression gate** (D-c, section 6 row 2b).
  - Per-vendor rates stay report-only (D-45).
  - The per-record gate fails CI.
  - U2.13 owns Phase 2's `ci.yml` changes.
  - 2026-12-04: U2.13 split; the gate and the `ci.yml` step are U2.13b's (overlay §5a).
- **U2.14 matcher properties** (new, opus).
  - fast-check as a matcher **devDependency** (D-b).
  - Properties:
    - version compare is a total order (antisymmetric, transitive)
    - padding equivalence (`1.2` vs `1.2.0`) behaves as each vendor profile says
    - normalise is idempotent
    - rule order never changes a verdict
    - adding a rule for a disjoint range never turns `affected` into anything else
    - unparseable input is always `unverified`
  - Fixed seeds in CI. A failing seed becomes a named regression fixture.
- **U2.15 per-record golden verdicts** (new, sonnet).
  - The fixtures regression also writes one verdict per (record, sample device) to a checked-in golden file and prints the changed rows.
  - Aggregate counts can hide changes that cancel out.
  - A changed golden row is a gate-file change (principle 3) and needs an explanation in the PR body.
- **Lint:** one PR fixes the 13 matcher warnings and adds `--error-on-warnings`, which closes the nits.md row.
- **Mutation testing:** one manual StrykerJS run (command runner) after U2.14. Surviving mutants become test tasks. It is not a gate.

**Phase 3**
- **U3.4.**
  - Ajv (draft 2020-12) lives in `scripts/`, never in the matcher.
  - Frozen schemas go in `schemas/v1/`.
  - Add the two-way compatibility test.
  - U3.4 also owns the CLI output schema.
  - U3.4 owns Phase 3's `ci.yml` changes.
- **U3.5:** each hash in `index.json` equals the sha256 of its file; `seq` only increases; `withdrawn` records stay.

**Phase 4** (the Phase 4 prompt names the `ci.yml` owner; default U4.2)
- **`cli` job:** `deno check`, `deno test` and `deno lint` in `packages/cli`, with `deno.lock` committed and `--frozen`. Gated on `changes.outputs.cli`.
- **U4.11 privacy tests** (new, opus):
  - **Deno permissions as the first oracle.** CLI tests run without `--allow-net` except the sync tests, which get `--allow-net=127.0.0.1`.
  - **No-network run.** CSV in, results out, inside a network namespace: `sudo unshare -n -- sudo -u runner …`. Ubuntu 24.04 blocks unprivileged user namespaces. The test first confirms the namespace has no route.
  - **Network recorder.** `sync` runs against a local HTTP server. Allowed traffic is whole-file GETs of allowlisted paths only, with no query strings, and a `User-Agent` that carries only the CLI version.
  - **Canary.** A unique string in the inventory fixture must not appear in any recorded request, log, error, snapshot, or file outside the user's folder.
  - **One network module.** A lint fails on any `fetch(` outside the sync module.
- **`cli-windows` job.**
  - Runs `deno test` for `packages/cli` on `windows-latest`.
  - Gated on `changes.outputs.cli` and on `ci-ok`'s allowed-skip list.
  - Covers the EPERM and EBUSY retries, `%LOCALAPPDATA%` paths and atomic writes (U4.6).
  - The Unix 0600 and 0700 tests run in the Linux job.
- **U4.9 release.**
  - Smoke-test each binary on its own OS runner: `--version`, then the sample CSV against golden output.
  - Build twice and compare hashes once, and record the result. Do not promise reproducible builds.
  - No `cache:` in setup steps and no `actions/cache`.
  - `contents: write` and `id-token: write` on the publish job only.
  - Artifact attestations on a private repo may need a higher plan. If they are not available, sign `SHA256SUMS` with cosign keyless, which needs a dated D-51 line. Checked 2026-12-06 (PR #70): attestations on a user-owned private repo need Enterprise Cloud; the attest job is skipped while the repo is private, and U4.9b decides between a public repo and another signature (D-51, 2026-12-06).
  - step-security harden-runner is **verify**: its free tier on a private repo, and what job telemetry it sends to its service. The fallback is to run the build step inside a no-network namespace once dependencies are fetched.

**Phase 5**
- **U5.3:** contract tests on recorded, scrubbed responses. A test fails if any fixture holds a string shaped like the API key. CI makes no live console calls.

**Phase 6** (U6.1 owns the `web` job)
- **U6.6 browser tests** (new, sonnet). Playwright, Chromium only, on `vite preview`:
  - the sample inventory renders verdicts with no console errors
  - `page.route` fails on any request that is not a GET to the same origin or the data host, or that carries the canary
  - the CSP header from `_headers` is asserted
  - the coverage page renders with JavaScript off
  - the browser and the CLI give the same verdicts (U6.3)

## 8. Cost

- Pro includes 3,000 Actions minutes a month for private repos. Windows uses minutes at 2× and macOS at 10× (**verify** all three figures).
- **Billed minutes per run** (each job rounds up to a whole minute):

  | Run type | Jobs | Minutes |
  |---|---|---|
  | Code PR | changes 1 + static 1 + node 2 + deno 1 + db 4 (**verify** from PR #12's runs) + ci-ok 1 | about 10 |
  | Docs PR | changes 1 + static 1 + ci-ok 1 | about 3 |
  | Push to `main` after a merge | same as the PR it merged | 3 to 10 |

- **Monthly estimate:**
  - 40 code PR pushes and 40 docs PRs, each followed by a `main` run: about (40 × 10 + 40 × 3) × 2 ≈ 1,040 min.
  - Dependabot adds about 8 code-type runs a month: about 80 min.
  - Total about 1,100 min, roughly a third of the allowance.
- Phase 4 adds the Windows leg (2×) and release runs. Both are gated.
- U0.2b records real figures in `docs/COSTS.md`.

## 9. Decisions needed

| ID | Question | Recommendation | Why |
|---|---|---|---|
| D-a | **Decided (the owner, 2026-11-27): D-60.** Does the docs lane go through PRs, and does G-MERGE move to GitHub-side merges? | **Yes.** Docs PRs open ready and auto-merge on `ci-ok`. No ruleset bypass at all. Every merge is `gh pr merge --merge` on GitHub; the local `--no-ff` merge and push (OD-3) is dropped | The agents' `gh` identity is the owner's admin account. Any "Always" bypass therefore lets every agent push anything to `main`, and a hook on `--admin` does not cover `git push` or `gh api`. The cost is about 2 minutes per docs commit. **The owner decides**, because it changes his global CLAUDE.md wording ("updated on `main` in place"; "open PRs as draft" gets a docs-PR exception) and his closed OD-3 |
| D-b | **Decided (panel, 2026-11-27): [D-62](../DECISIONS.md), amended:** exact pin, `src` import guard, fixed seed; dated line on D-27. Add fast-check as a matcher devDependency? | **Yes** | Rule 1 is about the runtime. Dev-only tooling keeps the shipped matcher dependency-free |
| D-c | **Decided (panel, 2026-11-27): [D-63](../DECISIONS.md), amended:** baseline `affected` or `unverified` on `main`; expiring entries; the owner's own approval quoted, which guards against mistakes only; dated line on D-45. Should one labelled record regressing from `affected` fail CI? | **Yes**, with a dated exception list. An entry is valid only if the owner approves it in a PR comment that the Independent review section links to | D-45 makes the 95% rate a reported figure, not a launch gate. A per-record regression gate does not contradict that. Agents commit as the owner, so authorship cannot prove an entry is his; his own comment on the PR is the check |
| D-d | **Decided (panel, 2026-11-27): [D-61](../DECISIONS.md), amended:** gitleaks also runs in `.githooks/pre-push`. Which secret scanner? | **gitleaks CLI** (MIT, no licence key) | GitHub secret scanning is not available for a user-owned private Pro repo at any price (docs.github.com, 2026-11-27). Push protection there is still **verify** |
| D-e | **Decided (panel, 2026-11-27): dated line on [D-58](../DECISIONS.md), amended:** confirmed that Pro has no required reviewers; `ci-ok` is an automated check, not a review; `check-workflows` allowlists `supabase-prod` workflows before H3; agents never dispatch them. What does `supabase-prod` mean if required reviewers are not available on private Pro? | Deployment branch `main` only, plus the no-bypass `main` ruleset, recorded as a dated D-58 line | "Reviewed environment" would otherwise promise a control that does not exist |
| D-f | **Decided (the owner, 2026-11-27): [D-64](../DECISIONS.md).** Should agents use a fine-grained token without admin rights? | **Yes** (U0.13 step 7) | It is the only preventive control on what agents can do to settings. Everything else detects after the fact |

Once each one is settled, it becomes a dated line in `docs/DECISIONS.md` (rule 8). Per the project rule, D-b, D-c and D-e can go to the panel. D-a and D-f change how the owner's own accounts and workflow behave, so they go to the owner.

## 10. Edits to other files, made when the decisions settle

| File | Edit |
|---|---|
| `docs/plans/2026-11-25-v1-dynamic-workflows-plan.md` §1 | Docs lane row: PR plus auto-merge (D-60). G-MERGE: merge on GitHub only, no local `--no-ff` push, no `--admin`. Unit row: "one unit = one subagent" becomes "one code unit = two subagents": a test stage (spec, failing tests, fixtures, stub) and then a build stage (source only; tests read-only, and a wrong test goes back as an open question), per section 4a. The orchestrator commits the tests first and checks they are unchanged before pushing |
| Same, §2 | The dispatch header gains a "Spec" line (positive and negative cases) for the test stage. The build stage's guardrail adds "do not edit the committed tests" |
| `CLAUDE.md` | "Definition of done" gains: expected behaviour written first, Red and Green output in the PR. After U0.13: the docs lane goes through auto-merge PRs (D-60) |
| Same, §3 shared resources | `ci.yml` owners: U0.2 (PR #12), then U0.2b (Phase 0), U2.13 (Phase 2), U3.4 (Phase 3), the Phase 4 prompt (default U4.2), U6.1 (Phase 6). U2.6's version check needs no `ci.yml` edit |
| Same, OP-0 and the Phase 0 map | Add U0.2b, U0.13 and U0.14. U0.2b depends on U0.2. U0.13 depends on U0.2b. U0.14 depends on U0.1. F-16 moves into Phase 0 (U0.2b) |
| `docs/plans/2026-11-25-v1-execution-plan.md` | Phase 0 exit gains: `ci-ok` required on `main` with no bypass; U0.14 checks pass. Add units U0.2b, U0.13, U0.14, U2.14, U2.15, U4.11 and U6.6. Add the U0.6 assertions and the U2.6, U2.13, U3.4, U3.5, U4.9 and U5.3 test scenarios from sections 6 and 7 |
| `docs/handoffs/2026-11-26-phase-0-session-c-ci.md` | No edit. PR #12 is in flight under it. U0.2b gets its own handoff |
| `docs/DECISIONS.md` | Dated lines for D-a to D-f once they are settled. D-58 for D-e |
| `CLAUDE.md` "Where we are" | Points to this plan once it is accepted |

## 11. Rollout order and checks

| Step | Unit | Check |
|---|---|---|
| 1 | PR #12 (U0.2) merges as is | `gh run list -b main -L 1` shows CI green |
| 2 | Settle D-a to D-f; apply section 10 | Dated lines in DECISIONS; plan edits on `main` |
| 3 | U0.2b | Every job green; every red demo in U0.2b's Verify list, the docs-only demo and the pre-push demo recorded |
| 4 | U0.13 **[the owner]** | Read-backs show both rulesets with empty bypass lists; direct push refused; a red PR cannot merge; a docs PR auto-merges |
| 5 | U0.14 | Each check fails its fixture and passes on the tree |
| 6 | U0.6 (session D) | The two added assertions pass |
| 7 | Phases 1 to 6 | Section 7 items folded into each phase prompt |

Until step 4, the docs lane stays as it is today: direct commits to `main` with no ruleset. No bypass ever exists, so this window adds no new exposure.

## 12. Sources

- GitHub plans: https://docs.github.com/en/get-started/learning-about-github/githubs-plans
- Rulesets, creating and bypass: https://docs.github.com/en/repositories/configuring-branches-and-merges-in-your-repository/managing-rulesets/about-rulesets · https://docs.github.com/en/repositories/configuring-branches-and-merges-in-your-repository/managing-rulesets/creating-rulesets-for-a-repository
- Required checks and skipped jobs: https://docs.github.com/en/repositories/configuring-branches-and-merges-in-your-repository/managing-protected-branches/troubleshooting-required-status-checks
- `needs` context results: https://docs.github.com/en/actions/reference/workflows-and-actions/contexts
- Concurrency: https://docs.github.com/en/actions/how-tos/write-workflows/choose-when-workflows-run/control-workflow-concurrency
- Token permissions: https://docs.github.com/en/actions/security-for-github-actions/security-guides/automatic-token-authentication
- Pwn requests: https://securitylab.github.com/resources/github-actions-preventing-pwn-requests/
- Dependabot for actions: https://docs.github.com/en/code-security/dependabot/working-with-dependabot/keeping-your-actions-up-to-date-with-dependabot
- Dependency review needs Code Security on private repos: https://docs.github.com/en/code-security/supply-chain-security/understanding-your-software-supply-chain/about-dependency-review
- Scheduled workflow 60-day rule: https://docs.github.com/en/actions/managing-workflow-runs-and-deployments/managing-workflow-runs/disabling-and-enabling-a-workflow
- Artifact attestations: https://docs.github.com/en/actions/concepts/security/artifact-attestations
- zizmor: https://docs.zizmor.sh/
- actionlint: https://github.com/rhysd/actionlint
- gitleaks: https://github.com/gitleaks/gitleaks
- osv-scanner: https://google.github.io/osv-scanner/
- Supabase testing: https://supabase.com/docs/guides/local-development/testing/overview
- pgTAP: https://supabase.com/docs/guides/local-development/testing/pgtap-extended
- Deno testing: https://docs.deno.com/runtime/fundamentals/testing/
- Deno permissions: https://docs.deno.com/runtime/fundamentals/security/
- fast-check: https://fast-check.dev/
- StrykerJS: https://stryker-mutator.io/docs/stryker-js/configuration/
- Ajv: https://ajv.js.org/
- Playwright network: https://playwright.dev/docs/network
- CSP: https://developer.mozilla.org/en-US/docs/Web/HTTP/Guides/CSP
