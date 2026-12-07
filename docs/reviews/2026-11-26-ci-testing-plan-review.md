# Review: CI and testing rollout plan (2026-11-26)

- **Document:** `docs/plans/2026-11-26-ci-testing-plan.md`
- **Panel:** five lenses ran in parallel, each given the plan and the repo but not the author's reasoning.
  - feasibility (opus)
  - security (opus)
  - scope (sonnet)
  - adversarial premise (opus)
  - coherence (sonnet)
- **Verifier:** an independent skeptic (opus) re-checked every must-fix and should-fix, merged duplicates and re-graded severity.
- **Second pass:** a fresh re-review checked the revision (section 3).

## 1. Counts

| | Count |
|---|---|
| Raw findings | 56 (46 must or should, 10 nits) |
| Confirmed after verification | 3 must-fix · 15 should-fix · 9 downgraded to nit |
| Rejected | 19 (15 duplicates, 4 on the merits) |
| Unverified nits | 10 |

## 2. Confirmed findings and how the plan resolves them

The root cause behind #1, #4 and seven of the duplicates: the agents' `gh` identity is the owner's admin account. Any "Always" ruleset bypass is therefore held by every agent, and a hook on `--admin` does not cover `git push` or `gh api`.

| # | Sev | Finding | Resolution in the plan |
|---|---|---|---|
| 0 | must | `ci-ok` "not success fails" goes red on every expected skip, because `needs.<job>.result` is `skipped` | Principle 2 and U0.2b: fail on `failure` or `cancelled`. Accept `skipped` only for jobs gated on `changes`, and only if `changes` succeeded |
| 1 | must | `main-guard` checked commit parent counts: it flags every PR's own commits and passes a local `--no-ff` merge that was pushed directly | `main-guard` is removed. All changes go through PRs with no bypass (D-a). The fallback spec uses `--first-parent` and an API check for PR merges |
| 4 | must | "Never `--admin`, nothing overrides it" depends on a client flag, while the agents' identity is the bypass actor | No bypass at all (D-a). Agent token with no Administration permission (D-f). Section 4 step 6 drops the claim |
| 2 | should | `ci-${{ github.ref }}` concurrency replaces pending push runs on `main` | The push group is keyed by `github.sha` (U0.2b) |
| 3 | should | One ruleset cannot have both "no bypass" and an admin bypass | Both rulesets have an empty bypass list |
| 5 | should | "Require up to date" plus frequent docs pushes forces PRs to keep chasing `main` | Turned off; section 4 step 7 covers it |
| 6 | should | Migration and gitleaks checks have no base ref or fetch depth | `changes`/`static` use `fetch-depth: 0` with PR `base.sha` or push `before` |
| 7 | should | Docs-lane commits were never secret-scanned | Docs go through PRs, and `static` runs gitleaks on PRs and pushes |
| 12 | should | `supabase-prod` protection is never set; required reviewers may be Enterprise-only on private repos | U0.13 step 5 (deployment branch `main`), D-e (dated line on D-58), **verify** |
| 13 | should | Gates are defined by the PR's own code | Principle 3 gate-files set, two-lens review with a "no check weakened" lens, template checkbox |
| 14 | should | Binary checksums fetched at run time prove nothing; osv-scanner was unpinned | Hard-coded sha256 literals for all four tools, with a monthly manual bump |
| 16 | should | Dependabot review read the changelog, and no cooldown was set | Review the code compare diff; 7-day cooldown |
| 18 | should | Release path: tags unprotected, caches allowed, permissions unset | `release-tags` ruleset (U0.13 step 4); U4.9 no caches, publish-only write permissions |
| 30 | should | The labelled set never blocks a merge, so a clean-parse `not_listed` regression can merge | Per-record regression gate with a the owner-edited exception list (D-c, section 6 row 2b) |
| 34 | should | The path-based `NORMALIZER_VERSION` check misses `compare.ts`, and the PR-body escape is self-serve | Output-based check: rules hash vs version file, with no escape |
| 38 | should | U4.10 and U6.4 were already taken | Renamed U4.11 and U6.6 (U6.5 is taken too) |
| 40 | should | New `ci.yml` changes had no owner; OP-0 and the Phase 0 exit were not updated | Section 10 lists the owner per phase and the edits to OP-0 and the exit |
| 41 | should | The plan settled the root-copy question for the owner | Root-copy check dropped; stays with the owner's open nit |
| 8 | nit | `unshare -rn` is blocked on Ubuntu 24.04 | `sudo unshare -n`, a route check first, and Deno permissions as the first oracle |
| 9 | nit | Job-level `if:` cannot see changed paths | `changes` job |
| 15 | nit | A job with `issues: write` ran third-party code | `scan` and `notify` split, with a fixed issue body |
| 21 | nit | Too many one-minute jobs and too much hash upkeep | Folded into one `static` job |
| 24 | nit | Ratchet magic number; purity regex was easy to bypass | Ratchet dropped (the nits.md row covers it); purity described as a tripwire, with its list extended |
| 35 | nit | Purity ban list missed clock, randomness and locale APIs | Added; fixtures also run under Deno from Phase 2 |
| 42 | nit | Two descriptions of the ratchet | Moot (ratchet dropped) |
| 43 | nit | F-16 timing moved without saying so | Stated in U0.2b and section 10 |
| 44 | nit | Docs allowlist incomplete | Moot under D-a; the fallback lists its paths |

**Unverified nits, all applied:**
- zizmor uses the release asset digest.
- gitleaks licence wording corrected.
- Empty gitleaks allowlist.
- PR-body injection is moot: the output-based check has no PR-body escape.
- harden-runner marked **verify**, including what telemetry it sends.
- Cost model now counts `main` runs and Dependabot runs and gives the allowance.
- Panel-eligible decisions marked.
- Rollout window is moot: no bypass ever exists.
- Inventory SHA updated.
- Handoff C is left unchanged, because PR #12 is in flight under it.

**Rejected on the merits:**
- #22: the 60-day rule applies to public repos only.
- #23: a scope opinion. The new units are named and each has a reason.
- #25: the two-lens rule is existing project policy.
- #26: a grab bag. The local gate is a courtesy by design, and `deno.lock` is already handled in Phase 4.

No nits remain open, so `docs/reviews/nits.md` needs no entry.

## 3. Second pass

A fresh adversarial reviewer (opus) was given the revision and section 2's findings.

**Result:** 22 of the 27 confirmed findings resolved, 4 partly resolved, all 10 unverified nits resolved. It also found new issues: 3 must-fix, 4 should-fix, 2 nits. Everything below was applied to the plan the same day.

| # | Sev | Finding | Resolution |
|---|---|---|---|
| N1 | must | `git diff --name-only` detects renames by default, so a source file renamed into `docs/` looks docs-only and skips every heavy job | `--no-renames`, plus a rename demo |
| N2 | must | A missing base or an empty diff (`workflow_dispatch`, a failed fetch) failed open | `changes` fails safe to `code=true`. `ci-ok` accepts `skipped` only when the gate output is exactly `'false'` |
| N4 | must | A required check with no app pin accepts a commit status posted through the API | `ci-ok` pinned to the GitHub Actions app (**verify** the id). The D-f token has no Commit statuses permission. A forged-status verify step |
| N3 | should | `*.md` included `.github/pull_request_template.md`; `--auto` was not restricted to docs PRs | `.github/**` and `packages/**` excluded from the docs class. `--auto` only when `code=false`. CLAUDE.md rule edits are reviewed |
| N5 | should | With no bypass there was no recovery procedure | Break-glass steps (U0.13 step 9) |
| N6 | should | Drafts cannot auto-merge; a failed docs PR could sit unnoticed | Docs PRs open ready; the agent watches until merged and reports a failure |
| N7 | should | Replacing `--no-ff` edits the owner's closed OD-3 | Folded into D-a, which the owner decides |
| #6 (partly) | should | `static` had no fetch depth | `fetch-depth: 0` and the base rule on `static` |
| #4 (partly) | must | Agents still act as the owner's admin account until D-f | Stated in U0.13 step 7: until then, the controls guard against mistakes, not against a misbehaving agent |
| #13 (partly) | should | Docs auto-merge could carry gate files | Resolved by N3 |
| #30 (partly) | should | Commit authorship cannot prove a "the owner-edited" exception list entry is the owner's | D-c: an entry is valid only with the owner's own PR comment linked from the review section |
| N8 | nit | Actions read cannot dispatch or re-run; token expiry | Actions RW; expiry date recorded and renewed |
| N9 | nit | "Dismiss stale approvals" does nothing with 0 approvals | Dropped |

## 4. Section 4a review (2026-11-27)

The owner accepted docs PRs (D-60) and asked for expected-behaviour tests to be written before the change, with a push only when they pass. Section 4a was added for this. One feasibility reviewer (opus) checked it. All of the findings below were applied.

| Sev | Finding | Resolution |
|---|---|---|
| must | Red-on-base breaks on fixtures and dependencies the tests need that are absent on base | The check runs at the branch's own tests commit, not at base |
| must | The stub can't help a check that runs against base | Same fix: the stub is in the tests commit the check runs |
| must | The check had no runtime for SQL or Deno tests | Scoped to Node tests. SQL and Deno changes use `Tests-First: manual (G-DB/G-DENO)` with pasted output |
| must | "At least one fails" let one trivial test satisfy the gate | **Every** test added in the tests commit must fail. A missing module or file is inconclusive and fails the check. Review matches each spec line to its test |
| should | Deleted tests were undefined | A deletion is a gate-file-level change |
| should | "diff empty" contradicted `test: fix` commits | Tests-commit files may change only in `test: fix` commits, checked with `git log` |
| should | A PR-body escape needed the `edited` trigger, which re-runs all of CI | The escape is a commit trailer read with `git log`; no `edited` trigger |
| should | The hook would block docs pushes from the main checkout | The hook exits 0 for a docs-only range |
| should | Windows tsx EPERM false fails would block pushes | The hook retries once on EPERM only |
| should | Split vs "one unit = one subagent": who owns the stub, a wrong test, no interface | The test stage owns the stub, and the orchestrator re-dispatches it. The section 10 edit reads "two subagents" |
| nit | Hook shebang and executable bit; working tree vs pushed commit | Stated. The hook refuses a dirty tracked tree outside docs |
| nit | Gate-file and config PRs will routinely use the escape | The expected n/a cases are listed |
| nit | "four red demos" | Now reads "every red demo in the Verify list" |
| nit | Manual Red pasting adds friction | The CI log is the Red evidence, and the PR links to it |

**Final counts (sections 1 to 3):** 3 + 3 must-fix, 15 + 4 should-fix and 9 + 2 + 10 nits found over both passes. All of them are fixed in the plan, or are moot under D-a with the reason given above. Nothing is open except the **verify** items the plan names and decisions D-a to D-f.

## 5. Decision panel for D-b to D-e (2026-11-27)

- **Panel:** one Workflow, four personas in parallel, all opus: security, maintainer cost, project rules (rules 1, 2 and 8), adversarial premise. Each was given the decision rows, the plan's reasons and the files they touch, and no author opinion.
- **Synthesiser:** one opus agent. It decided each item by majority, except where a minority cited a primary source.
- **Docs checks:** the security and adversarial personas fetched docs.github.com ("Deployments and environments" reference, "Managing environments for deployment", "About secret scanning").

| Item | Votes (security · maintainer · rules · adversarial) | Outcome | Recorded | Dissent |
|---|---|---|---|---|
| D-b fast-check | amend · amend · amend · amend | Amend: exact pin, Dependabot only, `src` import guard in U0.14, fixed seed and bounded runs | D-62, D-27 line | Maintainer wanted a scheduled random-seed run; left out as extra scope |
| D-c labelled-set gate | amend · accept · amend · amend | Amend: baseline `affected` or `unverified` on `main`; expiring entries; list missing or expired fails; active entries printed; the owner's own approval quoted, stated as a mistake-guard, because agents post as their account | D-63, D-45 line | Adversarial wanted to compare against the label alone; rejected, because that would gate the rate D-45 keeps report-only |
| D-d secret scanner | amend · amend · accept · amend | Amend: gitleaks also in `pre-push`, to prevent leaks, not only detect them. The plan's reason was wrong: secret scanning is not even a paid option on a user-owned private Pro repo | D-61 | Rules lens wanted the **verify** marker kept; the fetched docs settle it. Maintainer wanted a quarterly sha256 bump; the monthly cadence stands |
| D-e `supabase-prod` | amend · accept · amend · amend | Amend: premise confirmed (no required reviewers on private Pro). `ci-ok` with 0 approvals is not a review; `check-workflows` allowlist before H3; agents never dispatch `supabase-prod` workflows | D-58 line | Maintainer accepted as written: a reviewer would only be the owner approving their own account |

**Still verify:** push protection on a user-owned private Pro repo (D-61); whether rulesets enforce on a user-owned private Pro repo (D-58 line; U0.13 step 8 settles it).

**Follow-up work the panel created:** the `check-workflows` `supabase-prod` allowlist (before H3; no owner yet, since U0.8 is merged), and the gitleaks pre-push step in U0.2b (session F acknowledged it).
