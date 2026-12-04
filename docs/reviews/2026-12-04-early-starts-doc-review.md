# Early-starts doc review, 2026-12-04

Scope: the owner's 2026-12-04 early-starts changes to `docs/plans/2026-11-25-v1-dynamic-workflows-plan.md` (DW) and `docs/plans/2026-11-25-v1-execution-plan.md` (EX), in commits 511d6b8, 5fb03a3 and 9361129, and the round-2 fix commit that adds this record.

## Method

Round 1: ce-coherence-reviewer, ce-feasibility-reviewer and ce-adversarial-document-reviewer, all opus. Round 2, on the round-1 fixes: ce-coherence-reviewer (opus). The reviewers did not write the plan changes.

## Round 1 counts

| Reviewer | Total | P1 | P2 | P3 |
|---|---|---|---|---|
| Coherence | 18 | 0 | 6 | 12 |
| Feasibility | 8 | 1 | 5 | 2 |
| Adversarial | 13 | 6 | 5 | 2 |

## The owner's answers (round 1)

- **K1, own-gear session:** held on the first tagged release binary from U4.9 (K-GO tag), after U4.9, U4.11, U4.13 and U4.18 have merged. It counts as run only when its write-up in `docs/pilot/` checks each device's verdict against the owner's own record of what is patched. A known-affected device shown as `not_listed` or `not_affected` is a must-fix and blocks §5a item 8 and OP-4 W7 to W9. It does not count toward the 3 MSP sessions (ADV-1, ADV-3, F4).
- **K2, BG-LAG:** starts when U3.7 has merged and its HQ step enables the publish schedules. No public publishing before U3.7 merges; the first catch-up drain is left out of the 7 days (ADV-13).
- **K3, job hold:** a queue rule owned by U2.12 (`claim_jobs` `p_kinds`), not a U2.1 rule. No worker schedule or invoke on hosted before U2.12's HQ step. U2.1 and U2.3 only enqueue (F1, F2, ADV-4).

## Applied (round 1)

- A1 (ADV-5): units not named in §5a keep their phase dependency; U3.2, U3.4, U3.6, U4.3 and U4.8 deps restated.
- A2 (ADV-2, F5): "Phase 4's code units" defined as U4.1 to U4.9, U4.11, U4.13 and U4.18.
- A3 (ADV-6, ADV-7): U2.13a independence rules, `docs/labels/`, a format test written first, and a stated sampling method.
- A4 (ADV-10): the U2.4 aliases PR fills every field; `kind` and `version_hint` go in the `version_pattern` PR.
- A5 (ADV-11): `NORMALIZER_VERSION` redeploy rule and its U2.12 test.
- A6 (ADV-12): U2.8, U2.10 and U2.11 register new kinds in U3.3's known list in the same PR.
- A7 (ADV-8, F6): U4.2 is Deno-only and merges only with its own `ci.yml` step.
- A8 (ADV-9, F3): U3.1 split into a docs pass (Lane C), a local probe (Lane B's stack slot) and a hosted probe (K-GO, HQ).
- A9 (F7): Lane B rewritten; U1.6 renumbers its migration at merge.
- A10: matcher order U2.8 → U2.11 → U2.10 → U2.13b.
- A11: U2.12 starts when U2.1 merges.
- A12 (F8): the ops-check serial chain covers `ops.refresh_status()` and the `ops-status` function; U2.12 joins it.
- A13: coherence fixes (CP-3, risk table, U2.13b `ci.yml` ownership, §14 edges and sources, Lane A wording, §8 stale lines, CI plan note, §5a amended note). Logged in `nits.md`.

## Not applied (round 1)

- Coherence "Lane A omits U2.7a": wrong; U2.7a merged as #53.
- Coherence "U3.3 must not change the 402-record output is an added constraint": kept, as it is stricter and matches the owner's 2026-12-03 slice test.

## Orchestrator call

K2 (no public publishing before U3.7) and K3 (U3.5 drains the held jobs) clashed, because draining writes public files. The orchestrator moved U3.5's hosted deploy and the drain into U3.7's HQ step: it deploys the worker with U3.5's handlers, drains the held jobs, reads back `failed_jobs = 0` and held = 0, then enables the publish schedules. U3.5 has no hosted deploy of its own.

## Round 2

Verdict READY WITH FIXES: 6 P2 and 4 P3, all fixed in the round-2 commit.

- R2-1, R2-2: U3.5 gate and Verify say it has no hosted deploy; U3.7's HQ step does the deploy, drain and read-back (DW and EX).
- R2-3: no worker deploy from `main` between U3.5's merge and U3.7's HQ step, including §5a item 2's redeploy and U3.11's deploy; a `NORMALIZER_VERSION` redeploy in that gap uses the last commit before U3.5's merge.
- R2-4: the finding said the `ingest-cves` schedule was not enabled. It was wrong: e642c6f enabled it (first hosted run ok, BG-SCHED started). So §5a item 1 stays, CP-4 is marked done, and the EX U1.4 checklist line notes it.
- R2-5: U2.13a's gate is G-DOCS, `npm run lint`, `npm test -w scripts` and K-LABELS, not full G-NODE (which runs the matcher tests).
- R2-6: U2.13a's labeller reads no file under `packages/matcher/`; candidate ids come from the ingested window or the cvelistV5 delta (DW and EX).
- R2-7: §3 HQ row follows D-70: only destructive steps and the K-GO row's items need K-GO.
- R2-8: OP-2 W1 width is 1.
- R2-9: EX U3.5 deps add U3.6.
- R2-10: EX U4.10 Verify counts 3 MSP write-ups plus the owner's own-gear write-up.
- Also: §5a says a lane's order is a start order; a unit waiting on a the owner gate does not hold up the next unit once their files and resources are disjoint.

## Final status

No must-fix or should-fix open.
