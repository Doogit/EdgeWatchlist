# Review nits log

Every nit from a PR review, so none is lost in a PR body or a review digest (CLAUDE.md, 2026-11-26). Status is `open`, `fixed (<PR or commit>)`, `moot (<reason>)` or `won't fix (<reason>)`.

| Date | PR | File | Nit | Status |
|---|---|---|---|---|
| 2026-11-25 | #6 U0.4 | `supabase/migrations/0002_platform.sql` | On PG17, `postgres` cannot `set role ops` (CREATEROLE gives ADMIN without SET) | moot (ops role removed, #9) |
| 2026-11-25 | #6 U0.4 | `supabase/config.toml` | `[db.seed]` enabled with no `seed.sql`, so every reset warns | fixed (#9) |
| 2026-11-25 | #7 U0.8 | `scripts/check-workflows.ts` | A mistyped explicit dir argument passes with "checked 0 files" | fixed (#10; raised to should-fix) |
| 2026-11-25 | #7 U0.8 | `scripts/check-workflows.ts` | `OPS_DB_URL` matched case-sensitively | moot (no `*DB_URL*` secret allowed, #10) |
| 2026-11-25 | #8 U0.9 | `supabase/functions/matcher-stub/case.ts` | Embedded only 1 of 3 `affected` entries of CVE-2026-13050 | fixed (#11; new record, whole array) |
| 2026-11-25 | #8 U0.9 | `supabase/functions/matcher-stub/index.ts` | `index.ts` covered by `deno check`, not by the test | won't fix (stub removed by U1.5) |
| 2026-11-25 | #8 U0.9 | `deno.json` | Deno 2.8.1 pin not recorded; Deno has no field for it | open (pin in CI with `setup-deno`, U0.2) |
| 2026-11-26 | #6 U0.4 | `supabase/migrations/0002_platform.sql` | ops role had no connection limit, statement_timeout or read-only default; had TEMP | moot (ops role removed, #9) |
| 2026-11-26 | #6 U0.4 | `supabase/migrations/0002_platform.sql` | Comment said `postgres` cannot alter roles it created (wrong on PG16+) | moot (comment removed with the role, #9) |
| 2026-11-26 | #6 U0.4 | `supabase/config.toml` | Local pooler is off, so Supavisor login was never tested locally | moot (no custom login role, #9) |
| 2026-11-26 | #6 U0.4 | `supabase/migrations/0002_platform.sql` | Comment said new roles "inherit" the net grants; they are PUBLIC grants, and http_get/http_post are not PUBLIC | fixed (#9) |
| 2026-11-26 | #6 U0.4 | hosted project | Hosted pg_net ACL on `net.*` not yet compared with the local stack (pg_net 0.20.4) | open (read back at H1) |
| 2026-11-26 | #7 U0.8 | `scripts/check-workflows.ts` | False positive on bash `${secrets[@]}` in `run:` | fixed (#10) |
| 2026-11-26 | #7 U0.8 | `scripts/check-workflows.ts` | Environment names compared case-sensitively | fixed (#10) |
| 2026-11-26 | #7 U0.8 | `scripts/check-workflows.ts` | Uppercase-hex SHAs fail rule 1 | won't fix (fails closed; git prints lowercase) |
| 2026-11-26 | #7 U0.8 | `scripts/test/check-workflows.test.ts` | Several rule branches had no fixture | fixed (#10) |
| 2026-11-26 | #7 U0.8 | `scripts/check-workflows.ts` | Docker images (`runs.image`, `container`, `services.*.image`) not digest-checked | fixed (#10) |
| 2026-11-26 | #7 U0.8 | `scripts/check-workflows.ts` | `inputs.secrets` / `matrix.secrets` flagged as the secrets context | fixed (#10) |
| 2026-11-26 | #7 U0.8 | `scripts/check-workflows.ts` | Alias bomb crashed the CLI instead of a per-file violation | fixed (#10) |
| 2026-11-26 | #7 U0.8 | `scripts/check-workflows.ts` | A ref with `..` was reported as "leaves the repository" even when it stays inside | fixed (#10; message reworded) |
| 2026-11-26 | #8 U0.9 | `supabase/functions/matcher-stub/case.ts` | Expected value looked captured from the matcher, not read from the record | fixed (#11) |
| 2026-11-26 | #8 U0.9 | `supabase/functions/matcher-stub/case_test.ts` | No case below the range's lower bound | fixed (#11; 0.9 → not_affected) |
| 2026-11-26 | docs (main) | `docs/DECISIONS.md` | The new D-58 dated line runs to about 7 sentences | won't fix (complete record matters more than length) |
| 2026-11-26 | docs (main) | `docs/handoffs/*` | Untracked handoff notes still describe `OPS_DB_URL` and the ops password as current | open (historical; owner to mark superseded) |
| 2026-11-26 | docs (main) | `ARCHITECTURE.md`, `DECISIONS.md` (repo root) | Root copies are no longer byte-identical to `docs/` | fixed 2026-12-02: re-synced by copying the `docs/` files over the root copies (the owner asked). They will drift again on the next `docs/` edit unless a check or a copy step is added |
| 2026-11-26 | #12 U0.2 | `.github/workflows/ci.yml` | `cancel-in-progress: true` also cancelled push-to-main runs | fixed (#12; PR runs only) |
| 2026-11-26 | #12 U0.2 | `.nvmrc` | `22` floats to the newest 22.x in CI; Deno is pinned exactly | won't fix (engines `>=22`; patch updates wanted) |
| 2026-11-26 | #12 U0.2 | `.github/workflows/ci.yml` | setup-deno downloads 2.8.1 over HTTPS without a checksum check | open (accept for v1; job has no secrets or write access) |
| 2026-11-26 | #12 U0.2 | `.github/workflows/ci.yml` | `supabase start` prints the CLI's fixed default local keys before add-mask runs | won't fix (public local-only defaults) |
| 2026-11-26 | #12 U0.2 | `biome.json` | 13 lint warnings never fail CI | open (add `--error-on-warnings` once the matcher warnings are cleaned) |
| 2026-11-26 | #12 U0.2 | `.github/workflows/ci.yml` | pgTAP guard and `test:db` seen only as skipped/no-op | open (U0.6/U0.5 confirm both run when their files land) |
| 2026-11-27 | #12 U0.2 | `.github/workflows/ci.yml` | Pushes to `main` share one concurrency group, so a middle push's queued run can be replaced by a newer one | won't fix (the newest run covers it; each change ran on its PR) |
| 2026-11-27 | #15 U0.14 | `scripts/check-catalog.ts` | A directory entry named `x.json` crashed the lint with EISDIR | fixed (#15) |
| 2026-11-27 | #15 U0.14 | `scripts/check-matcher-purity.ts` | `import{a}from"x"` (no spaces) was missed | fixed (#15; new import regex) |
| 2026-11-27 | #15 U0.14 | `scripts/test/check-catalog.test.ts` | Two assertions matched any message (`/./`, `/acme/`) | fixed (#15) |
| 2026-11-27 | #15 U0.14 | `scripts/check-catalog.ts` | `vendor_strings` not checked for clashes across vendors | open (raise to should-fix if U0.5 or ingestion picks the vendor by `vendor_strings`) |
| 2026-11-27 | #15 U0.14 | `scripts/check-catalog.ts` | Alias duplicates that differ only by zero-width space, NFC/NFD or Turkish İ are not caught | open (consistent with the matcher's `normalizeForEquality`) |
| 2026-11-27 | #15 U0.14 | `scripts/check-catalog.ts` | Loose values pass: `""` in `cpe`/`platforms`/`version_examples`, duplicate `vendor_strings`, any `status`/`profile` string, `products: []`, `cves: 1e21` | open (tighten when U0.5 defines what the seeder accepts) |
| 2026-11-27 | #15 U0.14 | `scripts/check-catalog.ts` | Duplicate JSON keys are last-wins (`JSON.parse`), so a seeder with another parser could read a different value | open |
| 2026-11-27 | #15 U0.14 | `scripts/check-catalog.ts` | A file with a shape error skips the cross-file checks, so its alias clash shows only on the next run | open (the run still fails) |
| 2026-11-27 | #15 U0.14 | `scripts/check-catalog.ts`, `scripts/check-matcher-purity.ts` | A UTF-8 BOM fails with "Unexpected token" and no hint to remove it | open |
| 2026-11-27 | #15 U0.14 | `scripts/check-matcher-purity.ts` | Symlinks and other non-file entries under matcher `src` are skipped without a warning | open |
| 2026-11-27 | #15 U0.14 | `scripts/package.json` | The two checks have no npm script; they run only via the "real tree passes" tests in `npm test -w scripts` | open |
| 2026-11-27 | #15 U0.14 | `scripts/check-matcher-purity.ts` | `export * as "ns" from "pkg"` is missed (the `from` follows a quote) | open |
| 2026-11-27 | #15 U0.14 | `scripts/check-matcher-purity.ts` | A line comment ending in a quote, with `from "pkg"` on the next line, is missed (the lookbehind's `\s*` spans newlines; `[ \t]*` would close it) | open |
| 2026-11-27 | #15 U0.14 | `scripts/check-matcher-purity.ts` | Prose like `from "x"` in a comment now trips the import rule | won't fix (loud false positive, in line with the raw-text scan) |
| 2026-11-27 | #15 U0.14 | `scripts/check-catalog.ts` | The empty-input guard in `checkCatalog` cannot be reached from `checkCatalogDir` | won't fix (harmless; covers direct callers) |
| 2026-11-27 | #16 U1.1 | `docs/research/c7-diff.md` | The category order in "Expected output" differs from the order the method applied; the counts are unaffected (only one record has several kinds) | open |
| 2026-11-27 | #16 U1.1 | `docs/research/c7-diff.md`, `deltalog-schema.md` | The analysis scripts (`c7.mjs`, `analyze.mjs`) live only in the session scratchpad, with hard-coded local paths, so the notes cannot be rerun as written | open |
| 2026-11-27 | #16 U1.1 | `docs/research/c7-diff.json` | An absent value is shown by leaving out the `fixture`/`upstream` key, not by an explicit marker; the convention is not documented | open |
| 2026-11-27 | #16 U1.1 | `docs/research/c7-diff.md` | CVE-2026-126256's CNA `cpes` still say 8.0.1 after its bounds moved to 8.0.2; worth a line showing CNA `cpes` are not reliable for verdicts | open |
| 2026-11-27 | #18 U0.6 | `supabase/tests/access.sql` | Comment said a denied write gives 42501 "and nothing else"; INSERT under RLS also gives 42501 (raised by both lenses) | fixed (#18) |
| 2026-11-27 | #18 U0.6 | `supabase/tests/anon-check.sh` | The `set_updated_at` RPC probe could never fail | fixed (#18; probe removed) |
| 2026-11-27 | #18 U0.6 | `supabase/tests/anon-check.sh` | curl had no timeout | fixed (#18) |
| 2026-11-27 | #18 U0.6 | `supabase/tests/access.sql` | The `net`/`cron` regex missed quoted schema names; dynamic SQL is still not seen | fixed (#18; dynamic SQL noted in the test name) |
| 2026-11-27 | #18 U0.6 | `supabase/tests/access.sql` | Branch was 19 commits behind `origin/main` | fixed (#18; rebased) |
| 2026-11-27 | #18 U0.6 | `supabase/tests/anon-check.sh` | If signup were ever on, the signup probe would leave an auth user `anon-check@example.invalid` | open |
| 2026-11-27 | #18 U0.6 | `supabase/tests/access.sql` | Checks cover only schema `public`; a schema later added to `[api] schemas` would not be covered | open (latent) |
| 2026-11-27 | #18 U0.6 | `supabase/tests/anon-check.sh` | The precheck counts future-dated pending jobs, and a small race remains between the second check and `claim_jobs` | open (revisit at U1.5) |
| 2026-11-27 | #27 U0.5 | `supabase/migrations/0003_seed_catalog.sql` | A catalog alias with the same key re-maps an out-of-scope row and clears `out_of_scope_reason` (catalog wins) | fixed (#27; documented in the 0003 header) |
| 2026-11-27 | #27 U0.5 | `supabase/migrations/0003_seed_catalog.sql` | Removing a whole vendor file left the vendor at status `pilot` | fixed (#27; an explicitly retired vendor is set to `paused`) |
| 2026-11-27 | #27 U0.5 | `scripts/check-catalog.ts` | `JSON.parse` keeps the last of duplicate keys and drops the rest silently | open (pre-existing; outside U0.5's files) |
| 2026-11-27 | #27 U0.5 | `scripts/seed-catalog.ts` | Each file was read twice, and the seeded copy got only the enum checks | fixed (#27; read once, checked and parsed from the same text) |
| 2026-11-27 | #27 U0.5 | `.github/workflows/seed.yml` | Reviewer checked the step fails on script error and the key stays out of output | moot (verified OK, no change) |
| 2026-11-27 | #17 U0.2b | `.github/workflows/ci.yml`, `weekly.yml` | **Recurring, monthly:** the actionlint, zizmor, gitleaks and osv-scanner pins have no Dependabot path. Bump each by hand: take the version from `gh release view`, the sha256 from the release checksums (zizmor: the asset digest), and skip releases under 7 days old | open (recurring) |
| 2026-11-27 | #17 U0.2b | `scripts/check-tests-first.ts` | tests-first scope is `packages/`, `scripts/`, `supabase/functions/`; add `apps/` before Phase 6 | open |
| 2026-11-27 | #17 U0.2b | `.github/**`, `scripts/check-*.ts`, `.gitleaks.toml` | Gate files have no CODEOWNERS or review rule, so a PR can edit its own gates (principle 3; the D-f agent token is the real control) | open |
| 2026-11-27 | #17 U0.2b | `.gitleaks.toml` | Uses the legacy `[allowlist]` table; switch to `[[allowlists]]` when the first entry is added | open |
| 2026-11-27 | #17 U0.2b | `.githooks/pre-push` | For a pushed ref that is not HEAD, the docs-only shortcut runs before the not-HEAD check, using HEAD's classifier | open |
| 2026-11-27 | #17 U0.2b | `scripts/check-tests-first.ts` | The head check counts passing tests against the added tests, not against all named tests at the tests commit, so a `test: fix` commit could delete an added test from a modified file (review checks every `test: fix` reason) | open |
| 2026-11-27 | #17 U0.2b | `.github/workflows/ci.yml` | A `workflow_dispatch` run on a non-`main` branch uses that branch's `.gitleaks.toml` | open |
| 2026-11-27 | #17 U0.2b | `.github/workflows/ci.yml` | Two comments overstate. Near line 142, "any other git error fails" is wrong: a `cat-file` error falls back to the defaults, which is harmless because the base was already verified. Near line 84, "PR install scripts cannot touch what they scan" is wrong: `npm ci` scripts still run before check-workflows and check-migrations | open |
| 2026-11-27 | #17 U0.2b | `scripts/check-tests-first.ts` | The exact-path match for the file-level TAP entry has no test of its own | open |
| 2026-11-27 | #17 U0.2b | `scripts/check-migrations.ts` | With no argument the base defaults to `origin/main`; the spec said "head checks only" | open |
| 2026-11-27 | #17 U0.2b | `.github/workflows/ci.yml` (`db`) | Runner Docker networking flake: "failed to set up container networking" on `supabase start`, run 46114104369 (demo #22). Not retried. Quarantine if it repeats (principle 7). Owner: the owner | open |
| 2026-11-27 | #17 U0.2b | `scripts/classify-changes.ts` | The docs class is stricter than the plan text: only root `*.md`, plus `docs/**` and `NOTICE`. It was a rejected should-fix, kept because a `.md` under a code directory can change test results. The plan text needs a dated line once the owner accepts it | open (the owner) |
| 2026-11-27 | #18 U0.6 | `supabase/tests/anon-check.sh` | Final review: the known-limit comment for an UPDATE/DELETE grant without SELECT was half right (the OpenAPI root and access.sql tests catch it on the local stack) | fixed (#18) |
| 2026-11-27 | #18 U0.6 | `supabase/tests/access.sql` | Final review: no check for CREATE on a schema for anon or authenticated | fixed (#18; test 5) |
| 2026-11-27 | #18 U0.6 | `supabase/tests/anon-check.sh` | Final review: if cleanup fails, the self-test row (max_attempts 1) is later marked failed by `claim_jobs`, a false alert for the ops check. Proposed: the ops check ignores the `anon-check-selftest-` dedup_key prefix | open (U1.8) |
| 2026-11-27 | #27 U0.5 | `scripts/seed-catalog.ts` | Final review: a `retire_vendors` slug that matches no vendor was accepted silently | fixed (#27; the RPC refuses it) |
| 2026-11-27 | #27 U0.5 | `supabase/migrations/0003_seed_catalog.sql` | Final review: an already-paused vendor was left out of `retired_vendors` | fixed (#27) |
| 2026-11-27 | #27 U0.5 | `scripts/test/db/seed-catalog.db.ts` | Final review: the returning-product test did not check that its aliases come back | fixed (#27) |
| 2026-11-27 | #27 U0.5 | `scripts/test/seed-catalog.test.ts` | Final review: no test covered an empty catalog directory | fixed (#27; unit and RPC tests) |
| 2026-12-01 | #29 | `scripts/check-tests-first.ts` | Review: the later-commits list comes from `git log --reverse` date order, so a merged side-branch commit dated before the tests commit is not scanned. Matters only for backdated commits that touch tests files. Proposed: `--topo-order` | open |
| 2026-12-01 | #29 | `scripts/check-tests-first.ts` | Re-review: `mergeTouched` uses `git merge-base` without `--all`, so a criss-cross merge keeps one base; main's own later edit to a tests-commit line passes. Defensible (main's edit), but undocumented. Proposed: a comment, or `--all` | open |
| 2026-12-01 | #29 | `scripts/check-tests-first.ts` | Re-review: merging an unrelated history makes `merge-base` exit 1; the check fails closed with a generic "could not run the check" | open |
| 2026-12-01 | #27 U0.5 | `supabase/tests/anon-check.sh` | Security review of the seed_catalog allowlist change: the header (lines 17-18) still says only TABLES name what is allowed; RPCs are now named in the `want` list too | open |
| 2026-12-01 | #31 U1.3 | `supabase/migrations/0004_function_auth.sql` | `register_schedule(..., p_active => null)` made a live job (`cron.alter_job` with null changes nothing) | fixed (#31, 3bb5e15) |
| 2026-12-01 | #31 U1.3 | `supabase/migrations/0004_function_auth.sql` | Re-registering with the default `p_active` disabled a live schedule; "re-running is safe" comment misleading | fixed (#31, 3bb5e15) |
| 2026-12-01 | #31 U1.3 | `supabase/migrations/0004_function_auth.sql` | Null or empty `p_job_name` not rejected | fixed (#31, 3bb5e15) |
| 2026-12-01 | #31 U1.3 | `supabase/tests/function-auth.sql` | `call_function`'s own name check untested | fixed (#31, ac23385) |
| 2026-12-01 | #31 U1.3 | `supabase/tests/function-auth.sql` | Empty Vault secret value (fail-closed branch) untested | fixed (#31, ac23385) |
| 2026-12-01 | #31 U1.3 | `supabase/tests/function-auth.sql` | Privilege tests name only PUBLIC, anon, authenticated, service_role; another hosted grantee (e.g. `supabase_read_only_user`, `dashboard_user`) would not be caught. Proposed: assert no ACL entry on `ops` or its functions except the owner | open |
| 2026-12-01 | #31 U1.3 | `supabase/migrations/0004_function_auth.sql` | Cron calls carry no Authorization header; each function needs `verify_jwt = false` (or `--no-verify-jwt`) or the gateway returns 401 first | fixed (#31, header note; each function unit sets it) |
| 2026-12-01 | #31 U1.3 | `supabase/functions/_shared/auth.ts` | A whitespace-only `EDGE_FUNCTION_SECRET` counts as configured (and can never match, since `Headers` trims). Optional: treat `trim() === ""` as unset (500). `function_failures` rows carry no URL or function name (note for U1.8) | open |
| 2026-12-01 | #31 U1.3 | `docs/plans/2026-11-25-v1-execution-plan.md` | Re-review: the U1.3 row still claimed "non-2xx responses alerted (C21)" after the move to U1.8 | fixed (main, dated line on the U1.3 row) |
| 2026-12-01 | #32 U1.2 | `supabase/migrations/0005_publish_log_guard.sql` | Number 0005 assumes #31's 0004 merges first; `check-migrations.ts` does not reject gaps, so hosted push order must follow the numbers | open (merge #31 first) |
| 2026-12-01 | #32 U1.2 | `supabase/migrations/0005_publish_log_guard.sql` | Column comment covers deltaLog ingest only. U1.7 backfill has no deltaLog item. A timestamp with no zone (allowed by CVE JSON 5, meaning GMT) parsed as local time would dodge the guard. U1.4 and U1.7 must normalise to UTC and test it | open (U1.4 plan row has the UTC rule) |
| 2026-12-01 | #32 U1.2 | `supabase/tests/publish-log.sql` | No test that `+00` and `Z` spellings of one instant collide, or that the key is exact to the microsecond | open |
| 2026-12-01 | #32 U1.2 | `docs/ARCHITECTURE.md` | The publish_log row does not mention the unique key or that `upstream_at` is the deltaLog item's `dateUpdated` | open |
| 2026-12-02 | site pivot plan | `docs/plans/2026-12-02-site-pivot-plan.md` | U6.7 hard-codes the pilot subline figures in page text; reviewer suggested generating it from a dated, committed pilot-figures file with a CI date check | open (decide when U6.7 is built) |
| 2026-12-02 | #33 U0.6 | `supabase/tests/anon-check.sh` | Probe comment cites "H4, 2026-12-02" without a doc path (the log row is in `docs/plans/2026-11-25-v1-execution-plan.md`); `?limit=0` on the probe path has no effect, since the 406 comes before the query | open |
| 2026-12-02 | none (docs) | `docs/DECISIONS.md` | D-54's 2026-12-02 line put review 2's C-03 CVSS order under the owner's C-01 label (CL-08; the D-53 and D-66 labels were accurate) | fixed (docs, dw plan review) |
| 2026-12-02 | none (docs) | `docs/plans/2026-11-25-v1-dynamic-workflows-plan.md` | Tests-first runs from the repo root, so a cwd-relative `package.json` in P0's test reads the root file (DP-07) | fixed (docs, dw plan review) |
| 2026-12-02 | none (docs) | `docs/plans/2026-12-02-site-pivot-plan.md` | P1 claimed all U4.18 cases, including the golden verdict case, and had no sort export (DP-08) | fixed (docs, dw plan review) |
| 2026-12-02 | none (docs) | `docs/plans/2026-11-25-v1-dynamic-workflows-plan.md` | U4.12 did not own the U4.11 privacy tests it extends (CO-09) | fixed (docs, dw plan review) |
| 2026-12-02 | none (docs) | `docs/plans/2026-11-25-v1-dynamic-workflows-plan.md` | U7.6 tripwire scope unstated; `SKILL.md` would fail it (CO-10) | fixed (docs, dw plan review) |
| 2026-12-02 | none (docs) | `docs/plans/2026-11-25-v1-execution-plan.md` | Phase map put K-VECTORS at Phase 4 though P3b runs now (CO-11) | fixed (docs, dw plan review) |
| 2026-12-02 | none (docs) | `CLAUDE.md` | "Where we are" omitted K-EOL and K-MODELREAD from the owner's gates (CO-12) | fixed (docs, dw plan review) |
| 2026-12-02 | #36 | `packages/display/test/manifest.test.ts` | Accepts `"dependencies": {}`; the P0 spec can be read as "fails if the key exists" | open |
| 2026-12-02 | #35 | `docs/research/scripts/extract-cvss-vectors.mjs` | Biome ignores `docs/research/scripts`, so the script is not linted | open |
| 2026-12-02 | #37 | `docs/research/scripts/measure-texts-size.mjs` | Variable name typo `vendorBySring` | fixed (#37) |
| 2026-12-02 | #37 | `docs/research/scripts/measure-texts-size.mjs` | Results go to stdout only; no results JSON saved beside the note | open |
| 2026-12-02 | #37 | `docs/research/scripts/measure-texts-size.mjs` | Biome ignores `docs/research/scripts`, so the script is not formatted | open |
| 2026-12-02 | #37 | `docs/research/scripts/measure-texts-size.mjs` | A record that fails to parse is skipped with no count printed | open |
| 2026-12-02 | #37 | `docs/research/2026-12-02-texts-file-size.md` | Runtime (over 10 minutes for 436k files) worth stating | fixed (#37, Run line) |
| 2026-12-02 | #38 | `scripts/check-catalog.ts` | Duplicate-train check compares raw strings (`"10.2 "` vs `"10.2"`, case); a URL with a port or userinfo on a listed host passes the host allowlist | open |
| 2026-12-02 | #39 | `scripts/check-workflows.ts` | Environment names trimmed for rule 5 but not rules 2 and 4 | fixed (#39) |
| 2026-12-02 | #39 | `scripts/check-workflows.ts` | A local composite action used by a `model-text` job is checked without model-text rules, so `github.token` inside it is not flagged; remote actions get the token by default anyway. U7.7: give job `generate` a minimal `permissions:` block (and `persist-credentials: false` on checkout), and consider having rule 4 require it | open (U7.7) |
| 2026-12-03 | #40 P2 | `packages/display/src/eol.ts` | Header comment still said "STUB"; the test file header said the no-clock case was not tested | fixed (#40) |
| 2026-12-03 | #40 P2 | `packages/display/src/eol.ts` | The cutoff year is `STALE_MONTHS / 12`, which is wrong for a value that is not a multiple of 12, though the constant is exported | open |
| 2026-12-03 | #40 P2 | `packages/display/src/eol.ts` | An absent `eol_date` (undefined) on a fresh `supported` row reads `unknown`, while `null` reads `supported`; untested | open |
| 2026-12-03 | #40 P2 | `packages/display/test/eol.test.ts` | Two tests use the same input (`as_of` 2025-12-02); an unrecognised status with a past `eol_date` returns `end_of_life` (the rule read literally) with no test; a missing row's `stale: false` is not asserted | open |
| 2026-12-03 | #40 P2 | `packages/display/test/eol.test.ts` | The purity test is a pattern match; `Date.parse`, `Date.UTC`, `Intl` or `globalThis.Date` in `src/` would not trip it | open |
| 2026-12-03 | #41 P1 | `packages/display/src/priority.ts` | `internet_facing` null or `'no'` ranked as internet-facing with reason `internet_facing`, not `internet_facing_assumed` | fixed (#41) |
| 2026-12-03 | #41 P1 | `packages/display/src/priority.ts` | An `unverified` (`check`) item keeps the urgent badge of its would-be level; the spec is silent and no test pins it (raised in rounds 1 and 4) | open |
| 2026-12-03 | #41 P1 | `packages/display/src/priority.ts` | The urgent badge can fire on Automatable or Total impact, but `priority_reasons` does not record that cause (rounds 1 and 2) | open |
| 2026-12-03 | #41 P1 | `packages/display/src/priority.ts` | `floorTable`'s `kev` branch cannot be reached for valid input, because row 1 already gives `act` | open |
| 2026-12-03 | #41 P1 | `packages/display/src/priority.ts` | The KEV due date check tests the shape only, so `2026-02-31` is accepted; P2 treats impossible dates as unknown (rounds 2 and 3) | open |
| 2026-12-03 | #41 P1 | `packages/display/src/priority.ts` | A malformed per-CVE entry (`signals_invalid`) shows the label for a missing signals file, "unknown (signals unavailable)" | open |
| 2026-12-03 | #41 P1 | `packages/display/src/priority.ts` | When the floor sets the level it replaces the reasons, so main-table reasons that fired are dropped, and floor rows 2 and 3 record no reason for CVSS or criticality (the reason list has no value for them) | open |
| 2026-12-03 | #41 P1 | `packages/display/test/priority-corpus.test.ts` | The adapter sanity figures from recheck section 1 (402 EPSS; 385 CNA only, 17 ADP only, 0 both; 8 KEV) are not asserted | open |
| 2026-12-03 | #41 P1 | `packages/display/test/priority.test.ts` | No test for KEV before non-KEV in a sort, or for the floor with an ADP-chosen score | fixed (#41, R3-2 and R4-1) |
| 2026-12-03 | #41 P1 | `packages/display/test/priority.test.ts` | "A missing SSVC field never matches a row on its own" has no direct test; floor row 4's fixed 7.0 is not pinned against `opts.row4Cvss`; `ROW4_CVSS_DEFAULT` is not asserted directly | open |
| 2026-12-03 | #41 P1 | `packages/display/test/priority.test.ts` | Tests-first risk: the tests import `../src/*.ts`, so the tests commit needs stub exports | moot (the tests commit holds the stubs; the CI check passed) |
| 2026-12-03 | #41 P1 | `packages/display/test/priority.test.ts` | The R4-2 floor row 4 test name says "on EPSS 0.10 alone", but that assertion cannot prove it: main-table row 4 (EPSS 0.04) already gives `schedule`, so the floor's EPSS clauses never change a result | open |
| 2026-12-03 | #42 | `packages/display/test/priority.test.ts` | S7 fails on the word `Date` in any `packages/display/src` comment, not only in code (it broke `main` when #40 and #41 were both merged). A comment-stripping scan was tried and dropped: it was not string-aware and let evasive code through. Later display files must avoid the word in comments, or S7 gets a small tokenizer | open |
| 2026-12-03 | #45 U2.6a | `packages/matcher/test/normalizer-version.test.ts` | Pasting a new `rules_sha256` without bumping `NORMALIZER_VERSION` passes the check (accepted limit of the spec); the header comment could warn that both lines must change together | open |
| 2026-12-03 | #45 U2.6a | `packages/matcher/test/normalizer-version.test.ts` | "checked-in normalizer_version equals the export" fails with a bare generated assert, not the refresh text; the hash test already gives the refresh reason | open |
| 2026-12-03 | #45 U2.6a | `packages/matcher/test/normalizer-version.test.ts` | When both versions are bumped but the hash is stale, the reason still says "bump NORMALIZER_VERSION"; "rules_sha256 is stale" would be clearer | open |
| 2026-12-03 | #45 U2.6a | `CLAUDE.md` | Commands says the matcher has 13 tests; it has 20 after #45. Not changed here: `CLAUDE.md` has the owner's uncommitted edit on `main` | open |
| 2026-12-03 | #45 U2.6a | review scratch `red.log` | The local Red log predated the review fix | moot (the CI tests-first job is the Red evidence; a reviewer re-ran the final tests on the stub: 7 of 7 red) |
| 2026-12-03 | #45 U2.6a | tests commit | The tests commit must hold the stub `version.ts` and the final hash file | moot (it does; `check-tests-first` ok) |
| 2026-12-03 | #46 U2.15 | `packages/matcher/test/golden-verdicts.tsv` | The golden file has no `unverified` row, because no sample device hits a blocker; a change that turns `unverified` into another status is caught only by the unit tests. Add a sample device that hits a blocker | open |
| 2026-12-03 | #46 U2.15 | `packages/matcher/scripts/golden-verdicts.ts` | Rows exist only where the record names the device's product (265 pairs), not for all 402 x 18 pairs; the header comment should say so | open (stated in the PR body) |
| 2026-12-03 | #46 U2.15 | `packages/matcher/scripts/golden-verdicts.ts` | Update mode is a top-level `process.argv.includes("--write")` in a module the test imports; guard it so it holds only when the script is run directly | open |
| 2026-12-03 | #47 U2.14 | `packages/matcher/test/properties.test.ts` | No property checked the direction of pre-release ordering (`2.8.0-rc1` below `2.8.0`) | fixed (#47, `e84954a`) |
| 2026-12-03 | #47 U2.14 | `packages/matcher/test/properties.test.ts` | The idempotence generator never made doubled QNAP prefixes (`hh5.2`, `ch5.2`) | fixed (#47, `e84954a`) |
| 2026-12-03 | #47 U2.14 | `packages/matcher/test/properties.test.ts` | `node --test` lists the 3 todo regression records under a "failing tests" heading although the exit code is 0 | open (stated in the PR body; goes away as the bugs in `docs/reviews/2026-12-03-u2-14-matcher-findings.md` are fixed) |
| 2026-12-03 | #47 U2.14 | `package-lock.json` | Local npm 11.9 and 11.21 drop the `libc` fields on four `@supabase/cli-linux-*` entries on `npm install`; restored by hand in #47 | open |
| 2026-12-03 | #43 U1.5 (now #48) | `supabase/migrations/0006_worker.sql` | In `fail_job`, the check for a pending duplicate and the update are separate steps, so a concurrent insert raises a unique violation that aborts the whole worker run (R6) | open |
| 2026-12-03 | #43 U1.5 (now #48) | `CLAUDE.md` | Commands still run `deno check` and `deno test` on `supabase/functions/matcher-stub`, which U1.5 deletes (R7) | open (docs fix on `main` after #48 merges) |
| 2026-12-03 | #43 U1.5 (now #48) | `supabase/migrations/0006_worker.sql` | The new functions do not set `search_path` (R8) | open |
| 2026-12-03 | #43 U1.5 (now #48) | `supabase/tests/worker-jobs.sql` | Several tests assert less than their names claim (R9) | open (F2, F4 and F5 split in #48; the rest not checked) |
| 2026-12-03 | #48 U1.5 | `supabase/functions/worker/index.ts` | No test checks that `index.ts` passes `p_attempts` to `complete_job` and `fail_job`; the file is covered by `deno check` only (fix-round open question 7) | open |
| 2026-12-03 | #44 U1.4 (now #49) | `supabase/functions/ingest-cves/handler.ts` | Size limits are checked only after the whole body has been read into memory (R10) | open |
| 2026-12-03 | #44 U1.4 (now #49) | `supabase/functions/ingest-cves/handler.ts` | `stats.stored` counts records sent to apply, not records written (R11) | open |
| 2026-12-03 | #44 U1.4 (now #49) | `supabase/functions/ingest-cves/parse.ts` | An ADP container whose `shortName` is `cna` is stored as container `cna` and cannot be told from CNA data (R7) | open |
| 2026-12-03 | #49 U1.4 | `supabase/functions/ingest-cves/index.ts` | No test checks that `index.ts` passes `MAX_ITEMS` and the two timeouts; the file is covered by `deno check` only (fix-round open question 6) | open |
| 2026-12-03 | #49 U1.4 | `supabase/functions/ingest-cves/handler.ts` | CPU for 100 records plus the 27 MB deltaLog parse is unmeasured against the 2 s limit (fix-round open question 5) | open (read `cpu_ms` from `ingest_runs.stats` after the first hosted run) |
| 2026-12-03 | #48 U1.5 | `supabase/functions/worker/loop.ts` | Lost, superseded and unstarted jobs appear only in the 200 response body; nothing is logged (round 2 S2) | open |
| 2026-12-03 | #48 U1.5 | `supabase/functions/worker/loop_test.ts` | L1 says "with the configured batch and lease" but checks the test's own options (batch 5), not the shipped constants (round 2 S3) | open (`BATCH` and `LEASE_SECONDS` are pinned by test S1 in `0bb1bf2`; L1's name is unchanged) |
| 2026-12-03 | #48 U1.5 | `CLAUDE.md` | Deleting the `matcher-stub` source does not remove the deployed hosted function; nothing records the cleanup (round 2 S4) | open (hosted delete is destructive and needs the owner's go-ahead) |
| 2026-12-03 | #49 U1.4 | `supabase/functions/ingest-cves/parse.ts` | A deltaLog item whose `cveId` string holds U+0000 puts the raw NUL into `issue.cve_id`, which jsonb rejects, so the batch fails on every run (round 2 S4) | open |
| 2026-12-03 | #49 U1.4 | `supabase/functions/ingest-cves/handler.ts` | A retryable 5xx after the deadline fails the whole run instead of cutting the batch at the fetched prefix (round 2 S5) | open |
| 2026-12-03 | #49 U1.4 | `supabase/functions/ingest-cves/handler.ts` | The comment says at most 8 records are held, but every fetched text stays in memory until the parse phase (round 2 S6) | open |
| 2026-12-03 | #49 U1.4 | `supabase/functions/ingest-cves/handler.ts` | An apply that times out on the client may still commit, yet the run is logged as failed and answered with 500 (round 2 S1; the reviewer rated the whole item should-fix, the refuter nit; the time budget half is fixed in `8c63f0a`) | open |
| 2026-12-03 | #48 U1.5 | `supabase/functions/worker/loop_test.ts` | The new S1 test sits between two import blocks (round 3 T1) | open |
| 2026-12-03 | #49 U1.4 | `supabase/functions/ingest-cves/index.ts` | The PostgREST error body is cut with a plain `slice(0, 1000)`, so half an emoji pair can reach the fail RPC, which then rejects it; the real error stays only in the function log. `worker/loop.ts:63` has the same pattern (round 3 T1) | open |
| 2026-12-03 | #51 U2.6b | `supabase/functions/ingest-cves/parse_test.ts` | The tests miss a private duplicate literal in `parse.ts` equal to the matcher value (the tests read no files); the per-vendor `normalizer_version` compare catches it on any matcher bump. A comment line could say so (round 1) | open |
| 2026-12-03 | #51 U2.6b | `supabase/functions/ingest-cves/parse_test.ts` | The U2.6b test name says "of its own", but the `in parseModule` check would also fail on a harmless re-export (round 1) | open |
| 2026-12-03 | #53 U2.7a | `packages/matcher/test/findings-1-4.test.ts` | No test told a no-digit check on the cleaned value from one on the raw string (round 1, both reviewers) | fixed (#53, `546ea32`) |
| 2026-12-03 | #53 U2.7a | `packages/matcher/src/evaluate.ts` | A no-digit installed string against an affected rule of kind `all` is now `unverified`, was `affected`. All three reviewers would keep `affected`, since no version is needed for an `all` rule. Follows the fix as decided; nothing is hidden. The owner to say (rounds 1 and 2) | open |
| 2026-12-03 | #53 U2.7a | `packages/matcher/test/properties.test.ts` | `hasNoDigit` restates the implementation's test (same clean, same regex), so it is not an independent oracle; the named tests in `findings-1-4.test.ts` are. The comment could say so (round 1) | open |
| 2026-12-03 | #53 U2.7a | `packages/matcher/src/profiles.ts` | Older than the PR: QNAP installed `QTS build 20240712` cleans to `build 20240712` (the build regex wants whitespace before `build`), which has a digit and no version, so it falls through an exact-only entry to the vendor default. Same class as finding 4; for the matcher findings list (round 1) | open |
| 2026-12-03 | #53 U2.7a | `packages/matcher/test/findings-1-4.test.ts` | No test for a version two components shorter than the train (`7` in `7.0.0.x`); a pad-one-component mutant survived (round 2) | fixed (#53, `5b36229`) |
| 2026-12-03 | #53 U2.7a | `packages/matcher/test/properties.test.ts` | The comment above the train regression record still described the bug in the present tense (round 2) | fixed (#53, `5b36229`) |
| 2026-12-03 | #53 U2.7a | `packages/matcher/test/properties.test.ts` | The unparseable-installed property's name no longer fitted: for no-digit strings it also covers exact-only entries (round 2) | fixed (#53, `5b36229`) |
| 2026-12-03 | #53 U2.7a | `scripts/check-tests-first.ts` | Not from review: the check counts a `todo` test as a failure at head for every file the tests commit touches, so a unit cannot change `properties.test.ts` in its tests commit while a `todo` stays there. #53 put those changes in a `test: fix` commit. U2.9 will hit the same thing (the transitivity `todo` stays) | open |
| 2026-12-04 | U1.7 (branch `u1-7-backfill-2`, PR not open yet) | `scripts/backfill.ts` | The second read of a candidate file (`await c.file.read()`, near line 590 at `b38aff4`) is not caught: a read error there aborts the run without the "stopped in batch N" message and loses the pending batch (round 1, R6) | open |
| 2026-12-04 | U1.7 | `docs/ops/backfill-recovery.md` | Says a misnamed file is sent to `ingest_issues` as `invalid_record`; the code only logs and counts it, and `dirSource` never yields one (round 1, R7) | open |
| 2026-12-04 | U1.7 | `scripts/backfill.ts` | `--batch-records` accepts up to 999,999,999; at 1000 or more the stored-rows read throws "may be truncated" and the query URL grows without limit. The batch byte cap counts UTF-16 chars, not bytes (round 1, R8) | open |
| 2026-12-04 | U1.7 | `.github/workflows/backfill.yml` | Concurrency group `backfill` differs from `seed-catalog`, so a catalog seed can run mid-backfill; the backfill reads the catalog once at the start (round 1, R9) | open |
| 2026-12-04 | U1.7 | `scripts/backfill.ts` | If a restore PATCH commits but its response is lost, the retry logs "an ingest run has set it since", which is false; the state is right, the log misleads (round 2, R2-2) | open |
| 2026-12-04 | #52 U1.8 | `supabase/migrations/0009_ops_status.sql` | `function_failures` covers only the last 6 hours but the check runs once a day, so a failure 6 to 24 hours before the run is never alerted. Options: run the check every 6 hours, or keep a last-failure timestamp in the snapshot (round 1, R3) | open |
| 2026-12-04 | #52 U1.8 | `scripts/ops-check.ts` | The body size limit is applied after `res.text()` has buffered the whole body (round 1, R4) | open |
| 2026-12-04 | #52 U1.8 | `supabase/functions/ops-status/index.ts` | The missing-configuration 503 lacks the `Cache-Control: no-store` header every other response has (round 1, R5) | open |
| 2026-12-04 | #52 U1.8 | `supabase/migrations/0009_ops_status.sql` | `ops.refresh_status()` is SECURITY DEFINER though only `postgres` calls it (round 1, R6) | open |
| 2026-12-04 | #52 U1.8 | `scripts/ops-check.ts` | `statusUrl` appends the path to the raw string; a `SUPABASE_URL` with a path or query gives a malformed URL. Build it from the parsed origin (round 1, R7) | open |
| 2026-12-04 | #52 U1.8 | `docs/ARCHITECTURE.md` | The Ops check row listed the unmapped-product rule (U2.1) as built and left out `function-failures` (round 3, N1) | fixed (#52, `f5f383a`) |
| 2026-12-04 | #52 U1.8 | `docs/ARCHITECTURE.md` | The `publish_log` row says the ops check reads it for the 60-minute p95 target; the `ops_status` snapshot has no such field. Say which unit adds it (round 3, N2) | open |
| 2026-12-04 | #52 U1.8 | `docs/ARCHITECTURE.md` | The security bullet said the GitHub environment "needs a reviewer" and is "used only for the manual backfill"; D-58 (2026-11-27) says no reviewer, and the seed uses it too (round 3, N3 and the F1 confirmation) | fixed (#52, `f5f383a`, `8c1b627`) |
| 2026-12-04 | #52 U1.8 | `docs/plans/2026-11-25-v1-execution-plan.md` | Lines 157 and 333 still say "public status file and/or … OPEN, decided here" (round 3, N4) | open |
| 2026-12-04 | #52 U1.8 | `scripts/ops-check.ts` | `cvelist-lag` compares `cvelist_last_ok_at` with the runner's clock, not the snapshot's `generated_at`; could also fail when it is more than 5 minutes after `generated_at` (round 3, N5) | open |
| 2026-12-04 | #52 U1.8 | `docs/ROADMAP.md` | Line 46 left out the function-failures rule (F1 confirmation) | fixed (#52, `8c1b627`) |
| 2026-12-04 | #52 U1.8 | `docs/ARCHITECTURE.md` | The Backfill row says "dispatched by the owner" (D-70 lets agents dispatch) and "the only CI job with the service role key" (the catalog seed has it too) (F1 confirmation) | open |
