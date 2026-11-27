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
| 2026-11-26 | docs (main) | `ARCHITECTURE.md`, `DECISIONS.md` (repo root) | Root copies are no longer byte-identical to `docs/` | open (the owner: re-sync or retire the copies) |
| 2026-11-26 | #12 U0.2 | `.github/workflows/ci.yml` | `cancel-in-progress: true` also cancelled push-to-main runs | fixed (#12; PR runs only) |
| 2026-11-26 | #12 U0.2 | `.nvmrc` | `22` floats to the newest 22.x in CI; Deno is pinned exactly | won't fix (engines `>=22`; patch updates wanted) |
| 2026-11-26 | #12 U0.2 | `.github/workflows/ci.yml` | setup-deno downloads 2.8.1 over HTTPS without a checksum check | open (accept for v1; job has no secrets or write access) |
| 2026-11-26 | #12 U0.2 | `.github/workflows/ci.yml` | `supabase start` prints the CLI's fixed default local keys before add-mask runs | won't fix (public local-only defaults) |
| 2026-11-26 | #12 U0.2 | `biome.json` | 13 lint warnings never fail CI | open (add `--error-on-warnings` once the matcher warnings are cleaned) |
| 2026-11-26 | #12 U0.2 | `.github/workflows/ci.yml` | pgTAP guard and `test:db` seen only as skipped/no-op | open (U0.6/U0.5 confirm both run when their files land) |
| 2026-11-27 | #12 U0.2 | `.github/workflows/ci.yml` | Pushes to `main` share one concurrency group, so a middle push's queued run can be replaced by a newer one | won't fix (the newest run covers it; each change ran on its PR) |
