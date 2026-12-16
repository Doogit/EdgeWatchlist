# Safe-versions baseline matcher snapshot

Byte-identical copy of `packages/matcher/src/*.ts` at `origin/main` e6fb956 (NORMALIZER_VERSION "8"), with no edits: its imports are all relative, so it loads as is. Used only by `test/safe-versions-diff.test.ts`, which checks that `buildSafeVersionTable` in `src/` gives rows identical to this snapshot's (the per-build exact-rule cache must move no row). Do not edit; replace it whole when the baseline moves.
