# Safe-versions baseline matcher snapshot

Byte-identical copy of `packages/matcher/src/*.ts` at `origin/main` 95102c2 (NORMALIZER_VERSION "9"), with no edits: its imports are all relative, so it loads as is. Used only by `test/safe-versions-diff.test.ts`, which checks that `buildSafeVersionTable` in `src/` gives the rows this snapshot gives, except the moves that test names. Do not edit; replace it whole when the baseline moves.
