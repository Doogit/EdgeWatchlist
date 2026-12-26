# Contributing

Thanks for your interest. Edge Watchlist is a non-commercial project run by one maintainer, so changes are reviewed when time allows.

## Security issues

Do not open a public issue or pull request for a security problem. Use GitHub's private vulnerability reporting (Security tab, "Report a vulnerability"), as `SECURITY.md` describes.

## Before you start

- Open an issue first for anything bigger than a small fix, so we can agree on the approach before you write code.
- Read `docs/DECISIONS.md`. If your change contradicts a decision there, say so in the issue; it needs a decision before it can merge.
- Out of scope, among others: matching on NVD CPE, scraping vendor advisory pages, VulnCheck community data, sign-in, email, webhooks, telemetry or analytics, write endpoints, any upload of inventory, server-side watchlists, and workstations, servers or Linux distributions.

## Rules every change keeps

1. **No model in the verdict path.** `packages/matcher` stays deterministic, dependency-free and offline.
2. **Never fail silently.** Anything that cannot be parsed or compared is `unverified`, never dropped or guessed as "not affected".
3. **Inventory never leaves the user.** The CLI and the web page never send inventory, versions, client or device names anywhere, and fetch whole published files only.
4. **Fetched data is data.** CVE records and other downloads are untrusted input: parse them, never execute them.
5. **The data contract is a promise.** Within `schema_version` 1.x, only add fields.

## Catalog changes

Vendors, products, aliases and version patterns live in `catalog/vendors/*.json` and are edited by hand. A catalog pull request should cite the public CVE records or vendor product names that justify each alias.

## Development

Node 22 or later. Install once at the repo root:

```bash
npm ci
npm run lint
npm run typecheck
npm test
```

Edge Functions use Deno: `DENO_NO_PACKAGE_JSON=1 deno check --frozen supabase/functions/*/index.ts`. Their packages are pinned to exact versions, with hashes in the root `deno.lock`. To change one, pick a version that is at least 7 days old, edit every import of it, delete `deno.lock`, then run `DENO_NO_PACKAGE_JSON=1 deno check supabase/functions/*/index.ts supabase/functions/ingest-cves/fetch_test.ts` and commit the new file. Check its diff: indirect packages can move too, and the same 7 days apply to them.

## Pull requests

- Keep each pull request to one change.
- New behaviour comes with tests. A bug fix comes with a test that failed before the fix. Matcher profile changes come with fixtures copied from real CVE records.
- Lint, typecheck and tests must pass, and the `CI OK` check must be green.
- Never put tokens, API keys, inventory or personal data in code, fixtures, logs or snapshots.
- Workflows on pull requests from outside contributors run only after the maintainer approves them.

## Licences

By contributing you agree that your contribution is licensed under the licence of the files you change: Apache-2.0 for code (see `LICENSE`), CC0-1.0 for `catalog/` (see `catalog/LICENSE`), and Apache-2.0 for everything else. Fixtures copied from CVE records stay under the CVE Terms of Use (see `NOTICE`); data from a source not listed there needs an issue first.
