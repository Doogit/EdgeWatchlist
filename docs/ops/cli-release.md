# CLI release and tag path

Release binaries are built and attested only by `.github/workflows/release.yml` when a `vX.Y.Z` tag is pushed (D-51). This note records the `release-tags` ruleset, how a release tag gets pushed, and which runtime `DENO_*` and proxy environment variables the compiled binary honours.

## 1. `release-tags` ruleset

Read back with `gh api repos/Doogit/EdgeWatchlist/rulesets/28851403` on 2026-12-20:

- **ID:** `28851403` (`name: "release-tags"`, `target: "tag"`, `enforcement: "active"`)
- **Ref pattern:** `include: ["refs/tags/v*"]`, `exclude: []`
- **Rules:** `creation`, `update`, `deletion`
- **Bypass actors:** `[]` (`current_user_can_bypass: "never"`)
- **Created / updated:** `2026-12-05T21:20:16-08:00`

Because `creation` is active on `refs/tags/v*` with no bypass actors, every push of a `v*` tag is rejected, including by the repository maintainer.

### Before opening the bypass

The tag fixes the commit the binaries are built from, and the bypass in step 2 below applies to the Repository admin role. So all of these hold before step 2:

- The D-64 token is the only GitHub login within reach of agent sessions that can write to this repository. Any broader one is revoked at GitHub, not only logged out: `gh auth logout` (checked on 2.88.1) removes the local copy and leaves the token valid. Revoke a GitHub CLI login under Settings > Applications > GitHub CLI > Revoke access (this revokes all its tokens).
- The merges since the previous release tag have been read for changes nobody planned. For the first tag, read the history of `.github/**`, `packages/cli/**`, `packages/matcher/**` and `packages/display/**` (the CLI imports both packages). Before reading, note the full SHA of the tip of `main` and read up to it: the tag points to that commit, and `CLI_VERSION` in it is already the version to ship. An unplanned change stops the tag, and if a later merge is to ship, read it too and note the new tip's SHA instead.
- No agent session is running, and none starts until step 4 is done.

### Cutting a release tag

1. Confirm `packages/cli/src/version.ts` (`CLI_VERSION`) matches the `X.Y.Z` version to ship and is on `main`.
2. In repository settings, temporarily add the maintainer (Repository admin) as a bypass actor on the `release-tags` ruleset.
3. Push the tag `vX.Y.Z` pointing to the commit noted above, on `main`.
4. Remove the temporary bypass actor from `release-tags` immediately after the tag push succeeds (`.github/workflows/release.yml` calls `gh release create --verify-tag` and never creates, updates or deletes the tag ref) so `creation`, `update` and `deletion` stay blocked at rest. Confirm the removal in repository settings: the API leaves `bypass_actors` out for a caller without write access to the ruleset, so a missing field is not an empty list.
5. `.github/workflows/release.yml` runs:
   - `check-tag`: verifies the tag matches `^v[0-9]+\.[0-9]+\.[0-9]+$` and is an ancestor of `origin/main`.
   - `build`: downloads pinned Deno 2.8.1 and `denort` runtimes (SHA-256 verified), compiles all four targets twice, writes `SHA256SUMS`, and scans each binary for service-role key shapes.
   - `smoke`: runs each binary on its own OS runner and verifies `--version` equals `edge-watchlist X.Y.Z` (matching the tag).
   - `publish`: attests the four binaries listed in `dist/SHA256SUMS` (`subject-checksums: dist/SHA256SUMS`) with `actions/attest-build-provenance`, verifies every binary with `gh attestation verify` (`--repo`, `--source-ref`, `--signer-workflow` pinned to `release.yml`, `--deny-self-hosted-runners`), and creates a draft GitHub release.
6. Check the draft release, then publish it. A token with Contents write can replace a draft's assets after the workflow has verified them, so do this just before publishing, with no agent session running:
   - Confirm the tag still points to the commit noted above.
   - Confirm the draft holds exactly five assets: the four binaries and `SHA256SUMS`. Download them all, run the `gh attestation verify` command from `docs/cli-first-run.md` step 2 on each binary, then run `sha256sum --strict -c SHA256SUMS`. The checksums alone are not enough, because `SHA256SUMS` can be replaced too.
   - Read the release notes.
7. Redeploy the `worker` Edge Function from the tagged `main` commit if `CLI_VERSION` changed so `v1/index.json` advertises the new `latest_cli_version` for older CLIs' update notice (`supabase/functions/worker/index.ts`).

## 2. Compiled binary runtime environment check (Deno 2.8.1)

Tested 2026-12-20 on Deno 2.8.1 (`x86_64-pc-windows-msvc`) against both the compiled CLI and a probe compiled with the exact `.github/workflows/release.yml` flags (`--no-prompt`, `--allow-env=HOME,USERPROFILE,LOCALAPPDATA,XDG_DATA_HOME,XDG_STATE_HOME,XDG_CONFIG_HOME`, `--allow-net=<data host>:443`, `--allow-read`, `--allow-write`, build-time `OTEL_DENO=""` and `OTEL_SDK_DISABLED="true"`):

| Variable | Effect on compiled binary (`denort` 2.8.1) | Control / notes |
|---|---|---|
| `DENO_PERMISSION_BROKER_PATH` | Ignored (nonexistent path, regular file, named pipe: exit 0; ungranted `env`, `run`, `ffi`, `sys`, `net` stay denied) | Positive control with `deno run` fails exit 87 (`Failed to create permission broker`). Does not widen grants; no startup refusal needed. |
| `DENO_V8_FLAGS` | Ignored (invalid flag exits 0) | Positive control with `deno run` fails exit 1 (`V8 did not recognize flag`). |
| `DENO_NO_PROMPT=0` | Ignored (baked `--no-prompt` stays enforced; ungranted ops throw `NotCapable`) | Cannot re-enable permission prompts. |
| `OTEL_DENO=true`, `OTEL_SDK_DISABLED=false` | Ignored (0 requests to a local OTLP HTTP listener) | Build-time `OTEL_SDK_DISABLED="true"` holds. |
| `DENO_DIR` | Ignored | No effect at runtime. |
| `DENO_CERT` | Honoured lazily on `fetch` without `--allow-env` | Missing path fails `sync` with `Failed opening CA file`. Documented for corporate proxy CA bundles in `docs/cli-first-run.md`. |
| `DENO_TLS_CA_STORE` | Honoured lazily on `fetch` without `--allow-env` (`system`, `mozilla`) | Unknown value fails `sync` with `Unknown certificate store`. Documented in `docs/cli-first-run.md`. |
| `HTTPS_PROXY`, `ALL_PROXY`, `NO_PROXY` (and lowercase equivalents on Unix) | Honoured on `fetch` without `--allow-env` or `--allow-net` for the proxy host | `HTTPS_PROXY=http://127.0.0.1:1` attempts TCP connect to `127.0.0.1:1`; setting `NO_PROXY` to the data host bypasses the proxy (Windows env var names are case-insensitive). Documented in `docs/cli-first-run.md`. |

Re-run this check whenever the pinned Deno version in `.github/workflows/release.yml` changes.
