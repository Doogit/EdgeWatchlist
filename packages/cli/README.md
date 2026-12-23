# Edge Watchlist CLI

The command line tool MSPs run to match published rules against their own inventory. It is
Deno-only (built with `deno compile`, D-51) and is not an npm workspace.

Commands: `sync`, `check`, `ack`, `safe-versions`.

Downloading a release, verifying it (`SHA256SUMS` and `gh attestation verify`), and the Windows
SmartScreen and macOS Gatekeeper prompts on first run: see `docs/cli-first-run.md`. Release binaries
are built only by `.github/workflows/release.yml` on a version tag, with the permissions listed there.

`check` matches a CSV inventory against the synced data and writes the output files to `<state>/output`
(the run prints the folder). They list what each client runs and what is unpatched, so they are sensitive:
they stay on your machine, and on macOS and Linux the folder and files are owner-only (0700 and 0600). On Windows
the CLI sets no permissions (see `docs/cli-first-run.md` section 7). Exit 0: done, and at least one row got a verdict.
Exit 1: a hard failure, such as no usable synced data (stale or missing), an unreadable input, or a local history file that cannot be read or saved; also a finished run where no row got a verdict (for example only out-of-scope products).
Exit 2: `--strict` was given and something is unverified. See `docs/csv-spec.md` section 10.

`sync` fetches `v1/index.json` from `https://edgewatchlist.com/data/` (D-50, 2026-12-19), then every data file it lists, whole,
one at a time, in index order, and keeps each one in the data dir only after its SHA-256 matches
(ARCHITECTURE 4.1). Release binaries bake `--allow-net=edgewatchlist.com:443` with no runtime host
override (a privacy guard). If you inspect files manually with `curl`, pass `--compressed` (the proxy
caches compressed responses without `Vary: Accept-Encoding`). The local index (`index.json`) is written last and names only files held and
verified; `missing-records.json` keeps CVEs that vanished from a newer vendor file (D-59). Exit 0:
synced, even if a vendor file failed its check (that vendor is "data out of sync" and its devices
are unverified). Exit 2: index.json unreachable or invalid, a seq rollback, a `schema_version` this
CLI cannot read, a catalog, signals or safe-versions file that fails its check, stale data (last
ingest over 24 hours ago, or over 24 hours in the future; verified files are still kept), or an
argument given. Each request, body included, must finish within 2 minutes or it counts as failed.
If every sync is refused as a seq rollback because a bad publish was synced, delete the local
`index.json` in the data dir; the next sync starts from scratch.

    deno check --config packages/cli/deno.json packages/cli/src/main.ts
    deno test --config packages/cli/deno.json --allow-read --allow-write --allow-env=HOME,USERPROFILE,LOCALAPPDATA,XDG_DATA_HOME,XDG_STATE_HOME,XDG_CONFIG_HOME --ignore='**/*.net.test.ts' packages/cli/
    cd packages/cli
    deno task test:net

`deno task test:net` runs the network tests (127.0.0.1 only) with the permission audit log on, then
scans the whole log (`audit-scan.ts`). Run it as the task, or copy the CI net step (`NET_RUN` in
`test/privacy/net-flags.ts`): a bare `deno test --allow-net=127.0.0.1` fails, because the recorder
cannot read the audit log. See `test/privacy/README.md`.
