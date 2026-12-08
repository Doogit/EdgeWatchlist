# Edge Watchlist CLI

The command line tool MSPs run to match published rules against their own inventory. It is
Deno-only (built with `deno compile`, D-51) and is not an npm workspace.

Commands: `sync`, `check`, `ack`, `safe-versions` (stubs until U4.x).

    deno check --config packages/cli/deno.json packages/cli/src/main.ts
    deno test --config packages/cli/deno.json --allow-read --allow-write --allow-env=HOME,USERPROFILE,LOCALAPPDATA,XDG_DATA_HOME,XDG_STATE_HOME,XDG_CONFIG_HOME --ignore='**/*.net.test.ts' packages/cli/
    cd packages/cli
    deno task test:net

`deno task test:net` runs the network tests (127.0.0.1 only) with the permission audit log on, then
scans the whole log (`audit-scan.ts`). Run it as the task, or copy the CI net step (`NET_RUN` in
`test/privacy/net-flags.ts`): a bare `deno test --allow-net=127.0.0.1` fails, because the recorder
cannot read the audit log. See `test/privacy/README.md`.
