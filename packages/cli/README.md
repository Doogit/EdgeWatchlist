# Edge Watchlist CLI

The command line tool MSPs run to match published rules against their own inventory. It is
Deno-only (built with `deno compile`, D-51) and is not an npm workspace.

Commands: `sync`, `check`, `ack`, `safe-versions` (stubs until U4.x).

    deno check --config packages/cli/deno.json packages/cli/src/main.ts
    deno test --config packages/cli/deno.json --allow-read --allow-write --allow-env=HOME,USERPROFILE,LOCALAPPDATA,XDG_DATA_HOME,XDG_STATE_HOME,XDG_CONFIG_HOME packages/cli/
