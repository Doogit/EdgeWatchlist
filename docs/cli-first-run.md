# Edge Watchlist CLI: download, verify and first run

The CLI is one file per operating system. There is nothing to install. The files are not code
signed (D-51), so Windows and macOS warn the first time you run one. This page explains the warning,
and how to check that the file you downloaded is the one this project's release workflow built.

## 1. Download

From the project's GitHub release page, download the file for your system and `SHA256SUMS`:

| System | File |
|---|---|
| Windows (x64) | `edge-watchlist-x86_64-pc-windows-msvc.exe` |
| macOS, Apple silicon | `edge-watchlist-aarch64-apple-darwin` |
| macOS, Intel | `edge-watchlist-x86_64-apple-darwin` |
| Linux (x64) | `edge-watchlist-x86_64-unknown-linux-gnu` |

With the GitHub CLI you can download both at once, for example:

    gh release download vX.Y.Z --repo Doogit/EdgeWatchlist --pattern 'edge-watchlist-x86_64-unknown-linux-gnu' --pattern SHA256SUMS

## 2. Verify the download

Do both checks before you run the file.

**Checksum.** The hash of your file must equal its line in `SHA256SUMS`.

- Linux: `sha256sum --ignore-missing -c SHA256SUMS` (it prints `OK` for the file you have).
- macOS: `shasum -a 256 edge-watchlist-aarch64-apple-darwin`, then compare with
  `grep aarch64-apple-darwin SHA256SUMS` (use `x86_64-apple-darwin` on Intel).
- Windows (PowerShell): `(Get-FileHash .\edge-watchlist-x86_64-pc-windows-msvc.exe -Algorithm SHA256).Hash`,
  then compare with the `x86_64-pc-windows-msvc` line in `SHA256SUMS`. PowerShell prints the hash in
  upper case; the comparison ignores case.

A checksum only shows the file was not damaged or swapped after `SHA256SUMS` was written. The
attestation shows where it was built.

**Attestation.** Each binary has a GitHub artifact attestation made by the release workflow when the
tag was pushed. With the GitHub CLI:

    gh attestation verify <file> --repo Doogit/EdgeWatchlist --source-ref refs/tags/vX.Y.Z --signer-workflow Doogit/EdgeWatchlist/.github/workflows/release.yml --deny-self-hosted-runners

Replace `vX.Y.Z` with the release you downloaded. Only an attestation from `release.yml` with the
source ref `refs/tags/vX.Y.Z` is a release; if the command fails, do not run the file.

## 3. First run on Windows: SmartScreen

The file is not signed, so Windows may show **"Windows protected your PC"** when you start it from
File Explorer. This is the usual warning for an unsigned program that few people have downloaded.

- After you have verified the file (step 2), choose **More info**, then **Run anyway**.
- The CLI is a command line program, so you will normally run it from PowerShell or Command Prompt
  instead. Windows marks downloaded files as coming from the internet; after verifying, you can
  clear that mark with `Unblock-File .\edge-watchlist-x86_64-pc-windows-msvc.exe`.
- If **Smart App Control** is on (Windows 11), it blocks unsigned programs. It offers no "Run anyway"
  and no exception for one program, so the CLI runs there only with Smart App Control turned off
  (Windows Security > App & browser control), which affects every program. Microsoft says recent
  Windows updates let you turn it back on there; older builds needed a reset or reinstall of Windows.
  You can also use another machine.

## 4. First run on macOS: Gatekeeper

A file downloaded with a web browser is marked as quarantined, and the file is not notarized by
Apple, so macOS refuses the first run with a message such as **"Apple could not verify
'edge-watchlist-...' is free of malware"** or **"cannot be opened because the developer cannot be
verified"**.

After you have verified the file (step 2), do one of these:

- In Terminal, remove the quarantine mark and make the file executable:

      xattr -d com.apple.quarantine ./edge-watchlist-aarch64-apple-darwin
      chmod +x ./edge-watchlist-aarch64-apple-darwin

- Or try to run it once, then open **System Settings > Privacy & Security**, find the message about
  the file near the bottom, and choose **Open Anyway**.

Files downloaded with `gh release download` or `curl` are not quarantined; you only need `chmod +x`.

## 5. Linux

    chmod +x ./edge-watchlist-x86_64-unknown-linux-gnu

## 6. Run it

    edge-watchlist sync
    edge-watchlist check --inventory clients.csv

`sync` downloads the public data files, whole, from the project's data host. `check` matches your
CSV (format: `docs/csv-spec.md`) against them on your machine and writes the results to the local
state folder, which it prints. See `packages/cli/README.md` for every command and exit code.

### Corporate proxies and custom CA certificates

Only `sync` uses the network (`check`, `ack` and `safe-versions` are offline).

- **HTTPS proxy:** set `HTTPS_PROXY` (for example `http://proxy.corp.example:8080` or
  `https://proxy.corp.example:8080`). Set `NO_PROXY` if specific hosts should bypass the proxy.
- **Custom CA certificate (TLS-inspecting proxy):** set `DENO_CERT` to the path of a PEM file holding
  your root CA bundle, or set `DENO_TLS_CA_STORE=system` to trust the operating system's certificate
  store.

## 7. Where to run it

**Supported.** Your own operating system account on a machine you control. Run it by hand, or as a
scheduled task under that same account, with the default state folder (the per-user folder that
step 6 prints). "Supported" means the CLI's privacy statements (`docs/csv-spec.md` section 1) hold there.
The CLI does not block any other setup; the rest of this section says what each one loses.

The default folders are per user: on Windows under `%LOCALAPPDATA%\EdgeWatchlist`, on macOS under
`~/Library/Application Support/EdgeWatchlist`, on Linux under `~/.local/share/edge-watchlist` (data)
and `~/.local/state/edge-watchlist` (state), or under `$XDG_DATA_HOME` and `$XDG_STATE_HOME` when
those are set. On macOS and Linux the CLI makes a missing state folder 0700 and writes its files
0600. It never changes the mode of a state folder that already exists; it warns if that folder is
not owner-only. On Windows it sets no permissions and relies on the access rules your user profile already has.

**Recommended hardening.** This costs nothing in features:

- Use a dedicated standard (non-admin) local account that holds only the CLI, its state and the
  inventory files. Sign no browser or other service in there, and save no credentials there.
- Turn on disk encryption.
- Verify each download with `gh attestation verify` and `SHA256SUMS` before the first run (step 2).
- A virtual machine is optional extra isolation.

The reason is that the binary can read and write whatever its account can (see "What the binary is
allowed to do" below). A dedicated account limits what a flaw in the CLI could read, and where it
could plant a program that starts at sign-in.

**A shared jump server.** Only with one profile per technician and the default state folder. A shared
`--state-dir` is not protected by the CLI. On Windows, a `--state-dir` outside your user profile is
not protected either: `check` and `ack` print one warning about it and carry on. The CLI compares only
the path and does not read the folder's access rules, so no warning does not mean the folder is
private. A folder inside your profile can have looser rules, a junction there can point somewhere
else, and the default folder is not checked. On macOS and Linux the CLI makes a missing `--state-dir`
folder 0700, but it never changes the mode of one that already exists, so set that yourself.

**An RMM task running as SYSTEM.** Not supported in v1. The state would sit in the SYSTEM profile,
the RMM tool may forward the output off the machine, and the binary can read and write the whole
machine.

**AI assistants and agent shells.** What leaves the machine when you point an assistant at the CLI
is described in `docs/csv-spec.md` (section 1, "agent mode", D-66).

## What the binary is allowed to do

The permissions are fixed when the binary is built, and it cannot ask for more:

- **Network:** requests can target only the project's published-data host, on HTTPS (port 443) —
  routed through your configured HTTPS proxy host and port when proxy environment variables are set.
  Nothing else, and it never sends your inventory, versions, client or device names anywhere.
- **Files:** the permission covers any file your user account can read or write, because the CSV,
  the data and state folders and `--state-dir` differ on every machine, so no path can be fixed at
  build time. The CLI itself reads only the CSV you name and its own data and state folders, and
  writes only to those folders (or the folder you give with `--state-dir`).
- **Environment:** the CLI's own code can read only the six variables it uses to find your home and
  app-data folders (`HOME`, `USERPROFILE`, `LOCALAPPDATA`, `XDG_DATA_HOME`, `XDG_STATE_HOME`,
  `XDG_CONFIG_HOME`). During `sync`, the embedded Deno runtime also reads standard proxy and TLS
  variables (`HTTPS_PROXY`, `ALL_PROXY`, `NO_PROXY` and their lowercase equivalents, `DENO_CERT`,
  `DENO_TLS_CA_STORE`) so corporate proxies and custom CA certificates work.
- It cannot start other programs or load native libraries.

The CLI never downloads or installs an update. When a newer version is out it prints a notice; you
download the new release yourself and verify it the same way.
