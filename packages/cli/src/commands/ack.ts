// U4.6: `ack <client> <device> <cve> [--note <text>]` marks one device and CVE acknowledged in the client's
// local history (D-35, D-56). Exit 0 done; 1 bad usage, an unknown client, device or CVE (never a silent
// no-op), or a history file that could not be read or written (hard failures, csv-spec section 10). Messages echo only what
// the user typed, escaped (csv-spec section 9). Reads and writes only the state folder (rule 3).
import { esc, keyOf, MAX_LENGTH } from "../csv.ts";
import type { Dirs } from "../main.ts";
import { loadClient, saveClient, StateError, stateDirWarnings } from "../state.ts";

export type AckDeps = { now?: () => Date; log?: (m: string) => void; err?: (m: string) => void };

const USAGE = "ack: usage: ack <client> <device> <cve> [--note <text>] (put -- before a name that starts with --)";
const HELP = `Usage: edge-watchlist ack <client> <device> <cve> [--note <text>]
       edge-watchlist ack [--note <text>] -- <client> <device> <cve>   (when a name starts with --)

Marks a match acknowledged in the local history, with today's date and an optional note.
Client and device are compared as in the inventory (case does not matter). Run check first.`;
const CVE_ID = /^CVE-[0-9]{4}-[0-9]{4,}$/;
const MAX_NOTE = 1000;

const codePoints = (s: string): number => [...s].length;

/** The inventory's trim (csv.ts): space, tab and NBSP only, not every Unicode space. */
function trimCell(s: string): string {
  const isWs = (c: number) => c === 32 || c === 9 || c === 0xa0;
  let a = 0;
  let b = s.length;
  while (a < b && isWs(s.charCodeAt(a))) a++;
  while (b > a && isWs(s.charCodeAt(b - 1))) b--;
  return s.slice(a, b);
}

export async function run(args: string[], dirs: Dirs, deps: AckDeps = {}): Promise<number> {
  const log = deps.log ?? ((m: string) => console.log(m));
  const err = deps.err ?? ((m: string) => console.error(m));
  if (args.length === 1 && (args[0] === "--help" || args[0] === "-h")) {
    log(HELP);
    return 0;
  }
  const positional: string[] = [];
  let note: string | undefined;
  let options = true;
  for (let i = 0; i < args.length; i++) {
    const a = args[i];
    if (options && a === "--") {
      options = false; // everything after is a positional argument (a client named like an option)
    } else if (!options) {
      positional.push(a);
    } else if (a === "--note") {
      if (note !== undefined || i + 1 >= args.length) {
        err(USAGE);
        return 1;
      }
      note = args[++i];
    } else if (a.startsWith("--")) {
      err(`ack: unknown option: ${esc(a.slice(0, 40))}\n${USAGE}`);
      return 1;
    } else {
      positional.push(a);
    }
  }
  if (positional.length !== 3) {
    err(USAGE);
    return 1;
  }
  const client = trimCell(positional[0]);
  const device = trimCell(positional[1]);
  const cve = positional[2].toUpperCase();
  if (client === "" || device === "" || codePoints(client) > MAX_LENGTH.client || codePoints(device) > MAX_LENGTH.device) {
    err(`ack: client and device must be 1 to ${MAX_LENGTH.client} characters\n${USAGE}`);
    return 1;
  }
  if (!CVE_ID.test(cve)) {
    err(`ack: not a CVE id: "${esc(positional[2].slice(0, 40))}"\n${USAGE}`);
    return 1;
  }
  if (note !== undefined && (codePoints(note) > MAX_NOTE || /[\p{Cc}\p{Zl}\p{Zp}؜‎‏‪-‮⁦-⁩]/u.test(note))) {
    err(`ack: the note must be at most ${MAX_NOTE} characters on one line, with no control or bidi characters`);
    return 1;
  }

  const shownClient = `client "${esc(client)}"`;
  const noHistory = `ack: no history for ${shownClient} in the state folder; run \`edge-watchlist check\` first`;
  try {
    if (!Deno.statSync(dirs.state).isDirectory) {
      err("ack: the state folder is not a folder");
      return 1;
    }
  } catch (e) {
    if (e instanceof Deno.errors.NotFound) {
      err(noHistory);
      return 1;
    }
    err("ack: the state folder could not be read");
    return 1;
  }
  for (const w of stateDirWarnings(dirs.state)) err(w);
  try {
    const loaded = loadClient(dirs.state, client, shownClient, err);
    const file = loaded.file;
    if (!file) {
      err(noHistory);
      return 1;
    }
    const ds = file.devices.find((d) => d.key === keyOf(device));
    if (!ds) {
      err(`ack: no device "${esc(device)}" in the history of ${shownClient}`);
      return 1;
    }
    const entry = ds.entries.find((e) => e.cve === cve);
    if (!entry) {
      err(`ack: no ${cve} for device "${esc(device)}" in the history of ${shownClient}`);
      return 1;
    }
    const at = (deps.now ?? (() => new Date()))().toISOString();
    entry.acknowledged_at = at;
    if (note !== undefined) entry.note = note;
    entry.events.push({ at, change: "acknowledged", note: note ?? null, verdict: entry.verdict, priority: entry.priority });
    file.updated_at = at;
    await saveClient(loaded, file);
    log(`Acknowledged ${cve} on device "${esc(device)}" of ${shownClient}.`);
    return 0;
  } catch (e) {
    if (e instanceof StateError) {
      err(`ack: ${e.message}`);
      return 1;
    }
    err("ack: the history file could not be read or written");
    return 1;
  }
}
