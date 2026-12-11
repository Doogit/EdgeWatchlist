import type { Dirs } from "../main.ts";
import { loadLocalFile } from "../local-data.ts";
import { diskStore, type Store } from "../sync.ts";

// U4.8: prints the published safe-version table (ARCHITECTURE 4.2) from the synced local copy.
// Exit codes: 0 printed; 2 not printed: an argument was given, there is no synced data, the data is
// stale (older than 24 hours: refused, never printed; run sync), the table is out of sync, missing
// or malformed. A refusal never prints an empty table. The output says "lowest version with no
// listed CVE" (D-68) and never the word the command is named for.

// The statuses this CLI knows (ARCHITECTURE 4.2). Any other value is shown as unknown, never as clear (D-47).
const STATUSES = new Set([
  "clear_from",
  "no_fix",
  "enumerated_only",
  "unparsed",
  "unmapped",
  "no_data_in_window",
  "pattern_not_set",
]);
const KINDS = new Set(["first_fixed", "later_than"]);
const MAX_CELL = 200;

// Fetched strings are untrusted (rule 5): control, format, surrogate and line-separator characters
// are shown as \xNN or \u{N}, and a long string is clipped.
function show(s: string): string {
  const chars = Array.from(s);
  const clipped = chars.length > MAX_CELL ? `${chars.slice(0, MAX_CELL).join("")}...` : s;
  return Array.from(clipped, (c) => {
    if (!/[\p{Cc}\p{Cf}\p{Cs}\p{Zl}\p{Zp}]/u.test(c)) return c;
    const n = c.codePointAt(0) as number;
    return n < 0x100 ? `\\x${n.toString(16).padStart(2, "0")}` : `\\u{${n.toString(16)}}`;
  }).join("");
}

type Row = { product: string; train: string; status: unknown; lowest_clear: unknown; lowest_clear_kind: unknown };

function asRows(data: Record<string, unknown>): Row[] | null {
  if (!Array.isArray(data.rows)) return null;
  for (const r of data.rows) {
    if (typeof r !== "object" || r === null || Array.isArray(r)) return null;
    if (typeof r.product !== "string" || typeof r.train !== "string" || typeof r.status !== "string") return null;
    if (r.lowest_clear !== null && typeof r.lowest_clear !== "string") return null;
    if (r.lowest_clear_kind !== null && typeof r.lowest_clear_kind !== "string") return null;
  }
  return data.rows as Row[];
}

export async function safeVersions(
  store: Store,
  now: () => Date,
): Promise<{ exitCode: 0 | 2; out: string[]; err: string[] }> {
  const fail = (why: string) => ({ exitCode: 2 as const, out: [], err: [`safe-versions: ${why}`] });
  const r = await loadLocalFile(store, "safe-versions", now);
  if (!r.ok) return fail(r.reason);
  const rows = asRows(r.data);
  if (rows === null) return fail("the local table is malformed; run `edge-watchlist sync`");

  const table: string[][] = [["product", "train", "lowest", "kind", "status"]];
  for (const row of rows) {
    // A version is shown only for a known status of clear_from with a version and a known kind; any
    // other row prints as unknown or with its own known status and no version.
    const known = STATUSES.has(row.status as string);
    const clear = row.status === "clear_from";
    const usable = clear && typeof row.lowest_clear === "string" && row.lowest_clear !== "" && KINDS.has(row.lowest_clear_kind as string);
    if (clear && !usable) table.push([show(row.product), show(row.train), "-", "-", "unknown"]);
    else if (!known) table.push([show(row.product), show(row.train), "-", "-", "unknown"]);
    else if (usable) {
      table.push([show(row.product), show(row.train), show(row.lowest_clear as string), row.lowest_clear_kind as string, "clear_from"]);
    } else table.push([show(row.product), show(row.train), "-", "-", row.status as string]);
  }
  const width = [0, 1, 2, 3].map((i) => Math.max(...table.map((t) => Array.from(t[i]).length)));
  const lines = table.map((t) => `${t.slice(0, 4).map((c, i) => c + " ".repeat(width[i] - Array.from(c).length)).join("  ")}  ${t[4]}`);
  const out = [
    "Per product and release train: the lowest version with no listed CVE.",
    `Data as of ${r.index.status.last_ingest_at}.`,
    "",
    ...lines,
    "",
    "A train with no row is unknown, never clear. Not listed means not mentioned by any CVE record.",
  ];
  return { exitCode: 0, out, err: [] };
}

export async function run(args: string[], dirs: Dirs): Promise<number> {
  if (args.length > 0) {
    console.error("safe-versions: takes no arguments");
    return 2;
  }
  try {
    const r = await safeVersions(diskStore(dirs.data), () => new Date());
    for (const l of r.out) console.log(l);
    for (const l of r.err) console.error(l);
    return r.exitCode;
  } catch (e) {
    console.error(`safe-versions: ${e instanceof Error ? e.message : String(e)}`);
    return 2;
  }
}
