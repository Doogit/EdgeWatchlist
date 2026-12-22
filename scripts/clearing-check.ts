// U7.3g: the clearing-move step of the ops check. It reads the live published files as the CLI does (sync.ts), compares
// them with the states kept in one directory (the workflow restores it from the Actions cache and saves it after), and
// returns the lines clearing-run.ts reports. What fails, and what an ack covers, is decided in clearing-series.ts.
//
//   <dir>/series.json          the series, written last
//   <dir>/index/<sha256>.json  the verified local index of each state in the series
//   <dir>/v1/...               every data file those indexes name, under its published path, stored once
//
// The files themselves are kept, not digests: diffStates runs the matcher on both states, and the bucket drops old files.
import { createHash } from "node:crypto";
import { existsSync, mkdirSync, readdirSync, readFileSync, renameSync, unlinkSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { loadLocalFile, loadVendorData } from "../packages/cli/src/local-data.ts";
import { DATA_PATH, isVendorKind, slugOf } from "../packages/cli/src/published-checks.ts";
import { LOCAL_INDEX, type LocalIndex, memoryStore, readLocalIndex, type Store, SUPPORTED_RULES_FORMAT_MAJOR, sync } from "../packages/cli/src/sync.ts";
import { type CatalogProductMeta, type DiffLimits, type DiffResult, type DiffState, type DiffVendor, diffStates, type VersionExamples } from "./clearing-moves.ts";
import { applyRun, BASELINE_RULE, baselineProblem, baselines, CLEARING_RULE, type ClearingAck, type Outcome, parseSeries, type Series, startSeries } from "./clearing-series.ts";

// Panel decision, 2026-12-21. A run makes two diffs, so the step timeout is above twice maxMs, and the heap is above
// maxRssBytes: inside a diff a cap ends the run, and fails it. The caps are not checked while the files are parsed, so
// there very large live files can still end the process (out of heap); the workflow records that as clearing-moves.
export const CLEARING_LIMITS: DiffLimits = { maxMs: 600_000, maxRssBytes: 2 * 1024 ** 3 };
// All downloads together, also below the step timeout: no request starts after it, and one takes at most REQUEST_MS.
const DOWNLOAD_MS = 4 * 60_000;
const REQUEST_MS = 30_000;

export interface ClearingDeps {
  dir: string;
  baseUrl: string;
  fetch: typeof fetch;
  now: () => Date;
  log: (line: string) => void; // the caller sanitises
  vendors: readonly unknown[]; // parsed catalog/vendors/*.json, for version_examples
  limits?: DiffLimits;
}
export type ClearingLines = Omit<Outcome, "series">;

const sha256 = (b: Uint8Array | string) => createHash("sha256").update(b).digest("hex");
const errText = (e: unknown) => (e instanceof Error ? e.message : String(e));

export function versionExamples(vendors: readonly unknown[]): VersionExamples {
  const out: VersionExamples = {};
  for (const v of vendors as { vendor: { slug: string }; products: { slug: string; version_examples?: string[] }[] }[]) {
    for (const p of v.products) out[`${v.vendor.slug}/${p.slug}`] = p.version_examples ?? [];
  }
  return out;
}

const readFile = (path: string): Uint8Array | null => (existsSync(path) ? new Uint8Array(readFileSync(path)) : null);

// One stored state as the CLI's Store: its index by hash, data files by published path.
const storedState = (dir: string, indexSha: string): Store => ({
  read: (name) => (name === LOCAL_INDEX ? readFile(join(dir, "index", `${indexSha}.json`)) : DATA_PATH.test(name) ? readFile(join(dir, name)) : null),
  write() {},
  remove() {},
});

/** The state diffStates reads, from a verified local copy. Throws when a file is missing or not in the expected form. */
async function buildState(store: Store): Promise<DiffState> {
  const index = readLocalIndex(store);
  if (!index) throw new Error("its index is missing");
  if (Number(index.rules_format.split(".")[0]) !== SUPPORTED_RULES_FORMAT_MAJOR) throw new Error("its rules_format is not one this check reads");
  const vendors: Record<string, DiffVendor> = {};
  for (const slug of new Set(index.files.filter((f) => isVendorKind(f.kind)).map(slugOf))) {
    const r = await loadVendorData(store, index, slug);
    if (!r.ok) throw new Error(`vendor ${slug}: ${r.code}`);
    vendors[slug] = r.data as unknown as DiffVendor;
  }
  // The loader refuses stale data; a stored state is old on purpose, so it is read as of its own ingest time.
  const asOf = () => new Date(index.status.last_ingest_at);
  const list = async (kind: string, key: string): Promise<unknown[]> => {
    const r = await loadLocalFile(store, kind, asOf);
    if (!r.ok) throw new Error(`its ${kind} file is missing or not valid`);
    if (!Array.isArray(r.data[key])) throw new Error(`its ${kind} file has no ${key} list`);
    return r.data[key] as unknown[];
  };
  const catalog = ((await list("catalog", "vendors")) as { slug: string; profile: string; products: CatalogProductMeta[] }[]).flatMap((v) =>
    v.products.map((p) => ({ vendor: v.slug, slug: p.slug, profile: v.profile, version_pattern: p.version_pattern ?? null, version_hint: p.version_hint ?? null })),
  );
  return { vendors, catalog, safeVersions: (await list("safe-versions", "rows")) as DiffState["safeVersions"] };
}

const indexFiles = (dir: string, sha: string): LocalIndex["files"] => {
  const bytes = readFile(join(dir, "index", `${sha}.json`));
  if (!bytes || sha256(bytes) !== sha) throw new Error("a stored index is missing or changed");
  return readLocalIndex(storedState(dir, sha))?.files ?? [];
};

/** The stored series with every file it needs present and unchanged, or why a new one must start. */
function loadSeries(dir: string, now: Date): Series | string {
  const text = readFile(join(dir, "series.json"));
  if (!text) return "there is no stored series (a first run or a cache miss)";
  const s = parseSeries(new TextDecoder().decode(text), now);
  if (typeof s === "string") return `the stored series is broken (${s})`;
  const seen = new Set<string>();
  try {
    for (const sha of new Set(s.entries.map((e) => e.index_sha256))) {
      for (const f of indexFiles(dir, sha)) {
        const id = `${f.path} ${f.sha256}`;
        if (seen.has(id)) continue;
        const bytes = readFile(join(dir, f.path));
        if (!bytes || sha256(bytes) !== f.sha256) return "a stored baseline file is missing or changed";
        seen.add(id);
      }
    }
  } catch (e) {
    return `the stored series is broken (${errText(e)})`;
  }
  return s;
}

/** Writes the live files and the series (last, by rename), then removes files that no state in the series names. */
function saveSeries(dir: string, s: Series, live: { sha: string; files: Map<string, Uint8Array> }): void {
  const put = (name: string, bytes: Uint8Array | string) => {
    mkdirSync(dirname(join(dir, name)), { recursive: true });
    writeFileSync(join(dir, name), bytes);
  };
  if (s.entries.some((e) => e.index_sha256 === live.sha)) {
    for (const [name, bytes] of live.files) {
      if (name === LOCAL_INDEX) put(`index/${live.sha}.json`, bytes);
      else if (DATA_PATH.test(name)) put(name, bytes);
    }
  }
  put("series.json.new", JSON.stringify(s));
  renameSync(join(dir, "series.json.new"), join(dir, "series.json"));

  const shas = new Set(s.entries.map((e) => e.index_sha256));
  const keep = new Set([...shas].flatMap((sha) => [`index/${sha}.json`, ...indexFiles(dir, sha).map((f) => f.path)]));
  for (const sub of ["index", "v1", "v1/vendors", "v1/vendor-parts"]) {
    if (!existsSync(join(dir, sub))) continue;
    for (const f of readdirSync(join(dir, sub), { withFileTypes: true })) {
      if (f.isFile() && !keep.has(`${sub}/${f.name}`)) unlinkSync(join(dir, sub, f.name));
    }
  }
}

/** Reads the live files, reusing the ones already stored. Throws unless every listed file verifies. */
async function readLive(d: ClearingDeps): Promise<{ sha: string; files: Map<string, Uint8Array>; state: DiffState }> {
  const mem = memoryStore();
  let downloaded = 0;
  // No local index is offered, so sync reads the whole index; the stored files only save downloads.
  const store: Store = {
    ...mem,
    read: (name) => mem.read(name) ?? (DATA_PATH.test(name) ? readFile(join(d.dir, name)) : null),
    write: (name, data) => {
      if (DATA_PATH.test(name)) downloaded += data.byteLength;
      mem.write(name, data);
    },
  };
  const deadline = performance.now() + DOWNLOAD_MS;
  const limited: typeof fetch = async (url, init) => {
    if (performance.now() > deadline) throw new Error("the time for all downloads is used up");
    return d.fetch(url, init);
  };
  const r = await sync(store, { fetch: limited, baseUrl: d.baseUrl, now: d.now, cliVersion: "0.0.0", timeoutMs: REQUEST_MS });
  if (r.exitCode !== 0 || r.outOfSync.length > 0) throw new Error(r.messages.filter((m) => !m.startsWith("a newer CLI")).join("; ") || "sync failed");
  const index = mem.read(LOCAL_INDEX) as Uint8Array;
  d.log(`${CLEARING_RULE}: downloaded ${downloaded} bytes of data files`);
  return { sha: sha256(index), files: mem.files, state: await buildState(store) };
}

export async function runClearingCheck(d: ClearingDeps, acks: readonly ClearingAck[]): Promise<ClearingLines> {
  const now = d.now();
  const limits = d.limits ?? CLEARING_LIMITS;
  const examples = versionExamples(d.vendors);
  const found = loadSeries(d.dir, now);
  const out: ClearingLines = { fails: [], warns: [], notes: [] };

  let live: Awaited<ReturnType<typeof readLive>>;
  try {
    live = await readLive(d);
  } catch (e) {
    out.fails.push(`${CLEARING_RULE}: the live data was not read, so no move was counted: ${errText(e)}`);
    if (typeof found === "string") out.fails.push(`${BASELINE_RULE}: ${found}, and no new series could start`);
    return out;
  }

  const diff = (name: string, from: DiffState): DiffResult => {
    const r = diffStates(from, live.state, examples, limits);
    d.log(`${CLEARING_RULE}: ${name} diff took ${Math.round(r.metrics.elapsedMs / 1000)} s, peak memory ${Math.round(r.metrics.rssBytes / 1024 ** 2)} MiB`);
    return r;
  };

  // A failed save must not hide the lines already computed.
  const save = (s: Series, to: ClearingLines) => {
    try {
      saveSeries(d.dir, s, live);
    } catch (e) {
      to.fails.push(`${CLEARING_RULE}: the series was not saved: ${errText(e)}`);
    }
  };
  const restart = (why: string): ClearingLines => {
    // A state joins a series only if it can be compared, so the first one is compared with itself.
    const self = diff("first state", live.state);
    if (!self.ok) {
      out.fails.push(`${CLEARING_RULE}: the live data could not be compared: ${self.reason}`);
      out.fails.push(`${BASELINE_RULE}: ${why}, and no new series could start`);
      return out;
    }
    const s = startSeries(live.sha, now);
    out.fails.push(baselineProblem(s, now, why) as string);
    save(s, out);
    return out;
  };
  if (typeof found === "string") return restart(found);

  const base = baselines(found, now);
  let from: { sudden: DiffState; slow: DiffState };
  try {
    const sudden = await buildState(storedState(d.dir, base.sudden.index_sha256));
    from = { sudden, slow: base.slow.index_sha256 === base.sudden.index_sha256 ? sudden : await buildState(storedState(d.dir, base.slow.index_sha256)) };
  } catch (e) {
    return restart(`a stored baseline could not be read (${errText(e)})`);
  }
  const sudden = diff("sudden", from.sudden);
  const slow = from.slow === from.sudden ? sudden : diff("slow", from.slow);
  const { series, ...lines } = applyRun(found, live.sha, { sudden, slow }, acks, now);
  // The whole list of a failing diff, one line per move: an ack approves it by its hash.
  const printed = new Set<string>();
  for (const r of [sudden, slow]) {
    if (!r.ok || printed.has(r.hash) || !lines.fails.some((l) => l.endsWith(r.hash))) continue;
    printed.add(r.hash);
    d.log(`${CLEARING_RULE}: move list ${r.hash}:`);
    // Fetched text: the Actions runner runs "##[name]" anywhere in a line. The escape keeps the JSON valid.
    for (const m of r.moves) d.log(`move ${JSON.stringify(m).replaceAll("#", "\\u0023")}`);
  }
  const young = baselineProblem(series, now);
  if (young) lines.fails.push(young);
  save(series, lines);
  return lines;
}
