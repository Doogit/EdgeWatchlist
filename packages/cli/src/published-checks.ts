// U7.3g: the pure checks of published data (index.json and the data files it lists), moved out of
// sync.ts with no change. No Deno, node: or fetch use: the module runs on Deno (the CLI) and on Node
// (scripts that check a published index); the only platform API is WebCrypto's crypto.subtle.

// Largest data file an index entry may declare: the bucket's file_size_limit (migration 0018).
export const MAX_DATA_BYTES = 10 * 1024 * 1024;

// Most entries an index may list, and most bytes its fetched data files may add up to; a bigger
// index fails the sync (exit 2), so a broken or hostile index cannot fill the user's disk.
export const MAX_INDEX_FILES = 1000;
export const MAX_TOTAL_BYTES = 256 * 1024 * 1024;

// A `vendor-part` entry (U3.12, D-53) also carries its vendor slug, its part number and the set's part count.
export type IndexFileEntry = { kind: string; name: string; path: string; sha256: string; bytes: number; vendor?: string; part?: number; parts?: number };

// The local index: the remote index as verified, with files[] naming only files held and verified,
// and out_of_sync naming the vendors whose newer file could not be verified.
export type LocalIndex = {
  schema_version: string;
  seq: number;
  rules_format: string;
  latest_cli_version: string;
  status: { last_ingest_at: string; ingest_lag_minutes: number };
  files: IndexFileEntry[];
  out_of_sync: string[];
  [key: string]: unknown;
};

// A checked index.json; out_of_sync is added when it is stored.
export type RemoteIndex = LocalIndex;

// ARCHITECTURE 4.1: every data file path must match this, so a hostile index cannot write outside
// the data folder or make the CLI fetch anything but a published file.
export const DATA_PATH = /^v1\/(vendors\/[a-z0-9-]+|vendor-parts\/[a-z0-9-]+\.p[1-9][0-9]?|catalog|signals|safe-versions)\.[0-9a-f]{16}\.json$/;
// The top-level list each data kind must carry (schemas/v1).
export const LIST_OF: Record<string, string> = { catalog: "vendors", vendor: "cves", "vendor-part": "cves", signals: "cves", "safe-versions": "rows" };
// U3.12: a vendor is published as one `vendor` file or as one complete set of `vendor-part` files.
export const PART_NAME = /^([a-z0-9-]+)\.p([1-9][0-9]?)$/;
export const MAX_PARTS = 64;
export const isVendorKind = (kind: string) => kind === "vendor" || kind === "vendor-part";
// The vendor slug of a vendor or vendor-part entry (checked by checkIndex or isLocalEntry before use).
export const slugOf = (e: IndexFileEntry) => (e.kind === "vendor-part" ? (e.vendor as string) : e.name);
// A vendor-part entry's name is `<slug>.p<n>`, its vendor that slug, its part n, and parts 2 to 64 with n <= parts.
export const isPartEntry = (e: Obj): boolean => {
  const m = typeof e.name === "string" ? PART_NAME.exec(e.name) : null;
  return (
    m !== null &&
    e.vendor === m[1] &&
    e.part === Number(m[2]) &&
    Number.isInteger(e.parts) &&
    (e.parts as number) >= 2 &&
    (e.parts as number) <= MAX_PARTS &&
    (e.part as number) <= (e.parts as number)
  );
};
// The kinds every index lists exactly once.
export const SINGLE_KINDS = ["catalog", "signals", "safe-versions"];
// RFC 3339 date-time with a zone; Date.parse alone accepts much more.
export const RFC3339 = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d+)?(Z|[+-]\d{2}:\d{2})$/;
export const VENDOR_SLUG = /^[a-z0-9-]+$/;
// Site-only kinds (D-53, 2026-12-02): accepted, never fetched.
export const SITE_KINDS = new Set(["texts", "model-text"]);
// The kinds sync fetches. Any other kind (site-only, or one a later 1.x adds, D-47) is never fetched.
export const isData = (kind: string) => Object.hasOwn(LIST_OF, kind);
export const SCHEMA_1 = /^1\.(0|[1-9][0-9]*)$/;
export const CVE_ID = /^CVE-[0-9]{4}-[0-9]{4,}$/;

export type Obj = Record<string, unknown>;
export const isObj = (v: unknown): v is Obj => typeof v === "object" && v !== null && !Array.isArray(v);

export async function sha256Hex(bytes: Uint8Array): Promise<string> {
  const d = new Uint8Array(await crypto.subtle.digest("SHA-256", new Uint8Array(bytes)));
  return [...d].map((b) => b.toString(16).padStart(2, "0")).join("");
}

export function parseJson(bytes: Uint8Array): unknown {
  return JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(bytes));
}

// The index schema's required fields and types (schemas/v1/index.1.0.schema.json), the path
// allowlist and the kind/path/hash agreement. Returns the index or an error line.
export function checkIndex(bytes: Uint8Array, warn: (line: string) => void): RemoteIndex | string {
  let v: unknown;
  try {
    v = parseJson(bytes);
  } catch {
    return "index.json is not UTF-8 JSON";
  }
  if (!isObj(v)) return "index.json is not a JSON object";
  const sv = v.schema_version;
  // At most 9 digits a number: a longer one is not echoed, it is "not 1.x".
  const major = typeof sv === "string" ? /^(\d{1,9})\.\d{1,9}$/.exec(sv) : null;
  if (major && Number(major[1]) > 1) {
    return `index.json schema_version ${sv} is newer than this CLI reads; update the CLI (local data kept)`;
  }
  if (typeof sv !== "string" || !SCHEMA_1.test(sv)) return "index.json schema_version is not 1.x";
  if (typeof v.generated_at !== "string") return "index.json generated_at is not a string";
  // A seq past the safe range would make every later real index read as a rollback.
  if (!Number.isSafeInteger(v.seq) || (v.seq as number) < 0) return "index.json seq is not a whole number in range";
  if (typeof v.rules_format !== "string" || !/^[0-9]{1,9}\.[0-9]{1,9}\.[0-9]{1,9}$/.test(v.rules_format)) {
    return "index.json rules_format is not semver";
  }
  if (typeof v.latest_cli_version !== "string") return "index.json latest_cli_version is not a string";
  const c = v.coverage;
  if (!isObj(c) || typeof c.since !== "string" || typeof c.plus_kev !== "boolean") return "index.json coverage is invalid";
  const s = v.status;
  if (
    !isObj(s) ||
    typeof s.last_ingest_at !== "string" ||
    !RFC3339.test(s.last_ingest_at) ||
    Number.isNaN(Date.parse(s.last_ingest_at))
  ) {
    return "index.json status.last_ingest_at is not a date";
  }
  if (typeof s.ingest_lag_minutes !== "number" || s.ingest_lag_minutes < 0) {
    return "index.json status.ingest_lag_minutes is invalid";
  }
  if (typeof v.attribution !== "string") return "index.json attribution is not a string";
  if (!Array.isArray(v.files)) return "index.json files is not a list";
  if (v.files.length > MAX_INDEX_FILES) return `index.json lists more than ${MAX_INDEX_FILES} files`;
  const seen = new Set<string>();
  const unknown: number[] = []; // indexes of entries of an unknown kind
  let total = 0;
  for (const [i, e] of v.files.entries()) {
    const at = `index.json files[${i}]`;
    if (!isObj(e) || typeof e.kind !== "string" || typeof e.name !== "string" || typeof e.path !== "string") {
      return `${at} is invalid`;
    }
    const data = isData(e.kind);
    if (!data && !SITE_KINDS.has(e.kind)) {
      // D-47: a later 1.x may add a kind. Never fetched or written, so its path, hash and size need
      // no check, and its kind and name are fetched free text, so they are never printed.
      unknown.push(i);
      continue;
    }
    if (typeof e.sha256 !== "string" || !/^[0-9a-f]{64}$/.test(e.sha256)) return `${at} sha256 is invalid`;
    if (!Number.isInteger(e.bytes) || (e.bytes as number) < 0) return `${at} bytes is invalid`;
    if ((e.bytes as number) > MAX_DATA_BYTES) return `${at} bytes is over the ${MAX_DATA_BYTES}-byte limit`;
    if (data) {
      total += e.bytes as number;
      if (total > MAX_TOTAL_BYTES) return `index.json data files add up to more than ${MAX_TOTAL_BYTES} bytes`;
    }
    if (e.kind === "vendor" && !VENDOR_SLUG.test(e.name)) return `${at} has an invalid vendor name`;
    if (e.kind === "vendor-part" && !isPartEntry(e)) return `${at} is not a valid vendor part entry (name, vendor, part or parts)`;
    // The one path a publisher writes for this entry: kind, name and the sha256 prefix all agree.
    const stem = e.kind === "vendor" ? `vendors/${e.name}` : e.kind === "vendor-part" ? `vendor-parts/${e.name}` : e.kind;
    const want = `v1/${stem}.${e.sha256.slice(0, 16)}.json`;
    if (e.path !== want || (data && !DATA_PATH.test(e.path))) {
      return `${at} path is not an allowed published path for its kind and hash`;
    }
    if (seen.has(stem)) return `${at} repeats an earlier entry's kind and name`;
    seen.add(stem);
  }
  for (const k of SINGLE_KINDS) if (!seen.has(k)) return `index.json has no ${k} entry`;
  // One line for all of them, however many there are.
  if (unknown.length === 1) warn(`index.json files[${unknown[0]}] is of an unknown kind; skipped, never fetched (a newer CLI may read it)`);
  if (unknown.length > 1) {
    warn(
      `index.json files[${unknown[0]}] and ${unknown.length - 1} more entries are of an unknown kind; skipped, never fetched (a newer CLI may read them)`,
    );
  }
  return v as RemoteIndex;
}

// How a data file is named in messages. Only a vendor name is checked (a slug); any other entry's
// name is free text from the index, so it is never printed.
// A vendor-part's slug and part number are checked too.
export const labelOf = (e: IndexFileEntry) => (e.kind === "vendor" ? `vendor ${e.name}` : e.kind === "vendor-part" ? `vendor ${e.vendor} part ${e.part}` : e.kind);

// A data file's shape: a JSON object, schema_version 1.x and its top-level list. For a vendor file
// it returns the CVE ids, so a CVE that vanished can be recorded (D-59).
export function checkData(e: IndexFileEntry, bytes: Uint8Array): Set<string> | string {
  const at = labelOf(e);
  let v: unknown;
  try {
    v = parseJson(bytes);
  } catch {
    return `${at}: not UTF-8 JSON`;
  }
  if (!isObj(v)) return `${at}: not a JSON object`;
  const sv = v.schema_version;
  if (typeof sv === "string" && /^[1-9][0-9]{0,8}\.[0-9]{1,9}$/.test(sv) && Number(sv.split(".")[0]) > 1) {
    return `${at}: schema_version ${sv} is newer than this CLI reads; update the CLI`;
  }
  if (typeof sv !== "string" || !SCHEMA_1.test(sv)) return `${at}: schema_version is not 1.x`;
  const list = v[LIST_OF[e.kind]];
  if (!Array.isArray(list)) return `${at}: no ${LIST_OF[e.kind]} list`;
  const ids = new Set<string>();
  if (isVendorKind(e.kind)) {
    if (v.vendor !== slugOf(e)) return `${at}: its vendor field does not match the index entry`;
    if (e.kind === "vendor-part" && !(isObj(v.part) && v.part.n === e.part && v.part.of === e.parts)) {
      return `${at}: its part field does not match the index entry`;
    }
    for (const cve of list) {
      // The id is stored and printed, so only the schema's shape is accepted, never echoed back.
      if (!isObj(cve) || typeof cve.id !== "string" || !CVE_ID.test(cve.id)) return `${at}: a CVE id is missing or invalid`;
      ids.add(cve.id);
    }
  }
  return ids;
}

// What makes a vendor's listed files not one usable set, or null: one vendor file, or every part 1..parts
// listed once with one parts value (names are unique, so the count settles it), never both kinds.
export function setProblem(es: IndexFileEntry[]): string | null {
  if (es.some((e) => e.kind === "vendor") && es.some((e) => e.kind === "vendor-part")) return "listed both as one file and as a part set";
  if (es[0].kind === "vendor") return null;
  const of = es[0].parts;
  if (es.some((e) => e.parts !== of)) return "its part files disagree on the number of parts";
  if (es.length !== of) return `${es.length} of its ${of} part files are listed`;
  return null;
}
