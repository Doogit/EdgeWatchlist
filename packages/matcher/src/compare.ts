// Version tokenizing and ordering. Deliberately conservative: anything that is
// not a plain numeric dotted/dashed version is treated as "not orderable" and
// can only be matched by equality.

export type Token = number | string;

const PRERELEASE = new Set(["alpha", "beta", "rc", "pre", "dev", "preview"]);

export function tokenize(v: string): Token[] {
  const out: Token[] = [];
  for (const m of v.toLowerCase().matchAll(/\d+|[a-z]+/g)) {
    out.push(/^\d/.test(m[0]) ? Number(m[0]) : m[0]);
  }
  return out;
}

/** True when the string is purely numeric components joined by . - _ or + */
export function isOrderable(v: string | undefined): v is string {
  return v !== undefined && /^\d+([._+-]\d+)*$/.test(v);
}

/** -1, 0, 1. Missing trailing numeric components count as zero (12.0 == 12.0.0). */
export function compareVersions(a: string, b: string): number {
  const ta = tokenize(a);
  const tb = tokenize(b);
  const n = Math.max(ta.length, tb.length);
  for (let i = 0; i < n; i++) {
    const x = ta[i];
    const y = tb[i];
    if (x === y) continue;
    if (x === undefined || y === undefined) {
      // One side ran out of components: a trailing zero is a tie, so keep going.
      if (x === undefined && y === undefined) throw new Error("unreachable: equal components were skipped above");
      const r = x === undefined ? -missingVs(y as number) : missingVs(x);
      if (r !== 0) return r;
      continue;
    }
    if (typeof x === "number" && typeof y === "number") return x < y ? -1 : 1;
    if (typeof x === "string" && typeof y === "string") return x < y ? -1 : 1;
    return typeof x === "number" ? 1 : -1;
  }
  return 0;
}

// How a present token compares with an absent one: 0 if it is a zero,
// negative if it is a pre-release tag, positive otherwise.
function missingVs(t: Token): number {
  if (typeof t === "number") return t === 0 ? 0 : 1;
  return PRERELEASE.has(t) ? -1 : 1;
}

/** Equality for versions that cannot be ordered (e.g. Cisco "14SU1", "3.3 Patch 2"). */
export function normalizeForEquality(v: string): string {
  return v.toLowerCase().replace(/\s+/g, " ").trim();
}

export function startsWithTokens(v: string, prefix: string): boolean {
  const tv = tokenize(v);
  const tp = tokenize(prefix);
  // A missing installed component counts as zero, as in compareVersions ("7" is in the "7.0" train).
  return tp.every((t, i) => (tv[i] ?? 0) === t);
}
