import { existsSync, readdirSync, readFileSync, realpathSync } from "node:fs";
import { basename } from "node:path";
import { fileURLToPath } from "node:url";

export interface Issue {
  file: string;
  message: string;
}

export interface CatalogFile {
  path: string;
  text: string;
}

const SLUG = /^[a-z0-9]+(-[a-z0-9]+)*$/;
const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
const VERSION_HINT_MAX = 200;
const CVE_ID = /^CVE-\d{4}-\d{4,}$/;
// Alias vendor strings that name no vendor (D-48, 2026-12-14): the matcher's "no value" strings
// (packages/matcher/src/normalize.ts NA) and "IntelliShield". Ingest reads every alias vendor string as one of the
// vendor's strings, so such an alias would pull every record with that vendor, from any assigner, into this vendor.
// A copy (the scripts do not import the matcher); catalog-kev-attributions.test.ts pins it to the matcher's NA.
export const NO_VENDOR: ReadonlySet<string> = new Set(["", "n/a", "na", "unspecified", "unknown", "-", "none", "not applicable", "intellishield"]);

type Obj = Record<string, unknown>;
const isObj = (v: unknown): v is Obj => typeof v === "object" && v !== null && !Array.isArray(v);
const nonEmpty = (v: unknown): v is string => typeof v === "string" && v.trim() !== "";

// Above this many backtracking choices a pattern is refused, as the matcher does (D-22).
const MAX_BACKTRACK_CHOICES = 10_000;

// True if a regex source has "|" outside every group (ignores escapes and character classes).
export function hasTopLevelAlternation(src: string): boolean {
  let depth = 0;
  let inClass = false;
  for (let i = 0; i < src.length; i++) {
    const c = src[i];
    if (c === "\\") i++;
    else if (inClass) inClass = c !== "]";
    else if (c === "[") inClass = true;
    else if (c === "(") depth++;
    else if (c === ")") depth--;
    else if (c === "|" && depth === 0) return true;
  }
  return false;
}

// Bounds a pattern's backtracking: the number of ways it can match one string, as a product of quantifier and
// alternation choices. Infinity for a quantified group that holds a quantifier or a |, a lookaround or a
// backreference. Twin of backtrackChoices in packages/matcher/src/evaluate.ts, which explains the scoring
// (scripts do not import the matcher); keep the two in step.
export function backtrackChoices(src: string): number {
  // Per open group: [sum of finished alternatives, product of the current one, holds a quantifier or |].
  const stack: [number, number, boolean][] = [[0, 1, false]];
  for (let i = 0; i < src.length; i++) {
    const c = src[i];
    let atom = 1;
    let inner = false;
    if (c === "(") {
      if (/^\(\?<?[=!]/.test(src.slice(i))) return Number.POSITIVE_INFINITY; // lookaround
      stack.push([0, 1, false]);
      if (src[i + 1] === "?") i++; // group prefix (?: or (?<n>: not a quantifier
      continue;
    }
    if (c === "|") {
      const top = stack[stack.length - 1];
      top[0] += top[1];
      top[1] = 1;
      top[2] = true;
      continue;
    }
    if (c === ")") {
      if (stack.length === 1) return Number.POSITIVE_INFINITY; // unbalanced: does not compile anyway
      const g = stack.pop() as [number, number, boolean];
      atom = g[0] + g[1];
      inner = g[2];
    } else if (c === "\\") {
      if (/[1-9k]/.test(src[i + 1] ?? "")) return Number.POSITIVE_INFINITY; // backreference
      i++;
    } else if (c === "[") {
      for (i++; i < src.length && src[i] !== "]"; i++) if (src[i] === "\\") i++;
    }
    const top = stack[stack.length - 1];
    const q = /^(?:[?*+]|\{(\d+)(,(\d*))?\})\??/.exec(src.slice(i + 1));
    if (q) {
      if (inner && q[0][0] !== "?") return Number.POSITIVE_INFINITY; // quantified group holding a quantifier or |
      if (q[0][0] === "?") atom += 1;
      else if (q[1] === undefined || q[3] === "") atom *= 65; // +, *, {n,}
      else if (q[2] !== undefined) atom *= Number(q[3]) - Number(q[1]) + 1; // {n,m}
      i += q[0].length;
    }
    if (q || inner) top[2] = true;
    top[1] *= atom;
  }
  const root = stack[0];
  return stack.length === 1 ? root[0] + root[1] : Number.POSITIVE_INFINITY;
}

const QUOTED_EVIDENCE_FROM = "2026-12-22";
// A real quoted phrase: an opening quote not glued to a word before it, a closing quote not glued to a word after it,
// and 3 or more non-space characters between them with at least one letter or digit.
const hasQuotedPhrase = (s: string): boolean =>
  [...s.matchAll(/(?<!\w)"([^"]*)"(?!\w)/g)].some((m) => /[A-Za-z0-9]/.test(m[1]) && m[1].replace(/\s/g, "").length >= 3);

// Collects shape issues for one file; returns issue messages.
function checkShape(j: unknown, todayUtc: string): string[] {
  const out: string[] = [];
  const unknownKeys = (o: Obj, allowed: string[], path: string) => {
    for (const k of Object.keys(o)) if (!allowed.includes(k)) out.push(`${path ? `${path}.` : ""}${k}: unknown key`);
  };
  const str = (o: Obj, k: string, path: string) => {
    if (!nonEmpty(o[k])) out.push(`${path}.${k}: must be a non-empty string`);
  };
  const bool = (o: Obj, k: string, path: string) => {
    if (typeof o[k] !== "boolean") out.push(`${path}.${k}: must be a boolean`);
  };
  // mode "nonempty": array and entries non-empty; "entries": array may be empty, entries non-empty.
  const strArray = (o: Obj, k: string, path: string, mode: "nonempty" | "entries") => {
    const a = o[k];
    if (!Array.isArray(a)) {
      out.push(`${path}.${k}: must be an array`);
      return;
    }
    if (mode === "nonempty" && a.length === 0) out.push(`${path}.${k}: must not be empty`);
    a.forEach((x, i) => {
      if (!nonEmpty(x)) out.push(`${path}.${k}[${i}]: must be a non-empty string`);
    });
  };

  const hosts: string[] = isObj(j) && isObj(j.vendor) && Array.isArray(j.vendor.hosts) ? (j.vendor.hosts as unknown[]).filter(nonEmpty) : [];
  // https only, and the host must be one of the vendor's own hosts.
  const checkUrl = (u: unknown, path: string) => {
    let url: URL | undefined;
    try {
      url = typeof u === "string" ? new URL(u) : undefined;
    } catch {}
    if (!url) out.push(`${path}: must be a URL`);
    else if (url.protocol !== "https:") out.push(`${path}: must be https`);
    else if (!hosts.includes(url.hostname)) out.push(`${path}: host "${url.hostname}" is not in vendor.hosts`);
  };
  const isDate = (s: unknown): s is string => {
    // Year 0000 parses in JS but is no Postgres date, so the seed would refuse it.
    if (typeof s !== "string" || !/^\d{4}-\d{2}-\d{2}$/.test(s) || s.startsWith("0000")) return false;
    const d = new Date(s);
    return !Number.isNaN(d.getTime()) && d.toISOString().startsWith(s);
  };
  // One day of slack: a maintainer east of UTC who writes their local date must not turn CI red.
  const latestAsOf = new Date(Date.parse(todayUtc) + 86_400_000).toISOString().slice(0, 10);
  const checkTrains = (t: unknown, path: string) => {
    if (!Array.isArray(t)) {
      out.push(`${path}: must be an array`);
      return;
    }
    const seen = new Set<string>();
    t.forEach((r, i) => {
      const rp = `${path}[${i}]`;
      if (!isObj(r)) {
        out.push(`${rp}: must be an object`);
        return;
      }
      unknownKeys(r, ["train", "eol_date", "status", "source_url", "as_of"], rp);
      str(r, "train", rp);
      if (nonEmpty(r.train)) {
        if (seen.has(r.train)) out.push(`${rp}.train: "${r.train}" listed twice for this product`);
        seen.add(r.train);
      }
      if (r.status !== "supported" && r.status !== "end_of_life" && r.status !== "unknown") out.push(`${rp}.status: must be supported, end_of_life or unknown`);
      if (r.eol_date !== null && !isDate(r.eol_date)) out.push(`${rp}.eol_date: must be YYYY-MM-DD or null`);
      if (!isDate(r.as_of)) out.push(`${rp}.as_of: must be a YYYY-MM-DD date`);
      else if (r.as_of > latestAsOf) out.push(`${rp}.as_of: is in the future`);
      if (r.train === "*") {
        if (t.length > 1) out.push(`${rp}.train: "*" must be the only row for this product`);
        if (r.status !== "unknown") out.push(`${rp}.status: a "*" row must be unknown`);
        if (r.eol_date !== null) out.push(`${rp}.eol_date: a "*" row must have eol_date null`);
        if (r.source_url !== null) out.push(`${rp}.source_url: a "*" row must have source_url null`);
      } else checkUrl(r.source_url, `${rp}.source_url`);
      if (r.status === "supported" && isDate(r.eol_date) && isDate(r.as_of) && r.eol_date <= r.as_of) out.push(`${rp}.eol_date: a supported row cannot have eol_date on or before its as_of`);
    });
  };

  if (!isObj(j)) return ["top level must be an object"];
  unknownKeys(j, ["vendor", "products", "out_of_scope", "kev_attributions", "unverified_overrides", "multi_product_aliases"], "");

  // Optional (D-13/D-47/D-48 2026-12-21): one CNA product string mapped to >=2 catalog products of this vendor,
  // only while every CNA rule on the entry passes the conservative unreadability gate. Absent is the same as empty.
  if (j.multi_product_aliases !== undefined) {
    if (!Array.isArray(j.multi_product_aliases)) out.push("multi_product_aliases: must be an array");
    else
      j.multi_product_aliases.forEach((r, i) => {
        const rp = `multi_product_aliases[${i}]`;
        if (!isObj(r)) {
          out.push(`${rp}: must be an object`);
          return;
        }
        unknownKeys(r, ["cna_vendor", "cna_product", "products", "evidence", "reviewed"], rp);
        str(r, "cna_vendor", rp);
        str(r, "cna_product", rp);
        strArray(r, "products", rp, "nonempty");
        if (Array.isArray(r.products) && r.products.length < 2) out.push(`${rp}.products: must list at least 2 products`);
        str(r, "evidence", rp);
        if (!isDate(r.reviewed)) out.push(`${rp}.reviewed: must be a YYYY-MM-DD date`);
      });
  }

  // Optional (U2.16, D-47 2026-12-16): CVEs whose CNA data leaves out versions the vendor's advisory calls affected.
  // Every clear verdict of the listed products' CNA entries for the CVE becomes unverified. Absent is the same as empty.
  if (j.unverified_overrides !== undefined) {
    if (!Array.isArray(j.unverified_overrides)) out.push("unverified_overrides: must be an array");
    else
      j.unverified_overrides.forEach((r, i) => {
        const rp = `unverified_overrides[${i}]`;
        if (!isObj(r)) {
          out.push(`${rp}: must be an object`);
          return;
        }
        unknownKeys(r, ["cve_id", "products", "reason", "evidence", "reviewed"], rp);
        if (typeof r.cve_id !== "string" || !CVE_ID.test(r.cve_id)) out.push(`${rp}.cve_id: must be a CVE id such as CVE-2025-25249`);
        strArray(r, "products", rp, "nonempty");
        str(r, "reason", rp);
        str(r, "evidence", rp);
        if (!isDate(r.reviewed)) out.push(`${rp}.reviewed: must be a YYYY-MM-DD date`);
        // Item 15 PR 4: a row reviewed on or after 2026-12-22 quotes the description text it rests on: evidence holds a
        // straight double-quoted phrase with at least 3 non-space characters inside. Earlier rows predate the rule and are not held to it. The lint checks the form; the phrase itself is checked
        // against the CVE description in the row's own PR.
        if (isDate(r.reviewed) && r.reviewed >= QUOTED_EVIDENCE_FROM && typeof r.evidence === "string" && !hasQuotedPhrase(r.evidence))
          out.push(`${rp}.evidence: rows reviewed on or after ${QUOTED_EVIDENCE_FROM} must quote the description text in a double-quoted phrase ("...", 3 or more non-space characters)`);
      });
  }

  // Optional (D-13, 2026-12-14): KEV records whose CNA vendor names no catalog vendor, put on this file's products
  // by hand. Pinned to the record's assigner org id and its exact CNA strings; absent is the same as empty.
  if (j.kev_attributions !== undefined) {
    if (!Array.isArray(j.kev_attributions)) out.push("kev_attributions: must be an array");
    else
      j.kev_attributions.forEach((r, i) => {
        const rp = `kev_attributions[${i}]`;
        if (!isObj(r)) {
          out.push(`${rp}: must be an object`);
          return;
        }
        unknownKeys(r, ["cve_id", "assigner_org_id", "cna_vendor", "cna_product", "products", "basis", "reviewed"], rp);
        if (typeof r.cve_id !== "string" || !CVE_ID.test(r.cve_id)) out.push(`${rp}.cve_id: must be a CVE id such as CVE-2017-6739`);
        if (typeof r.assigner_org_id !== "string" || !UUID.test(r.assigner_org_id)) out.push(`${rp}.assigner_org_id: must be a lowercase UUID`);
        // Compared exactly with the record's CNA strings; the vendor may be empty (an empty CNA vendor).
        if (typeof r.cna_vendor !== "string") out.push(`${rp}.cna_vendor: must be a string`);
        str(r, "cna_product", rp);
        strArray(r, "products", rp, "nonempty");
        str(r, "basis", rp);
        if (!isDate(r.reviewed)) out.push(`${rp}.reviewed: must be a YYYY-MM-DD date`);
      });
  }

  // Optional: known strings that map to no product, with a reason (D-13). Seeded as
  // product_aliases rows with product_id null; absent is the same as empty.
  if (j.out_of_scope !== undefined) {
    if (!Array.isArray(j.out_of_scope)) out.push("out_of_scope: must be an array");
    else
      j.out_of_scope.forEach((e, i) => {
        const ep = `out_of_scope[${i}]`;
        if (!isObj(e)) {
          out.push(`${ep}: must be an object`);
          return;
        }
        unknownKeys(e, ["source", "vendor", "product", "reason"], ep);
        for (const k of ["source", "vendor", "product", "reason"]) str(e, k, ep);
      });
  }

  const v = j.vendor;
  if (!isObj(v)) out.push("vendor: must be an object");
  else {
    unknownKeys(
      v,
      [
        "slug",
        "name",
        "profile",
        "status",
        "vendor_strings",
        "filed_by",
        "own_filers",
        "own_filer_org_ids",
        "own_filers_reviewed",
        "notes",
        "hosts",
        "hardware_eol_url",
      ],
      "vendor",
    );
    for (const k of ["slug", "name", "profile", "status"]) str(v, k, "vendor");
    if (nonEmpty(v.slug) && !SLUG.test(v.slug)) out.push("vendor.slug: must be lowercase letters, digits and single hyphens");
    strArray(v, "vendor_strings", "vendor", "nonempty");
    if (Array.isArray(v.vendor_strings)) {
      const seenStrings = new Set<string>();
      v.vendor_strings.forEach((x, i) => {
        if (!nonEmpty(x)) return;
        const k = x.trim().toLowerCase().replace(/\s+/g, " ");
        if (seenStrings.has(k)) out.push(`vendor.vendor_strings[${i}]: "${x}" listed twice`);
        seenStrings.add(k);
      });
    }
    strArray(v, "filed_by", "vendor", "entries");
    strArray(v, "own_filers", "vendor", "entries");
    // Required (may be empty): the seed writes it as given, so a missing key must not read as "none".
    if (!Array.isArray(v.own_filer_org_ids)) out.push("vendor.own_filer_org_ids: must be an array");
    else {
      const seenIds = new Set<string>();
      v.own_filer_org_ids.forEach((x, i) => {
        if (typeof x !== "string" || !UUID.test(x)) out.push(`vendor.own_filer_org_ids[${i}]: must be a lowercase UUID`);
        else if (seenIds.has(x)) out.push(`vendor.own_filer_org_ids[${i}]: "${x}" listed twice`);
        else seenIds.add(x);
      });
    }
    bool(v, "own_filers_reviewed", "vendor");
    if (v.notes !== undefined && typeof v.notes !== "string") out.push("vendor.notes: must be a string");
    if (v.hosts !== undefined) strArray(v, "hosts", "vendor", "nonempty");
    if (v.hardware_eol_url !== undefined) checkUrl(v.hardware_eol_url, "vendor.hardware_eol_url");
  }

  if (!Array.isArray(j.products)) out.push("products: must be an array");
  else {
    if (j.products.length === 0) out.push("products: must not be empty");
    j.products.forEach((p, i) => {
      const pp = `products[${i}]`;
      if (!isObj(p)) {
        out.push(`${pp}: must be an object`);
        return;
      }
      unknownKeys(p, ["slug", "name", "kind", "reviewed", "aliases", "cpe", "platforms", "version_hint", "version_pattern", "partial_exact_lists", "observed", "trains", "upgrade_url"], pp);
      // Optional; absent is seeded as false. Set only on evidence (D-26, 2026-12-11); a change needs a NORMALIZER_VERSION bump.
      if (p.partial_exact_lists !== undefined) bool(p, "partial_exact_lists", pp);
      // Optional; absent is seeded as null.
      if (p.version_hint !== undefined && p.version_hint !== null && !(nonEmpty(p.version_hint) && p.version_hint.length <= VERSION_HINT_MAX))
        out.push(`${pp}.version_hint: must be a non-empty string of at most ${VERSION_HINT_MAX} characters, or null`);
      // Optional; absent is seeded as null. An anchored JavaScript RegExp source (D-22).
      const vp = p.version_pattern;
      if (vp !== undefined && vp !== null) {
        if (!(nonEmpty(vp) && vp.length <= VERSION_HINT_MAX)) out.push(`${pp}.version_pattern: must be a non-empty string of at most ${VERSION_HINT_MAX} characters, or null`);
        else {
          try {
            new RegExp(vp);
          } catch {
            out.push(`${pp}.version_pattern: must compile as a JavaScript regular expression`);
          }
          // "\$" is a literal dollar, not the end anchor: the final "$" must follow an even run of backslashes.
          if (!vp.startsWith("^") || !/(^|[^\\])(\\\\)*\$$/.test(vp)) out.push(`${pp}.version_pattern: must start with "^" and end with "$"`);
          // A top-level "|" splits the anchors: "^a|b$" matches any string that starts with a.
          if (hasTopLevelAlternation(vp)) out.push(`${pp}.version_pattern: must not use "|" outside a group; wrap alternatives as ^(?:a|b)$`);
          const score = backtrackChoices(vp);
          if (!(score <= MAX_BACKTRACK_CHOICES))
            out.push(
              `${pp}.version_pattern: must not quantify a group that contains a quantifier or a |, use lookarounds or backreferences, or allow more than 10000 backtracking choices (catastrophic backtracking); this pattern scores ${score}; use bounded {n,m} with small ranges, e.g. \\d{1,3}; a group followed by ? is allowed`,
            );
        }
      }
      if (p.upgrade_url !== undefined) checkUrl(p.upgrade_url, `${pp}.upgrade_url`);
      if (p.trains !== undefined) checkTrains(p.trains, `${pp}.trains`);
      str(p, "slug", pp);
      if (typeof p.slug === "string" && !SLUG.test(p.slug)) out.push(`${pp}.slug: must be lowercase letters, digits and single hyphens`);
      str(p, "name", pp);
      if (p.kind !== null && typeof p.kind !== "string") out.push(`${pp}.kind: must be a string or null`);
      bool(p, "reviewed", pp);
      strArray(p, "cpe", pp, "entries");
      strArray(p, "platforms", pp, "entries");
      if (!Array.isArray(p.aliases) || p.aliases.length === 0) out.push(`${pp}.aliases: must be a non-empty array`);
      else {
        p.aliases.forEach((a, n) => {
          const ap = `${pp}.aliases[${n}]`;
          if (!isObj(a)) {
            out.push(`${ap}: must be an object`);
            return;
          }
          unknownKeys(a, ["source", "vendor", "product"], ap);
          for (const k of ["source", "vendor", "product"]) str(a, k, ap);
        });
      }
      const o = p.observed;
      if (!isObj(o)) out.push(`${pp}.observed: must be an object`);
      else {
        unknownKeys(o, ["cves", "version_examples"], `${pp}.observed`);
        if (!Number.isSafeInteger(o.cves) || (o.cves as number) < 0) out.push(`${pp}.observed.cves: must be a non-negative integer`);
        strArray(o, "version_examples", `${pp}.observed`, "entries");
      }
    });
  }
  return out;
}

const norm = (s: string) => s.trim().toLowerCase().replace(/\s+/g, " ");
const aliasKey = (vendor: string, product: string) => `${norm(vendor)}\0${norm(product)}`;

// today: YYYY-MM-DD (UTC), injectable for tests.
export function checkCatalog(files: CatalogFile[], today: string = new Date().toISOString().slice(0, 10)): Issue[] {
  const issues: Issue[] = [];
  const vendors = new Map<string, string>(); // slug -> path
  const products = new Map<string, string>();
  const aliases = new Map<string, string>();
  const attributed = new Map<string, string>(); // kev_attributions cve_id -> path
  const overridden = new Map<string, string>(); // unverified_overrides cve_id -> path

  if (files.length === 0) return [{ file: "(none)", message: "no vendor files found" }];

  for (const f of files) {
    const add = (message: string) => issues.push({ file: f.path, message });
    let json: unknown;
    try {
      json = JSON.parse(f.text);
    } catch (e) {
      add(`invalid JSON: ${(e as Error).message}`);
      continue;
    }
    const shape = checkShape(json, today);
    for (const m of shape) add(m);
    if (shape.length > 0) continue; // only well-formed files take part in cross-file checks

    const {
      vendor,
      products: prods,
      out_of_scope: oos = [],
    } = json as { vendor: { slug: string }; products: Obj[]; out_of_scope?: { source: string; vendor: string; product: string }[] };
    if (basename(f.path) !== `${vendor.slug}.json`) add(`file name must be ${vendor.slug}.json`);

    const prevVendor = vendors.get(vendor.slug);
    if (prevVendor !== undefined) add(`duplicate vendor slug "${vendor.slug}" (already in ${basename(prevVendor)})`);
    else vendors.set(vendor.slug, f.path);

    // Every alias and out-of-scope vendor string must be one the vendor file declares.
    const vendorStrings = (json as { vendor: { vendor_strings?: string[] } }).vendor.vendor_strings ?? [];
    const declared = new Set(vendorStrings.map(norm));
    // Ingest classifies vendors before multi-product lookup. Declarations alone never reach catalogFromRows.
    const ingestVendors = new Set([norm(vendor.slug)]);
    const notDeclared = (v: string) => !declared.has(norm(v));
    // An NA string here would let an alias or out_of_scope entry seed it, and the vendor would then claim every
    // "n/a" record from any assigner (D-13, 2026-12-14: only a kev_attributions row may place such an entry).
    vendorStrings.forEach((x, i) => {
      if (NO_VENDOR.has(x.trim().toLowerCase().replace(/\s+/g, " "))) add(`vendor.vendor_strings[${i}]: "${x}" names no vendor`);
    });

    prods.forEach((p, i) => {
      const slug = p.slug as string;
      const prev = products.get(slug);
      if (prev !== undefined) {
        const where = prev === f.path ? "in this file" : `in ${basename(prev)}`;
        add(`products[${i}].slug: duplicate product slug "${slug}" (already ${where})`);
      } else products.set(slug, f.path);

      (p.aliases as { source: string; vendor: string; product: string }[]).forEach((a, n) => {
        if (a.source === "cna") ingestVendors.add(norm(a.vendor));
        if (notDeclared(a.vendor)) add(`products[${i}].aliases[${n}]: vendor "${a.vendor}" is not in vendor.vendor_strings`);
        if (NO_VENDOR.has(a.vendor.trim().toLowerCase()))
          add(`products[${i}].aliases[${n}]: vendor "${a.vendor}" names no vendor; use the vendor's real vendor string, or a kev_attributions row`);
        if (NO_VENDOR.has(a.product.trim().toLowerCase()))
          add(`products[${i}].aliases[${n}]: product "${a.product}" names no product; use a kev_attributions row`);
        const key = aliasKey(a.vendor, a.product);
        const prevA = aliases.get(key);
        if (prevA === undefined) {
          aliases.set(key, f.path);
          return;
        }
        const where = prevA === f.path ? "earlier in this file" : `in ${basename(prevA)}`;
        add(`products[${i}].aliases[${n}]: duplicate alias "${a.vendor}" / "${a.product}" (already ${where})`);
      });
    });

    // An out-of-scope string shares the alias key space: it must not repeat an alias or another entry.
    oos.forEach((e, n) => {
      if (e.source === "cna") ingestVendors.add(norm(e.vendor));
      if (notDeclared(e.vendor)) add(`out_of_scope[${n}]: vendor "${e.vendor}" is not in vendor.vendor_strings`);
      // A gate record whose CNA product is "n/a" would map out of scope with no issue (D-13 needs unmapped_product).
      if (NO_VENDOR.has(e.product.trim().toLowerCase()))
        add(`out_of_scope[${n}]: product "${e.product}" names no product; it would hide KEV records with no usable product`);
      const key = aliasKey(e.vendor, e.product);
      const prevA = aliases.get(key);
      if (prevA === undefined) {
        aliases.set(key, f.path);
        return;
      }
      const where = prevA === f.path ? "earlier in this file" : `in ${basename(prevA)}`;
      add(`out_of_scope[${n}]: duplicate alias "${e.vendor}" / "${e.product}" (already ${where})`);
    });

    // kev_attributions: products of this file only (a retired or out-of-scope product is not one), each once, each CVE in
    // one row of one file, and a cna_product that no alias of this file already maps.
    const slugs = new Set(prods.map((p) => p.slug as string));
    const aliasProducts = new Set(prods.flatMap((p) => (p.aliases as { product: string }[]).map((a) => norm(a.product))));
    const rows = ((json as Obj).kev_attributions ?? []) as { cve_id: string; cna_product: string; products: string[] }[];
    rows.forEach((r, k) => {
      const rp = `kev_attributions[${k}]`;
      r.products.forEach((s, m) => {
        if (!slugs.has(s)) add(`${rp}.products[${m}]: no active product "${s}" in this vendor file`);
        if (r.products.indexOf(s) < m) add(`${rp}.products[${m}]: "${s}" is listed twice`);
      });
      const prevC = attributed.get(r.cve_id);
      if (prevC === undefined) attributed.set(r.cve_id, f.path);
      else add(`${rp}: ${r.cve_id} is already attributed ${prevC === f.path ? "earlier in this file" : `in ${basename(prevC)}`}`);
      if (aliasProducts.has(norm(r.cna_product)))
        add(`${rp}.cna_product: "${r.cna_product}" is an alias product string of this vendor; the alias already maps it`);
    });

    // multi_product_aliases: products of this file only (>=2, distinct), declared non-NA vendor, non-NA product,
    // no duplicate cna_product, and no collision with plain or out_of_scope aliases (Condition 8).
    const oosProducts = new Set(oos.map((e) => norm(e.product)));
    const multiSeen = new Set<string>();
    const multis = ((json as Obj).multi_product_aliases ?? []) as {
      cna_vendor: string;
      cna_product: string;
      products: string[];
    }[];
    multis.forEach((r, k) => {
      const rp = `multi_product_aliases[${k}]`;
      if (notDeclared(r.cna_vendor)) add(`${rp}.cna_vendor: vendor "${r.cna_vendor}" is not in vendor.vendor_strings`);
      else if (!ingestVendors.has(norm(r.cna_vendor)))
        add(`${rp}.cna_vendor: "${r.cna_vendor}" must match the vendor slug or an existing CNA alias vendor`);
      if (NO_VENDOR.has(r.cna_vendor.trim().toLowerCase())) add(`${rp}.cna_vendor: vendor "${r.cna_vendor}" names no vendor`);
      if (NO_VENDOR.has(r.cna_product.trim().toLowerCase())) add(`${rp}.cna_product: product "${r.cna_product}" names no product`);
      const mk = norm(r.cna_product);
      if (multiSeen.has(mk)) add(`${rp}.cna_product: duplicate multi_product_aliases product "${r.cna_product}"`);
      else multiSeen.add(mk);
      if (aliasProducts.has(mk)) add(`${rp}.cna_product: "${r.cna_product}" collides with a plain alias of this vendor`);
      if (oosProducts.has(mk)) add(`${rp}.cna_product: "${r.cna_product}" collides with an out_of_scope alias of this vendor`);
      r.products.forEach((s, m) => {
        if (!slugs.has(s)) add(`${rp}.products[${m}]: no active product "${s}" in this vendor file`);
        if (r.products.indexOf(s) < m) add(`${rp}.products[${m}]: "${s}" is listed twice`);
      });
    });

    // unverified_overrides: products of this file only, each once, each CVE in one row of one file (U2.16).
    const overrides = ((json as Obj).unverified_overrides ?? []) as { cve_id: string; products: string[] }[];
    overrides.forEach((r, k) => {
      const rp = `unverified_overrides[${k}]`;
      r.products.forEach((s, m) => {
        if (!slugs.has(s)) add(`${rp}.products[${m}]: no active product "${s}" in this vendor file`);
        if (r.products.indexOf(s) < m) add(`${rp}.products[${m}]: "${s}" is listed twice`);
      });
      const prevO = overridden.get(r.cve_id);
      if (prevO === undefined) overridden.set(r.cve_id, f.path);
      else add(`${rp}: ${r.cve_id} already has an override row ${prevO === f.path ? "earlier in this file" : `in ${basename(prevO)}`}`);
    });
  }
  return issues;
}

export interface Unpatterned {
  vendor: string;
  slug: string;
  name: string;
}

// U2.5 (D-22, 2026-12-13): the products with no version_pattern, whose every version is "version pattern not set"
// (unverified). Information, not a lint failure. Every product in the vendor files is active (retired ones leave).
// Files that do not parse or have no products array are skipped; the lint reports them. Callers lint first
// (the CLI prints the list only when checkCatalog finds no issue), so slug and name are non-empty strings here.
export function unpatternedProducts(files: CatalogFile[]): Unpatterned[] {
  const out: Unpatterned[] = [];
  for (const f of files) {
    let j: unknown;
    try {
      j = JSON.parse(f.text);
    } catch {
      continue;
    }
    if (!isObj(j) || !isObj(j.vendor) || !Array.isArray(j.products)) continue;
    const vendor = String(j.vendor.slug);
    for (const p of j.products)
      if (isObj(p) && p.version_pattern == null) out.push({ vendor, slug: String(p.slug), name: String(p.name) });
  }
  return out.sort((a, b) => (a.vendor === b.vendor ? (a.slug < b.slug ? -1 : 1) : a.vendor < b.vendor ? -1 : 1));
}

function readCatalogDir(dir: string): { issues: Issue[]; files: CatalogFile[] } {
  if (!existsSync(dir)) return { issues: [{ file: dir, message: "catalog directory not found" }], files: [] };
  const entries = readdirSync(dir, { withFileTypes: true });
  const issues: Issue[] = [];
  const names: string[] = [];
  for (const e of entries) {
    const lower = e.name.toLowerCase();
    if (!lower.endsWith(".json")) continue;
    if (!e.name.endsWith(".json")) issues.push({ file: `${dir}/${e.name}`, message: "file name must end in lower-case .json" });
    else if (!e.isFile()) issues.push({ file: `${dir}/${e.name}`, message: "not a regular file" });
    else names.push(e.name);
  }
  names.sort();
  if (names.length === 0) {
    issues.push({ file: dir, message: "no vendor files found" });
    return { issues, files: [] };
  }
  const files = names.map((n) => ({ path: `${dir}/${n}`, text: readFileSync(`${dir}/${n}`, "utf8") }));
  return { issues: [...issues, ...checkCatalog(files)], files };
}

export function checkCatalogDir(dir: string): Issue[] {
  return readCatalogDir(dir).issues;
}

const self = fileURLToPath(import.meta.url);
if (process.argv[1] && realpathSync(process.argv[1]) === realpathSync(self)) {
  const { issues, files } = readCatalogDir(process.argv[2] ?? fileURLToPath(new URL("../catalog/vendors", import.meta.url)));
  for (const i of issues) console.error(`${i.file}: ${i.message}`);
  if (issues.length > 0) process.exit(1);
  console.log("check-catalog: OK");
  const list = unpatternedProducts(files);
  if (list.length > 0) {
    const n = list.length === 1 ? "1 active product has" : `${list.length} active products have`;
    console.log(`${n} no version_pattern (every version is unverified):`);
    for (const p of list) console.log(`  ${p.vendor}/${p.slug}  ${p.name}`);
  }
}
