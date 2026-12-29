// U6.9: the per-CVE page at #/cve/<ID>. It is built only from the files the site already downloaded (the
// App-level provider, data.tsx): the ID is checked, then looked up in memory, and never put in a request,
// a stored value or anything the page sends (rule 3, D-53). The page has no device version, so it gives no
// verdict (rule 1): it describes the published rules in words, and anything it cannot read is shown as
// unverified (rule 2). Every fetched string is rendered as text (rule 5).
// Section order (pivot plan): title and status, reserved model-text slot (empty, D-65), who is affected, fix,
// signals, condition, vendor text (section 6, after the texts file), quote blocks (U6.10), links.
import { useEffect, useMemo, useState } from "react";
import { Navigate, useParams } from "react-router";
import { CoverageWindow } from "../coverage-window.tsx";
import { readCatalog, staleWarning, UNMAPPED_DEVICE_REASON, UNMAPPED_REASON } from "../check.ts";
import { buildCveIndex, type CveIndex, lookupCve, parseCveId, readSignalsTable, readTextsTable, textsEntryOk } from "../cve-data.ts";
import { useData } from "../data.tsx";
import { thenHeading } from "../page-focus.tsx";
import type { SyncResult } from "../sync.ts";
import { Affected, eolOf, type ProductBlock, type VendorBlock } from "../templates/affected.tsx";
import { Condition } from "../templates/condition.tsx";
import { escapeVisible, ROUTE_MAX } from "../templates/escape.ts";
import { Fix } from "../templates/fix.tsx";
import { type ExtraLink, Links, linkUrl, NvdLink } from "../templates/links.tsx";
import { Quotes, quotesInput } from "../templates/quotes/quotes.tsx";
import { asEntry, fixLines, MAX_PROBE_WORK, probeWork, unreadableReason } from "../templates/rules.ts";
import { Signals, type SignalsInput } from "../templates/signals.tsx";
import { Title, withdrawnLine } from "../templates/title.tsx";
import { VendorText, type VendorTextInput } from "../templates/vendor-text.tsx";

type Obj = Record<string, unknown>;
type Ok = Extract<SyncResult, { ok: true }>;
const isObj = (v: unknown): v is Obj => typeof v === "object" && v !== null && !Array.isArray(v);

const RECHECK_MS = 60_000; // staleness is checked again each minute, as on /check
export const NOT_CVE = "This is not a CVE ID.";
export const UNKNOWN = "This CVE is not in our data. Search NVD or the vendor advisory";
export const MAYBE_OLD = "The data may be out of date.";
export const UNREAD_STATE = "This record is in a state this page does not read.";
export const DISAGREE = "The published files disagree about this record.";
export const TOO_MUCH_WORK = "the record has more rules than this page reads";
/** D-13 on the unknown-ID page: a vendor with an unmapped product string and no CVE list, by its display name. */
export const unlistedLine = (vendorName: string) =>
  `${vendorName}'s data has a product name that is not mapped to our catalog, so this CVE may be listed under it.`;

/** The reserved model-text slot: always present, always empty (D-65 keeps model text out of v1). */
const ReservedSlot = () => <div data-testid="reserved-slot" />;

// The ID is checked before anything reads the data, so an address that is not a CVE ID starts no download.
export function CvePage() {
  const { id: raw = "" } = useParams();
  const parsed = parseCveId(raw);
  if (!parsed.ok) {
    return (
      <>
        <section data-testid="cve-title">
          <h1>Not a CVE ID</h1>
          <CoverageWindow />
          <p>
            {NOT_CVE} The address holds: {escapeVisible(raw, ROUTE_MAX)}
          </p>
        </section>
        <ReservedSlot />
      </>
    );
  }
  return <><CoverageWindow /><CveBody raw={raw} id={parsed.id} /></>;
}

type PageModel =
  | { kind: "unknown"; unchecked: string[]; unlisted: { slug: string; name: string }[] }
  | { kind: "withdrawn"; first: Obj | null; vendorNames: string[] }
  | {
      kind: "found";
      first: Obj | null;
      vendorNames: string[];
      unread: boolean;
      disagree: boolean;
      blocks: VendorBlock[];
      extra: ExtraLink[];
      otherUnchecked: string[];
      hasEntries: boolean;
    };

/**
 * Everything the page shows that depends only on the data, the ID and the date (`today`, UTC, for the end-of-life
 * state). It is built once per download, ID and date (CveBody memoises it), so the staleness tick does not probe
 * the fix lines again, nor work the end-of-life lines out again within a day.
 */
function pageModel(result: Ok, index: CveIndex, id: string, today: string): PageModel {
  const hits = lookupCve(index, id);
  const unmatched = index.unmapped.get(id) ?? [];
  // Vendors whose data could not be checked: this CVE may be in it, found elsewhere or not.
  const uncheckedSlugs = [...result.unverifiedVendors.keys(), ...index.unreadable];
  const catalog = readCatalog(result.catalog);
  const vendorOf = (slug: string) => catalog?.find((v) => v.slug === slug);
  const vendorName = (slug: string) => vendorOf(slug)?.name ?? escapeVisible(slug, ROUTE_MAX);

  // ---------------------------------------------------------------- unknown ID
  if (hits.length === 0 && unmatched.length === 0) {
    // D-13: a vendor with an unmapped product string and no CVE list may hold this CVE too.
    const unlisted = [...index.vendors].filter(([, v]) => v.unmappedUnlisted).map(([slug]) => ({ slug, name: vendorName(slug) }));
    return { kind: "unknown", unchecked: uncheckedSlugs.map((v) => escapeVisible(v, ROUTE_MAX)), unlisted };
  }

  const first = hits.find((h) => h.cve.state === "published")?.cve ?? hits[0]?.cve ?? null;
  const states = new Set(hits.map((h) => h.cve.state));

  // ---------------------------------------------------------------- withdrawn (Q11): no sections 2-5, even when an
  // unmapped product string also lists the ID
  if (hits.length > 0 && states.size === 1 && states.has("withdrawn")) {
    return { kind: "withdrawn", first, vendorNames: hits.map((h) => vendorName(h.vendor)) };
  }

  const unread = [...states].some((s) => s !== "published" && s !== "withdrawn");
  const disagree = states.size > 1;
  const recordReason =
    result.allUnverified ??
    (unread ? UNREAD_STATE : null) ??
    (disagree ? DISAGREE : null) ??
    (catalog ? null : "the catalog is not in the expected shape");

  // ---------------------------------------------------------------- one block per vendor body, in index order
  const blocks: VendorBlock[] = [];
  const vendorSlugs = [...new Set([...hits.map((h) => h.vendor), ...unmatched.map((u) => u.vendor)])];
  for (const slug of vendorSlugs) {
    const vendor = vendorOf(slug);
    const vendorReason = result.unverifiedVendors.get(slug) ?? null;
    // D-13, as the checker applies it: an unmapped product string that lists this CVE, or one with no CVE list,
    // may be any product of this vendor.
    const unmappedReason = unmatched.some((u) => u.vendor === slug)
      ? UNMAPPED_REASON
      : index.vendors.get(slug)?.unmappedUnlisted
        ? UNMAPPED_DEVICE_REASON
        : null;
    const byProduct = new Map<string, Obj[]>();
    for (const h of hits.filter((x) => x.vendor === slug)) {
      for (const e of Array.isArray(h.cve.entries) ? h.cve.entries : []) {
        const key = isObj(e) && typeof e.product === "string" ? e.product : "";
        const list = byProduct.get(key);
        if (list) list.push(isObj(e) ? e : {});
        else byProduct.set(key, [isObj(e) ? e : {}]);
      }
    }
    const catalogProducts = new Map((vendor?.products ?? []).map((p) => [p.slug, p] as const));
    const products: ProductBlock[] = [];
    for (const [slugP, entries] of byProduct) {
      const product = catalogProducts.get(slugP);
      const profile = vendor?.profile ?? "";
      const unverified =
        recordReason ??
        (vendorReason === null ? null : `this vendor's data could not be verified (${vendorReason})`) ??
        unmappedReason ??
        (product ? null : "the product is not in the catalog") ??
        unreadableReason(entries, slug, profile);
      products.push({
        slug: slugP,
        name: product?.name ?? (slugP === "" ? "(no product named)" : escapeVisible(slugP, ROUTE_MAX)),
        entries: entries.map((e) => asEntry(e, slug, profile)),
        pattern: product?.pattern ?? null,
        unverified,
        fixes: [],
        eol: [],
      });
    }
    blocks.push({
      vendor: slug,
      vendorName: vendorName(slug),
      products,
      unmatched: unmatched.filter((u) => u.vendor === slug).map((u) => u.productRaw),
      unlisted: index.vendors.get(slug)?.unmappedUnlisted ?? false,
    });
  }

  // The fix probes of the whole page are bounded together: over the limit, every product is unverified.
  const readable = blocks.flatMap((b) => b.products).filter((p) => p.unverified === null);
  let work = 0;
  for (const p of readable) work += probeWork(p.entries);
  if (work > MAX_PROBE_WORK) for (const p of readable) p.unverified = TOO_MUCH_WORK;

  // Fix lines, end-of-life lines and links, for the products still readable.
  const extra: ExtraLink[] = [];
  const linked = new Set<string>();
  const addLink = (label: string, url: unknown) => {
    const ok = linkUrl(url);
    if (ok && !linked.has(ok)) {
      linked.add(ok);
      extra.push({ label, url: ok });
    }
  };
  const rawCatalog = isObj(result.catalog) && Array.isArray(result.catalog.vendors) ? (result.catalog.vendors as unknown[]).filter(isObj) : [];
  for (const b of blocks) {
    const rawVendor = rawCatalog.find((v) => v.slug === b.vendor);
    for (const p of b.products) {
      if (p.unverified !== null) continue;
      p.fixes = fixLines(p.entries, p.pattern);
      const rawProduct = rawVendor?.products;
      const rp = Array.isArray(rawProduct) ? rawProduct.find((x) => isObj(x) && x.slug === p.slug) : undefined;
      if (isObj(rp)) addLink(`Upgrade information for ${p.name}`, rp.upgrade_url);
      const eol = eolOf(result.catalog, b.vendor, p.slug, p.entries, today);
      p.eol = eol.lines;
      for (const url of eol.sources) addLink(`End-of-life source for ${p.name}`, url);
    }
    if (rawVendor && b.products.some((p) => p.unverified === null)) addLink(`Hardware end of life for ${b.vendorName}`, rawVendor.hardware_eol_url);
  }

  return {
    kind: "found",
    first,
    vendorNames: vendorSlugs.map(vendorName),
    unread,
    disagree,
    blocks,
    extra,
    otherUnchecked: uncheckedSlugs.filter((v) => !vendorSlugs.includes(v)).map((v) => escapeVisible(v, ROUTE_MAX)),
    hasEntries: blocks.some((b) => b.products.length > 0),
  };
}

function CveBody({ raw, id }: { raw: string; id: string }) {
  const { load, retry, cancel } = useData();
  const result = load.state === "done" ? load.result : null;
  const index = useMemo(() => (result ? buildCveIndex(result) : null), [result]);
  const signals = useMemo(() => (result?.ok ? readSignalsTable(result.signals) : null), [result]);
  const texts = useMemo(() => (result?.ok ? readTextsTable(result.texts) : null), [result]);
  const [tick, setTick] = useState(0);
  useEffect(() => {
    const t = setInterval(() => setTick((n) => n + 1), RECHECK_MS);
    return () => clearInterval(t);
  }, []);
  // Read on every render (the minute tick included), so a page left open past midnight UTC rebuilds its model once.
  const today = new Date().toISOString().slice(0, 10);
  const model = useMemo(() => (result?.ok && index ? pageModel(result, index, id, today) : null), [result, index, id, today]);

  // A lower-case prefix is replaced by the upper-case address, not added to the browser's back list.
  const redirect = raw !== id ? <Navigate to={`/cve/${id}`} replace /> : null;

  if (!result || !index) {
    return (
      <>
        {redirect}
        <Title
          id={id}
          cve={null}
          vendorNames={[]}
          notices={
            <p role="status">
              Downloading the public data…{" "}
              <button type="button" onClick={thenHeading(cancel)}>
                Cancel
              </button>
            </p>
          }
        />
        <ReservedSlot />
      </>
    );
  }
  if (!result.ok) {
    return (
      <>
        {redirect}
        <Title
          id={id}
          cve={null}
          vendorNames={[]}
          notices={
            <div className="notice" role="alert">
              <p>The data could not be loaded, so this page cannot show this CVE: {result.reason}.</p>
              <button type="button" onClick={thenHeading(retry)}>
                Try again
              </button>
            </div>
          }
        />
        <ReservedSlot />
      </>
    );
  }

  if (!model) return null; // not reached: the model is built whenever the result is ok

  void tick;
  const stale = staleWarning(result.index, () => new Date());
  const dataDate = result.index.status.last_ingest_at;
  const dataLine = (
    <p role="status">
      Data from {escapeVisible(String(dataDate), ROUTE_MAX)} (index {String(result.index.seq)}).
    </p>
  );
  const staleLine = stale ? (
    <div className="notice" role="status">
      <p>{stale}</p>
    </div>
  ) : null;

  // ---------------------------------------------------------------- unknown ID
  if (model.kind === "unknown") {
    const { unchecked, unlisted } = model;
    return (
      <>
        {redirect}
        <Title
          id={id}
          cve={null}
          vendorNames={[]}
          notices={
            <>
              {dataLine}
              {staleLine}
              {unchecked.length > 0 || unlisted.length > 0 ? (
                <>
                  <p>
                    This CVE is not in the data we could load.
                    {unchecked.length > 0 && ` The data for ${unchecked.join(", ")} could not be checked, so it may be there.`} Search NVD or the vendor
                    advisory.
                  </p>
                  {unlisted.map(({ slug, name }) => (
                    <p key={slug}>{unlistedLine(name)}</p>
                  ))}
                </>
              ) : (
                <p>
                  {UNKNOWN}: <NvdLink id={id} />
                </p>
              )}
              {stale && <p>{MAYBE_OLD}</p>}
            </>
          }
        />
        <ReservedSlot />
        <Links id={id} cve={null} extra={[]} />
      </>
    );
  }

  // ---------------------------------------------------------------- withdrawn
  if (model.kind === "withdrawn") {
    return (
      <>
        {redirect}
        <Title
          id={id}
          cve={model.first}
          vendorNames={model.vendorNames}
          notices={
            <>
              {dataLine}
              {staleLine}
              <p>{withdrawnLine(model.first?.withdrawn_at)}</p>
            </>
          }
        />
        <ReservedSlot />
        <Links id={id} cve={model.first} extra={[]} />
      </>
    );
  }

  const { first, blocks, otherUnchecked } = model;
  let signalsInput: SignalsInput = { state: "unavailable" };
  if (model.hasEntries && signals?.ok) {
    const e = signals.byId.get(id);
    signalsInput = e === undefined ? { state: "none" } : e === "conflict" ? { state: "unavailable" } : { state: "entry", entry: e };
  }

  const textEntry = texts?.ok ? texts.byId.get(id) : undefined;
  const vendorTextInput: VendorTextInput =
    isObj(textEntry) && textsEntryOk(textEntry) && typeof textEntry.description === "string"
      ? {
          description: textEntry.description,
          // `truncated` is per record; `truncated_fields` names the cut fields. No readable list: say truncated.
          truncated:
            textEntry.truncated === true && (!Array.isArray(textEntry.truncated_fields) || textEntry.truncated_fields.includes("description")),
        }
      : null;
  const quotesIn = isObj(textEntry) && textsEntryOk(textEntry) ? quotesInput(textEntry) : null;

  return (
    <>
      {redirect}
      <Title
        id={id}
        cve={first}
        vendorNames={model.vendorNames}
        notices={
          <>
            {dataLine}
            {staleLine}
            {model.unread && <p>{UNREAD_STATE}</p>}
            {model.disagree && <p>{DISAGREE}</p>}
            {result.allUnverified && <p>Every product is shown as unverified: {result.allUnverified}.</p>}
            {otherUnchecked.length > 0 && (
              <p>The data for {otherUnchecked.join(", ")} could not be checked, so it may also list this CVE. Check the vendor advisory.</p>
            )}
          </>
        }
      />
      <ReservedSlot />
      <Affected id={id} cve={first ?? {}} blocks={blocks} />
      <Fix blocks={blocks} />
      <Signals input={signalsInput} dataDate={String(dataDate)} />
      <Condition cve={first ?? {}} />
      <VendorText id={id} cve={first} input={vendorTextInput} />
      <Quotes id={id} cve={first} input={quotesIn} />
      <Links id={id} cve={first} extra={model.extra} />
    </>
  );
}
