// U6.9: the per-CVE page at #/cve/<ID>. It is built only from the files the site already downloaded (the
// App-level provider, data.tsx): the ID is checked, then looked up in memory, and never put in a request,
// a stored value or anything the page sends (rule 3, D-53). The page has no device version, so it gives no
// verdict (rule 1): it describes the published rules in words, and anything it cannot read is shown as
// unverified (rule 2). Every fetched string is rendered as text (rule 5).
// Section order (pivot plan): title and status, reserved model-text slot (empty, D-65), who is affected, fix,
// signals, condition, vendor text (section 6, after the texts file), quote blocks (U6.10), links.
import { useEffect, useMemo, useState } from "react";
import { Navigate, useParams } from "react-router";
import { readCatalog, staleWarning } from "../check.ts";
import { buildCveIndex, type CveIndex, lookupCve, parseCveId } from "../cve-data.ts";
import { useData } from "../data.tsx";
import type { SyncResult } from "../sync.ts";
import { escapeVisible, ROUTE_MAX } from "../templates/escape.ts";
import { Links, NvdLink } from "../templates/links.tsx";
import { Title, withdrawnLine } from "../templates/title.tsx";

type Obj = Record<string, unknown>;
type Ok = Extract<SyncResult, { ok: true }>;

const RECHECK_MS = 60_000; // staleness is checked again each minute, as on /check
export const NOT_CVE = "This is not a CVE ID.";
export const UNKNOWN = "This CVE is not in our data. Search NVD or the vendor advisory";
export const MAYBE_OLD = "The data may be out of date.";
export const UNREAD_STATE = "This record is in a state this page does not read.";
export const DISAGREE = "The published files disagree about this record.";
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
          <p>
            {NOT_CVE} The address holds: {escapeVisible(raw, ROUTE_MAX)}
          </p>
        </section>
        <ReservedSlot />
      </>
    );
  }
  return <CveBody raw={raw} id={parsed.id} />;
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
      otherUnchecked: string[];
    };

/**
 * Everything the page shows that depends only on the data and the ID. It is built once per download and ID
 * (CveBody memoises it), so the staleness tick does not work the page model out again.
 */
function pageModel(result: Ok, index: CveIndex, id: string): PageModel {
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

  const vendorSlugs = [...new Set([...hits.map((h) => h.vendor), ...unmatched.map((u) => u.vendor)])];

  return {
    kind: "found",
    first,
    vendorNames: vendorSlugs.map(vendorName),
    unread,
    disagree,
    otherUnchecked: uncheckedSlugs.filter((v) => !vendorSlugs.includes(v)).map((v) => escapeVisible(v, ROUTE_MAX)),
  };
}

function CveBody({ raw, id }: { raw: string; id: string }) {
  const { load, retry, cancel } = useData();
  const result = load.state === "done" ? load.result : null;
  const index = useMemo(() => (result ? buildCveIndex(result) : null), [result]);
  const model = useMemo(() => (result?.ok && index ? pageModel(result, index, id) : null), [result, index, id]);
  const [tick, setTick] = useState(0);
  useEffect(() => {
    const t = setInterval(() => setTick((n) => n + 1), RECHECK_MS);
    return () => clearInterval(t);
  }, []);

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
              <button type="button" onClick={cancel}>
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
              <button type="button" onClick={retry}>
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

  const { first, otherUnchecked } = model;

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
      {/* Section 6, vendor text, comes here once the texts file is published (U6.11). */}
      {/* U6.10's quote blocks mount here. */}
      <Links id={id} cve={first} extra={[]} />
    </>
  );
}
