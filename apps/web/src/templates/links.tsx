// U6.9 section 7 (spec Q9): links. A URL from a fetched file is a link only under the CLI's rule
// (packages/cli/src/eol.ts: plain https, printable ASCII with no space, at most 300 characters); any other URL is
// shown as text with hidden characters escaped and cut at 300. Every link opens in the same tab and sends no
// referrer. The only other links are built here from a validated CVE ID: the page's own fragment and the NVD and
// CVE.org pages, which receive the ID only when the user clicks. Every anchor on the CVE page and the checker's
// CVE link is made by `SafeLink`, so no other code puts a value in an href.
import { createElement, type ReactNode } from "react";
import { cveHref, parseCveId } from "../cve-data.ts";
import { escapeVisible, URL_MAX } from "./escape.ts";

/** The CLI's link rule (eol.ts `link`). */
export const linkUrl = (v: unknown): string | null => (typeof v === "string" && v.length <= 300 && /^https:\/\/[\x21-\x7e]+$/.test(v) ? v : null);

/** An anchor for a URL that passed `linkUrl`, or a fragment built by `cveHref`; same tab, no referrer. */
function SafeLink({ to, children, className }: { to: string; children: ReactNode; className?: string }) {
  return createElement("a", { href: to, rel: "noreferrer", className }, children);
}

/** The CLI download: the project's release page, styled as the secondary button. A constant, so no fetched value. */
export function ReleasesLink() {
  return (
    <SafeLink to="https://github.com/Doogit/EdgeWatchlist/releases" className="button-secondary">
      CLI releases on GitHub
    </SafeLink>
  );
}

/** The pilot subline's link to the coverage page's method section. A constant, so no fetched value. */
export function MethodLink() {
  return <SafeLink to="/coverage.html#method">Method</SafeLink>;
}

/** A fetched URL: a link under the rule, else escaped text. `label` is fetched text too. */
export function FetchedUrl({ url, label }: { url: unknown; label?: unknown }) {
  const ok = linkUrl(url);
  const name = typeof label === "string" && label !== "" ? escapeVisible(label, URL_MAX) : null;
  if (ok) return <SafeLink to={ok}>{name ?? ok}</SafeLink>;
  const shown = typeof url === "string" ? escapeVisible(url, URL_MAX) : "(no address)";
  return (
    <>
      {name ? `${name}: ` : ""}
      {shown}
    </>
  );
}

export const nvdUrl = (id: string) => `https://nvd.nist.gov/vuln/detail/${id}`;
export const cveOrgUrl = (id: string) => `https://www.cve.org/CVERecord?id=${id}`;

/** NVD's page for a validated CVE ID. */
export function NvdLink({ id }: { id: string }) {
  const p = parseCveId(id);
  return p.ok ? <SafeLink to={nvdUrl(p.id)}>NVD: {p.id}</SafeLink> : null;
}

/** CVE.org's page for a validated CVE ID. */
export function CveOrgLink({ id }: { id: string }) {
  const p = parseCveId(id);
  return p.ok ? <SafeLink to={cveOrgUrl(p.id)}>CVE.org: {p.id}</SafeLink> : null;
}

/** The checker's link to the per-CVE page; nothing for a value that is not a CVE ID. */
export function CveLink({ id }: { id: string }) {
  const p = parseCveId(id);
  return p.ok ? <SafeLink to={cveHref(p.id)}>details</SafeLink> : null;
}

type Ref = { url?: unknown; name?: unknown; tags?: unknown };
const refsOf = (cve: Record<string, unknown>): Ref[] =>
  Array.isArray(cve.references) ? (cve.references.filter((r) => typeof r === "object" && r !== null) as Ref[]) : [];

/** "The advisory": the first reference tagged vendor-advisory, else the first reference, else NVD. */
const advisoryOf = (refs: Ref[]) => refs.find((r) => Array.isArray(r.tags) && r.tags.includes("vendor-advisory")) ?? refs[0];

export function AdvisoryLink({ id, cve }: { id: string; cve: Record<string, unknown> | null }) {
  const refs = cve ? refsOf(cve) : [];
  const tagged = advisoryOf(refs);
  return tagged ? <FetchedUrl url={tagged.url} /> : <NvdLink id={id} />;
}

export type ExtraLink = { label: string; url: string };

/** Section 7. `extra` holds catalog links (upgrade, end-of-life source, hardware end of life), already checked. */
export function Links({ id, cve, extra }: { id: string; cve: Record<string, unknown> | null; extra: ExtraLink[] }) {
  const refs = cve ? refsOf(cve) : [];
  const advisory = advisoryOf(refs);
  const others = refs.filter((r) => r !== advisory && (typeof advisory?.url !== "string" || r.url !== advisory.url));
  return (
    <section data-testid="cve-links">
      <h2>Links</h2>
      {advisory && (
        <p>
          Advisory: <FetchedUrl url={advisory.url} label={advisory.name} />
        </p>
      )}
      {others.length > 0 && (
        <ul>
          {others.map((r, i) => (
            // biome-ignore lint/suspicious/noArrayIndexKey: references have no identity of their own and never reorder
            <li key={i}>
              <FetchedUrl url={r.url} label={r.name} />
              {Array.isArray(r.tags) && r.tags.length > 0 && ` (${r.tags.filter((t) => typeof t === "string").map((t) => escapeVisible(t, 64)).join(", ")})`}
            </li>
          ))}
        </ul>
      )}
      <ul>
        <li>
          {!advisory && "Advisory: "}<NvdLink id={id} />
        </li>
        <li>
          <CveOrgLink id={id} />
        </li>
        {extra.map((x) => (
          <li key={`${x.label}\0${x.url}`}>
            <FetchedUrl url={x.url} label={x.label} />
          </li>
        ))}
      </ul>
    </section>
  );
}
