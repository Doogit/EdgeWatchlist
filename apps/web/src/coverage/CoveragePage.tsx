import { BrandMark, formatUtc } from "../components/BrandMark.tsx";
import { SiteFooter } from "../components/SiteFooter.tsx";
import { PILOT_TEXT } from "../pilot.ts";
import type { CoverageData, VendorAccuracy } from "./data.ts";

// Published product strings often start with the vendor ("Cisco Webex Meetings"): name it once.
const productLabel = (vendor: string, product: string) =>
  product.toLowerCase().startsWith(`${vendor.split(" ")[0]?.toLowerCase()} `) ? product : `${vendor} ${product}`;
// Catalog reasons end with a provenance note for maintainers, such as "(U2.4 aliases panel 2026-12-08)" or
// "(D-13; K-CATALOG scope:...)". Readers need only the reason; any other bracket is kept.
const PROVENANCE = /\s*\([^()]*(\bpanel\b|\bD-\d+\b|\bK-[A-Z]+\b)[^()]*\)\s*$/;
const readerReason = (reason: string) => reason.replace(PROVENANCE, "") || reason;

const VENDOR_HEADS = ["Vendor", "Products in the catalog", "Missed (95% interval)", "Unverified", "CVEs left out"] as const;
const percent = (fraction: number) => `${Math.round(fraction * 1000) / 10}%`;
/** The three accuracy cells. A vendor under D-45's minimum shows no miss count. */
function accuracyCells(a: VendorAccuracy | null): [missed: string, unverified: string, leftOut: string] {
  if (!a) return ["Unvalidated", "No labels", "No labels"];
  const missed = a.missed ? `${a.missed.count} of ${a.affectedLabels} (${a.missed.interval.map(percent).join(" to ")})` : "Unvalidated";
  return [missed, `${a.unverified} of ${a.affectedLabels}`, String(a.skips)];
}

export function CoveragePage({ data }: { data: CoverageData }) {
  return (
    <>
      <header className="site-header">
        <nav>
          <a href="/" className="brand-link">
            <BrandMark />
            Edge Watchlist
          </a>
          <div className="nav-links">
            <a href="/#/check" className="nav-link">
              Check devices
            </a>
            <a href="/coverage.html" className="nav-link is-active" aria-current="page">
              Coverage
            </a>
          </div>
          <div className="nav-meta">
            <span className="freshness-pill">Data: {formatUtc(data.lastIngestAt)}</span>
            <a href="https://github.com/Doogit/EdgeWatchlist/releases" rel="noreferrer" className="nav-cli-link">
              Releases
            </a>
          </div>
        </nav>
      </header>
      <main>
        <h1>Coverage</h1>
        {data.sample && (
          <p className="notice">
            <strong>Sample data.</strong> This copy of the page was built from test data, not the published files. The
            vendors, dates and counts below are examples, not what the checker uses.
          </p>
        )}

        <h2>What is covered</h2>
        <p>
          CVE records that name one of the vendors below and were published on or after {data.since}
          {data.plusKev && (
            <>
              , plus older records for those vendors that are in CISA's Known Exploited Vulnerabilities catalog
            </>
          )}
          . Older records are not checked, so a device can be affected by a flaw this tool does not show.
        </p>

        <h2>Vendors</h2>
        <p>
          A high Unverified count means the checker could not decide for many versions the vendor says are affected.
          Even with zero misses, check the vendor advisory for any version marked unverified.
        </p>
        <p>
          Version patterns help the checker recognize firmware numbers. Examples include Cisco ASA, Fortinet FortiOS,
          Netgate pfSense CE and Plus, QNAP QTS, SonicWall SonicOS, Ubiquiti EdgeSwitch and WatchGuard Dimension.
          A pattern alone cannot settle every advisory.
        </p>
        {/* On a narrow screen each row is a card (.card-table), as in the site's other tables. */}
        {/* biome-ignore-start lint/a11y/noRedundantRoles: the cards change the CSS display, which drops native table roles in some browsers */}
        <table className="card-table coverage-table" role="table">
          <thead role="rowgroup">
            <tr role="row">
              {VENDOR_HEADS.map((h) => (
                <th key={h} role="columnheader" scope="col">
                  {h}
                </th>
              ))}
            </tr>
          </thead>
          <tbody role="rowgroup">
            {data.vendors.map((v) => (
              <tr key={v.name} role="row">
                <th role="rowheader" scope="row">
                  {v.name}
                </th>
                {[String(v.products), ...accuracyCells(v.accuracy)].map((cell, i) => (
                  <td key={VENDOR_HEADS[i + 1]} role="cell" data-label={VENDOR_HEADS[i + 1]}>
                    {cell}
                  </td>
                ))}
              </tr>
            ))}
          </tbody>
        </table>
        {/* biome-ignore-end lint/a11y/noRedundantRoles: the cards change the CSS display, which drops native table roles in some browsers */}
        <p>
          Accuracy is checked against a hand-labelled set of versions that the vendors' own advisories call affected.
          Missed counts those this tool showed as not affected or not listed. Unverified counts those it could not
          check. An unverified answer is not counted as a miss, so read the two columns together. The set is small, so
          the 95% interval shows how high the real miss rate could be.
        </p>
        <p>
          CVEs left out are those that could not be labelled, mostly because no vendor advisory gives a usable version
          range: {`${data.skipsTotal} CVEs in all`}. A vendor with fewer than 20 affected versions in the set is shown as
          unvalidated. These figures last changed on {data.accuracyChangedOn}.
        </p>

        {data.vendors.some((v) => v.outOfScope.length > 0) && (
          <>
            <h2>Products left out on purpose</h2>
            <p>
            Products left out here are not checked. An empty result does not mean the product is unaffected.
            </p>
            {data.vendors
              .filter((v) => v.outOfScope.length > 0)
              .map((v) => (
                <details key={v.name} className="left-out">
                  <summary>
                    {v.name}: {v.outOfScope.length} product {v.outOfScope.length === 1 ? "name" : "names"} left out
                  </summary>
                  <ul>
                    {v.outOfScope.map((a) => (
                      <li key={a.product}>
                        {productLabel(v.name, a.product)}: {readerReason(a.reason)}
                      </li>
                    ))}
                  </ul>
                </details>
              ))}
          </>
        )}

        <h2>Known gaps</h2>
        <ul>
          <li>
            Fortinet records that say "all versions" of a product are affected stop at the newest release when the record
            was filed. A later release may still be affected, but this tool can show it as not affected or not listed.
          </li>
          <li>
            Flaws in bundled components such as OpenSSH, OpenSSL and FreeBSD are often filed against the upstream project,
            not the appliance that ships them, so they may not show up for your device.
          </li>
        </ul>

        <section id="method" className="method" aria-labelledby="method-title">
          <h2 id="method-title">Method: the pilot figure on the home page</h2>
          <p>
            The pilot compared the exact firmware versions on a sample device list with the affected versions in CVE
            records. Its counts describe those devices at the time of the study.
          </p>
          <p>{PILOT_TEXT}</p>
          <p>
            Records: 402 CVE records pulled from the NVD API on 2026-11-24 and kept in{" "}
            <code>packages/matcher/fixtures/pilot-cves.json</code>. 330 were published from 1 October to 24 November
            2026 and 72 in July 2026; the July records were held out to test the parsers. The device counts above use
            the 330 October-November records. Only each record's CNA <code>affected</code> data was matched; NVD CPE
            was not used.
          </p>
          <details>
            <summary>Reproduce the pilot results</summary>
            <p>
              Matcher: commit{" "}
              <a href="https://github.com/Doogit/EdgeWatchlist/tree/f441e4ef5d1fdcb6d1de2271c03bff3a3d69dc57/packages/matcher" rel="noreferrer">
                <code>f441e4ef5d1fdcb6d1de2271c03bff3a3d69dc57</code>
              </a>
              . Commands, run from <code>packages/matcher</code> at that commit:
            </p>
            <ul>
              <li>
                <code>npx tsx scripts/proof.ts stats fixtures/pilot-cves.json oct nov jul</code> (all 402 records parse)
              </li>
              <li>
                <code>npx tsx scripts/proof.ts watch fixtures/pilot-cves.json scripts/sample-watchlist.json oct nov</code> (the device counts)
              </li>
            </ul>
          </details>
          <p>
            Today's checker uses the current matcher and catalog, which can differ, so it can show other results for these
            records, including unverified. The pilot's "0 apply" is the pilot's result; today's checker may not say the same.
          </p>
        </section>

        <h2>Freshness</h2>
        <p>
          Data as of {formatUtc(data.generatedAt)}. Last CVE update {formatUtc(data.lastIngestAt)}. This page is rebuilt only when
          the site is deployed, so the checker's data can be newer.
        </p>
      </main>
      <SiteFooter />
    </>
  );
}
