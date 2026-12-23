import { PILOT_TEXT } from "../pilot.ts";
import type { CoverageData } from "./data.ts";

// "2026-12-07T06:00:00Z" -> "2026-12-07 06:00 UTC". Fixed format, so the build gives the same text anywhere.
const utc = (iso: string) => `${iso.slice(0, 10)} ${iso.slice(11, 16)} UTC`;

// Published product strings often start with the vendor ("Cisco Webex Meetings"): name it once.
const productLabel = (vendor: string, product: string) =>
  product.toLowerCase().startsWith(`${vendor.split(" ")[0]?.toLowerCase()} `) ? product : `${vendor} ${product}`;
// Catalog reasons end with a provenance note for maintainers, such as "(U2.4 aliases panel 2026-12-08)" or
// "(D-13; K-CATALOG scope:...)". Readers need only the reason; any other bracket is kept.
const PROVENANCE = /\s*\([^()]*(\bpanel\b|\bD-\d+\b|\bK-[A-Z]+\b)[^()]*\)\s*$/;
const readerReason = (reason: string) => reason.replace(PROVENANCE, "") || reason;

export function CoveragePage({ data }: { data: CoverageData }) {
  return (
    <>
      <header>
        <nav>
          <a href="/">Edge Watchlist</a>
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
        <table className="coverage-table">
          <thead>
            <tr>
              <th scope="col">Vendor</th>
              <th scope="col">Products in the catalog</th>
              <th scope="col">Accuracy</th>
            </tr>
          </thead>
          <tbody>
            {data.vendors.map((v) => (
              <tr key={v.name}>
                <th scope="row">{v.name}</th>
                <td>{v.products}</td>
                <td>Unvalidated</td>
              </tr>
            ))}
          </tbody>
        </table>
        <p>
          Accuracy is the share of advisory-confirmed affected versions that this tool missed, checked per vendor
          against a hand-labelled set of records. A vendor stays unvalidated until at least 20 of its labels are
          affected versions. No miss rate is claimed for any vendor until the labelled-set results are published.
        </p>

        {data.vendors.some((v) => v.outOfScope.length > 0) && (
          <>
            <h2>Products left out on purpose</h2>
            <p>
              These product names are left out: they are not checked, so seeing no result for one does not mean it is
              safe.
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
          <p>{PILOT_TEXT}</p>
          <p>
            Records: 402 CVE records pulled from the NVD API on 2026-11-24 and kept in{" "}
            <code>packages/matcher/fixtures/pilot-cves.json</code>. 330 were published from 1 October to 24 November
            2026 and 72 in July 2026; the July records were held out to test the parsers. The device counts above use
            the 330 October-November records. Only each record's CNA <code>affected</code> data was matched; NVD CPE
            was not used.
          </p>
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
              <code>npx tsx scripts/proof.ts watch fixtures/pilot-cves.json scripts/sample-watchlist.json oct nov</code>{" "}
              (the device counts)
            </li>
          </ul>
          <p>
            Today's checker uses the current matcher and catalog, which can differ, so it can show other results for these
            records, including unverified. The pilot's "0 apply" is the pilot's result; today's checker may not say the same.
          </p>
        </section>

        <h2>Freshness</h2>
        <p>
          Data as of {utc(data.generatedAt)}. Last CVE update {utc(data.lastIngestAt)}. This page is rebuilt only when
          the site is deployed, so the checker's data can be newer.
        </p>
      </main>
    </>
  );
}
