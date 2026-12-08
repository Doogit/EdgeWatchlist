import type { CoverageData } from "./data.ts";

// "2026-12-07T06:00:00Z" -> "2026-12-07 06:00 UTC". Fixed format, so the build gives the same text anywhere.
const utc = (iso: string) => `${iso.slice(0, 10)} ${iso.slice(11, 16)} UTC`;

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
            <strong>Sample data.</strong> The live data is not published yet. The vendors, dates and counts below are
            examples, not what the checker uses.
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
        <table>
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
            <ul>
              {data.vendors.flatMap((v) =>
                v.outOfScope.map((a) => (
                  <li key={`${v.name}/${a.product}`}>
                    {v.name} {a.product}: {a.reason}
                  </li>
                )),
              )}
            </ul>
          </>
        )}

        <h2>Known gaps</h2>
        <ul>
          <li>
            Fortinet records that say "all versions" of a product are affected stop at the newest release when the record
            was filed. A later release may still be affected, but this tool shows it as not listed.
          </li>
          <li>
            Flaws in bundled components such as OpenSSH, OpenSSL and FreeBSD are often filed against the upstream project,
            not the appliance that ships them, so they may not show up for your device.
          </li>
        </ul>

        <h2>Freshness</h2>
        <p>
          Data published {utc(data.generatedAt)}. Last CVE update {utc(data.lastIngestAt)}.
        </p>
      </main>
    </>
  );
}
