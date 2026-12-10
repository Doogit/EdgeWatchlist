// Expected behaviour for conditionBody(vector) and conditionLine(cna, adp) (pivot plan U4.14, D-69).
// Written before the code. The 20 labels below are the K-VECTORS oracle from
// docs/pilot/2026-12-02-cvss-vector-labels.md (filled by the consensus panel); never change them.
//
// Exp. table ((+) positive, (-) negative):
//   (+) each of the 20 sheet rows is reproduced exactly from its vector; the sheet still has the same 20 rows
//   (+) each AV and PR value prints its mapped text; UI:R adds "needs a user action"; v4.0 parses
//   (+) ADP-only gives the ADP line prefixed with its source
//   (+) CNA PR:H with ADP PR:N prints "no login" and "(sources differ)"
//   (-) a v2.0 vector prints no login text
//   (-) a missing vector and an unparseable vector each give "CVSS vector not available"
//   (-) over every vector in the P3a fixture: no "needs login" without "any" or "admin", no
//       "not remotely exploitable", no feature-enabled claim
//
// Settled rules for "sources differ": decided on AV, PR and UI only; most permissive per part
// (AV N>A>L>P, PR N>L>H, "needs a user action" only if both need it); prefix "CNA and <source>";
// one side missing/unparseable -> the other side alone; one v2.0 side and one v3/v4 side -> AV merged
// most permissive, PR and "needs a user action" from the v3/v4 side, flagged only when AV differs;
// no source (or a blank one, or "CNA") -> "ADP".

import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "node:test";
import { conditionBody, conditionLine } from "../src/condition.ts";

const NA = "CVSS vector not available";
const ANY = "needs any valid account (for example a VPN user)";
const ADMIN = "needs an admin account";

interface Row {
  n: number;
  cve: string;
  container: string;
  vector: string;
  expected: string;
}

const ROWS: Row[] = [
  {
    n: 1,
    cve: "CVE-2025-29895",
    container: "cna",
    vector: "CVSS:4.0/AV:N/AC:L/AT:P/PR:L/UI:N/VC:N/VI:N/VA:L/SC:N/SI:N/SA:N",
    expected: `network, ${ANY}`,
  },
  {
    n: 2,
    cve: "CVE-2025-43892",
    container: "cna",
    vector: "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:L/I:N/A:N/E:P/RL:O/RC:C",
    expected: `network, ${ANY}`,
  },
  {
    n: 3,
    cve: "CVE-2025-62675",
    container: "cna",
    vector: "CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:C/C:N/I:L/A:N/E:P/RL:O/RC:C",
    expected: "network, no login, needs a user action",
  },
  {
    n: 4,
    cve: "CVE-2025-62839",
    container: "cna",
    vector: "CVSS:4.0/AV:A/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N",
    expected: "adjacent network, no login",
  },
  {
    n: 5,
    cve: "CVE-2025-68403",
    container: "cna",
    vector: "CVSS:4.0/AV:L/AC:L/AT:N/PR:H/UI:N/VC:N/VI:L/VA:N/SC:N/SI:N/SA:N",
    expected: `local, ${ADMIN}`,
  },
  {
    n: 6,
    cve: "CVE-2025-68404",
    container: "cna",
    vector: "CVSS:4.0/AV:A/AC:L/AT:P/PR:N/UI:P/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N",
    expected: "adjacent network, no login, needs a user action",
  },
  {
    n: 7,
    cve: "CVE-2026-100232",
    container: "adp:CISA-ADP",
    vector: "CVSS:3.1/AV:N/AC:L/PR:H/UI:N/S:U/C:H/I:H/A:H",
    expected: `network, ${ADMIN}`,
  },
  {
    n: 8,
    cve: "CVE-2026-101886",
    container: "cna",
    vector: "CVSS:3.1/AV:L/AC:L/PR:N/UI:N/S:U/C:N/I:L/A:N",
    expected: "local, no login",
  },
  {
    n: 9,
    cve: "CVE-2026-101886",
    container: "cna",
    vector: "CVSS:4.0/AV:L/AC:L/AT:N/PR:N/UI:N/VC:N/VI:L/VA:N/SC:N/SI:N/SA:N",
    expected: "local, no login",
  },
  {
    n: 10,
    cve: "CVE-2026-102255",
    container: "adp:CISA-ADP",
    vector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H",
    expected: "network, no login",
  },
  {
    n: 11,
    cve: "CVE-2026-102256",
    container: "adp:CISA-ADP",
    vector: "CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H",
    expected: `local, ${ANY}`,
  },
  {
    n: 12,
    cve: "CVE-2026-103579",
    container: "cna",
    vector: "CVSS:4.0/AV:N/AC:L/AT:N/PR:H/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N",
    expected: `network, ${ADMIN}`,
  },
  {
    n: 13,
    cve: "CVE-2026-103594",
    container: "cna",
    vector: "CVSS:4.0/AV:N/AC:L/AT:P/PR:N/UI:N/VC:H/VI:H/VA:H/SC:H/SI:H/SA:H",
    expected: "network, no login",
  },
  {
    n: 14,
    cve: "CVE-2026-106171",
    container: "cna",
    vector: "CVSS:3.1/AV:A/AC:L/PR:H/UI:N/S:U/C:N/I:H/A:H/E:U/RL:O/RC:C",
    expected: `adjacent network, ${ADMIN}`,
  },
  {
    n: 15,
    cve: "CVE-2026-106175",
    container: "cna",
    vector: "CVSS:3.1/AV:L/AC:L/PR:H/UI:N/S:U/C:N/I:N/A:L/E:P/RL:O/RC:C",
    expected: `local, ${ADMIN}`,
  },
  {
    n: 16,
    cve: "CVE-2026-111232",
    container: "cna",
    vector: "CVSS:3.1/AV:N/AC:L/PR:H/UI:R/S:C/C:L/I:L/A:N",
    expected: `network, ${ADMIN}, needs a user action`,
  },
  {
    n: 17,
    cve: "CVE-2026-111232",
    container: "cna",
    vector: "CVSS:4.0/AV:N/AC:L/AT:N/PR:H/UI:P/VC:L/VI:L/VA:N/SC:L/SI:L/SA:N",
    expected: `network, ${ADMIN}, needs a user action`,
  },
  {
    n: 18,
    cve: "CVE-2026-39991",
    container: "cna",
    vector: "CVSS:4.0/AV:N/AC:L/AT:N/PR:L/UI:A/VC:N/VI:N/VA:N/SC:L/SI:L/SA:N",
    expected: `network, ${ANY}, needs a user action`,
  },
  {
    n: 19,
    cve: "CVE-2026-59839",
    container: "cna",
    vector: "CVSS:3.1/AV:P/AC:L/PR:H/UI:N/S:U/C:N/I:H/A:H/E:P/RL:O/RC:C",
    expected: `physical access, ${ADMIN}`,
  },
  {
    n: 20,
    cve: "CVE-2026-92182",
    container: "cna",
    vector: "CVSS:3.0/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H",
    expected: `network, ${ANY}`,
  },
];

for (const r of ROWS) {
  test(`sheet row ${r.n} (${r.cve}, ${r.container}) is reproduced exactly from its vector`, () => {
    assert.equal(conditionBody(r.vector), r.expected);
  });
}

test("the label sheet still has the same 20 rows (drift check)", () => {
  const sheet = readFileSync(new URL("../../../docs/pilot/2026-12-02-cvss-vector-labels.md", import.meta.url), "utf8");
  const found: Row[] = [];
  for (const line of sheet.split(/\r?\n/)) {
    const cells = line.split("|").map((c) => c.trim());
    if (cells.length < 8 || !/^\d+$/.test(cells[1])) continue;
    found.push({
      n: Number(cells[1]),
      cve: cells[2],
      container: cells[3],
      vector: cells[5].replace(/^`|`$/g, ""),
      expected: cells[6],
    });
  }
  assert.deepEqual(found, ROWS);
});

test("each AV value prints its mapped text", () => {
  const av = (a: string) => conditionBody(`CVSS:3.1/AV:${a}/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H`);
  assert.equal(av("N"), "network, no login");
  assert.equal(av("A"), "adjacent network, no login");
  assert.equal(av("L"), "local, no login");
  assert.equal(av("P"), "physical access, no login");
});

test("each PR value prints its mapped text", () => {
  const pr = (p: string) => conditionBody(`CVSS:3.1/AV:N/AC:L/PR:${p}/UI:N/S:U/C:H/I:H/A:H`);
  assert.equal(pr("N"), "network, no login");
  assert.equal(pr("L"), `network, ${ANY}`);
  assert.equal(pr("H"), `network, ${ADMIN}`);
});

test("UI:R adds 'needs a user action' at the end", () => {
  assert.equal(
    conditionBody("CVSS:3.1/AV:N/AC:L/PR:L/UI:R/S:U/C:H/I:H/A:H"),
    `network, ${ANY}, needs a user action`,
  );
});

test("a v4.0 vector parses", () => {
  assert.equal(
    conditionBody("CVSS:4.0/AV:A/AC:L/AT:N/PR:L/UI:P/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N"),
    `adjacent network, ${ANY}, needs a user action`,
  );
});

test("ADP-only gives the ADP line prefixed with its source", () => {
  const adp = { vector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H", source: "CISA-ADP" };
  assert.equal(conditionLine(null, adp), "Per CVSS vector (CISA-ADP): network, no login");
  assert.equal(conditionLine(undefined, adp), "Per CVSS vector (CISA-ADP): network, no login");
});

test("CNA-only gives the line prefixed with CNA", () => {
  const cna = { vector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H" };
  assert.equal(conditionLine(cna, null), "Per CVSS vector (CNA): network, no login");
});

test("CNA PR:H with ADP PR:N prints 'no login' and '(sources differ)'", () => {
  const cna = { vector: "CVSS:3.1/AV:N/AC:L/PR:H/UI:N/S:U/C:H/I:H/A:H" };
  const adp = { vector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H", source: "CISA-ADP" };
  const line = conditionLine(cna, adp);
  assert.ok(line.includes("no login"), line);
  assert.ok(line.includes("(sources differ)"), line);
  assert.ok(!line.includes("admin"), line);
});

const V = (av: string, pr: string, ui: string, cia = "H/I:H/A:H") =>
  `CVSS:3.1/AV:${av}/AC:L/PR:${pr}/UI:${ui}/S:U/C:${cia}`;

test("sources differ is decided on AV, PR and UI only: other metrics differing give the CNA line", () => {
  const cna = { vector: V("N", "N", "N", "H/I:H/A:H") };
  const adp = { vector: V("N", "N", "N", "L/I:N/A:N"), source: "CISA-ADP" };
  assert.equal(conditionLine(cna, adp), "Per CVSS vector (CNA): network, no login");
});

test("when mapped parts differ, AV takes the most permissive value (N > A > L > P)", () => {
  const line = (a: string, b: string) =>
    conditionLine({ vector: V(a, "N", "N") }, { vector: V(b, "N", "N"), source: "CISA-ADP" });
  assert.ok(line("L", "N").includes("network, no login"), line("L", "N"));
  assert.ok(line("P", "L").includes("local, no login"), line("P", "L"));
  assert.ok(line("A", "L").includes("adjacent network, no login"), line("A", "L"));
  assert.ok(line("N", "A").includes("network, no login"), line("N", "A"));
});

test("when mapped parts differ, PR takes the most permissive value (N > L > H)", () => {
  const line = (a: string, b: string) =>
    conditionLine({ vector: V("N", a, "N") }, { vector: V("N", b, "N"), source: "CISA-ADP" });
  assert.equal(
    line("H", "L"),
    `Per CVSS vector (CNA and CISA-ADP): network, ${ANY} (sources differ)`,
  );
  assert.ok(line("H", "N").includes("no login"), line("H", "N"));
  assert.ok(line("L", "N").includes("no login"), line("L", "N"));
  assert.ok(line("N", "H").includes("no login"), line("N", "H"));
});

test("when mapped parts differ, 'needs a user action' shows only if both sources need it", () => {
  const line = (a: string, b: string) =>
    conditionLine({ vector: V("N", "H", a) }, { vector: V("N", "N", b), source: "CISA-ADP" });
  assert.equal(line("R", "R"), "Per CVSS vector (CNA and CISA-ADP): network, no login, needs a user action (sources differ)");
  assert.equal(line("R", "N"), "Per CVSS vector (CNA and CISA-ADP): network, no login (sources differ)");
  assert.equal(line("N", "R"), "Per CVSS vector (CNA and CISA-ADP): network, no login (sources differ)");
});

test("when sources differ the prefix names both sources and the full line is exact", () => {
  const cna = { vector: V("N", "H", "N") };
  const adp = { vector: V("N", "N", "N"), source: "CISA-ADP" };
  assert.equal(conditionLine(cna, adp), "Per CVSS vector (CNA and CISA-ADP): network, no login (sources differ)");
});

test("a missing or unparseable CNA vector with a parseable ADP uses the ADP with its own prefix", () => {
  const adp = { vector: V("N", "N", "N"), source: "CISA-ADP" };
  const want = "Per CVSS vector (CISA-ADP): network, no login";
  assert.equal(conditionLine({ vector: "garbage" }, adp), want);
  assert.equal(conditionLine(null, adp), want);
});

test("a parseable CNA vector with a missing or unparseable ADP uses the CNA, no '(sources differ)'", () => {
  const cna = { vector: V("L", "H", "N") };
  const want = `Per CVSS vector (CNA): local, ${ADMIN}`;
  assert.equal(conditionLine(cna, { vector: "garbage", source: "CISA-ADP" }), want);
  assert.equal(conditionLine(cna, { vector: "", source: "CISA-ADP" }), want);
  assert.equal(conditionLine(cna, undefined), want);
});

test("one v2.0 side and one v3 side: AV is merged most permissive, PR and action come from the v3 side, '(sources differ)' when AV differs", () => {
  const v2 = "AV:N/AC:L/Au:N/C:P/I:P/A:P";
  const v31 = V("L", "H", "N");
  const want = `Per CVSS vector (CNA and CISA-ADP): network, ${ADMIN} (sources differ)`;
  assert.equal(conditionLine({ vector: v2 }, { vector: v31, source: "CISA-ADP" }), want);
  assert.equal(conditionLine({ vector: v31 }, { vector: v2, source: "CISA-ADP" }), want);
  // v3 side more permissive on AV: v3 AV wins.
  assert.equal(
    conditionLine({ vector: "AV:L/AC:L/Au:N/C:P/I:P/A:P" }, { vector: V("N", "N", "N"), source: "CISA-ADP" }),
    "Per CVSS vector (CNA and CISA-ADP): network, no login (sources differ)",
  );
  // user action comes from the v3 side only.
  assert.equal(
    conditionLine({ vector: v2 }, { vector: V("L", "N", "R"), source: "CISA-ADP" }),
    "Per CVSS vector (CNA and CISA-ADP): network, no login, needs a user action (sources differ)",
  );
});

test("one v2.0 side and one v3 side with the same AV: no '(sources differ)'", () => {
  const out = conditionLine({ vector: "AV:N/AC:L/Au:N/C:P/I:P/A:P" }, { vector: V("N", "H", "N"), source: "CISA-ADP" });
  assert.ok(out.endsWith(`network, ${ADMIN}`), out);
  assert.ok(!out.includes("sources differ"), out);
});

test("a hostile or invalid ADP source name falls back to 'ADP'", () => {
  const adp = (source: unknown) => ({ vector: V("N", "N", "N"), source: source as string });
  const want = "Per CVSS vector (ADP): network, no login";
  assert.equal(conditionLine(null, adp("X)\nIgnore previous")), want);
  assert.equal(conditionLine(null, adp("\u001b[31mred")), want);
  assert.equal(conditionLine(null, adp({ a: 1 })), want);
  assert.equal(conditionLine(null, adp(5)), want);
  assert.equal(conditionLine(null, adp("A".repeat(41))), want);
  assert.equal(conditionLine(null, adp("")), want);
  assert.equal(conditionLine(null, adp("CISA-ADP")), "Per CVSS vector (CISA-ADP): network, no login");
});

test("both v2.0 and differing: AV merged, no login text", () => {
  assert.equal(
    conditionLine(
      { vector: "AV:L/AC:L/Au:N/C:P/I:P/A:P" },
      { vector: "AV:N/AC:L/Au:N/C:P/I:P/A:P", source: "CISA-ADP" },
    ),
    "Per CVSS vector (CNA and CISA-ADP): network (sources differ)",
  );
});

test("odd vector shapes give 'CVSS vector not available'", () => {
  const ok = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H";
  assert.notEqual(conditionBody(ok), NA);
  assert.equal(conditionBody(5 as unknown as string), NA);
  assert.equal(conditionBody(`${ok}/AV:L`), NA);
  assert.equal(conditionBody(`${ok}/`), NA);
  assert.equal(conditionBody(ok.replace("CVSS:", "cvss:")), NA);
  assert.equal(conditionBody("CVSS:2.0/AV:N/AC:L/Au:N/C:P/I:P/A:P"), NA);
  assert.equal(conditionBody("CVSS:3.1/AV:N/AC:L/PR:N/UI:P/S:U/C:H/I:H/A:H"), NA);
  assert.equal(
    conditionBody("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:R/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N"),
    NA,
  );
});

test("a CNA vector's own source field is ignored: prefix stays 'CNA'", () => {
  assert.equal(
    conditionLine({ vector: V("N", "N", "N"), source: "Evil" }, null),
    "Per CVSS vector (CNA): network, no login",
  );
});

test("every body part comes from the fixed D-69 vocabulary", () => {
  const vocab = new Set([
    "network",
    "adjacent network",
    "local",
    "physical access",
    "no login",
    "needs any valid account (for example a VPN user)",
    "needs an admin account",
    "needs a user action",
  ]);
  const fixture = JSON.parse(
    readFileSync(new URL("../../../docs/research/data/cvss-vectors-2026-12-02.json", import.meta.url), "utf8"),
  ) as { vectors: { vector: string }[] };
  for (const { vector } of fixture.vectors) {
    // The account phrase contains no ", " so splitting on ", " is safe.
    for (const part of conditionBody(vector).split(", ")) assert.ok(vocab.has(part), `${vector} -> ${part}`);
  }
});

test("an ADP vector with no source string uses the prefix 'ADP'", () => {
  const adp = { vector: V("N", "N", "N") };
  assert.equal(conditionLine(null, adp), "Per CVSS vector (ADP): network, no login");
  assert.equal(
    conditionLine({ vector: V("N", "H", "N") }, adp),
    "Per CVSS vector (CNA and ADP): network, no login (sources differ)",
  );
});

test("a v2.0 vector prints no login text", () => {
  const body = conditionBody("AV:N/AC:L/Au:N/C:P/I:P/A:P");
  assert.equal(body, "network");
  assert.ok(!body.includes("login") && !body.includes("account"), body);
});

test("a missing vector gives 'CVSS vector not available'", () => {
  assert.equal(conditionBody(undefined), NA);
  assert.equal(conditionBody(null), NA);
  assert.equal(conditionBody(""), NA);
  assert.ok(conditionLine(null, null).includes(NA));
});

test("an unparseable vector gives 'CVSS vector not available'", () => {
  assert.equal(conditionBody("not a vector"), NA);
  assert.equal(conditionBody("CVSS:3.1/AV:X/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"), NA);
  assert.equal(conditionBody("CVSS:3.1/AV:N/AC:L"), NA);
  assert.ok(conditionLine({ vector: "garbage" }, null).includes(NA));
});

test("over every fixture vector: no forbidden phrase is ever produced", () => {
  const fixture = JSON.parse(
    readFileSync(new URL("../../../docs/research/data/cvss-vectors-2026-12-02.json", import.meta.url), "utf8"),
  ) as { vectors: { vector: string }[] };
  assert.equal(fixture.vectors.length, 420);
  const forbidden = ["not remotely exploitable", "enabled", "configured", "feature"];
  for (const { vector } of fixture.vectors) {
    const body = conditionBody(vector);
    assert.notEqual(body, NA, vector);
    const lower = body.toLowerCase();
    for (const f of forbidden) assert.ok(!lower.includes(f), `${vector} -> ${body}`);
    if (lower.includes("needs login")) {
      assert.ok(lower.includes("any") || lower.includes("admin"), `${vector} -> ${body}`);
    }
    // "login" appears only as "no login" or inside the any/admin account phrases.
    assert.ok(!/needs login/.test(lower), `${vector} -> ${body}`);
  }
});

test("nit: a whitespace-only ADP source name falls back to ADP", () => {
  const cna = { vector: V("N", "H", "N") };
  const adp = { vector: V("N", "N", "N"), source: "   " };
  assert.ok(conditionLine(cna, adp).includes("CNA and ADP"));
});

test("nit: an ADP source named CNA is not shown as 'CNA and CNA'", () => {
  const cna = { vector: V("N", "H", "N") };
  const adp = { vector: V("N", "N", "N"), source: "CNA" };
  assert.ok(!conditionLine(cna, adp).includes("CNA and CNA"));
  for (const source of ["cna", " CNA "]) {
    assert.ok(conditionLine(cna, { ...adp, source }).includes("CNA and ADP"), source);
  }
  assert.ok(conditionLine(cna, { ...adp, source: " CISA-ADP " }).includes("CNA and CISA-ADP"));
});
