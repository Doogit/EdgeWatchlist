// U2.16 step 2 desc-check, ack list and output lines (red first). Expected strings come from the build spec's output
// rules and the #245 tests, not from a run of the code under test. Builders set only the fields a test uses.
import assert from "node:assert/strict";
import { test } from "node:test";
import { DESC_ACKS, countTable, pairLine, resultLines, validateDescAcks } from "../desc-check-acks.ts";
import type { DescAck, PairResult } from "../desc-check-eval.ts";

const DATE = "2025-01-14T14:09:45.115Z";
const PUB = "2025-02-01T00:00:00Z";
const ack = (o: Partial<DescAck> = {}): DescAck => ({
  cve: "CVE-2024-35278",
  product: "fortiportal",
  reason: "description typo",
  cna_date: DATE,
  note: "NVD agrees with the data",
  ...o,
});
const pair = (o: Partial<PairResult> = {}): PairResult => ({
  cve: "CVE-2024-35278",
  vendor: "fortinet",
  product: "fortiportal",
  result: "flag",
  points: ["7.2.8"],
  truncated: false,
  cnaDate: DATE,
  publishedUpdatedAt: PUB,
  ...o,
});

// ---------- ack list ----------
test("acks: DESC_ACKS has 22 rows and a well-formed list are valid", () => {
  assert.equal(DESC_ACKS.length, 22);
  // FortiWeb, triaged when its pattern was released (2026-12-19): "6.2.7 and below", data and NVD start 6.2 at 6.2.3
  assert.ok(DESC_ACKS.some((a) => a.cve === "CVE-2022-29059" && a.product === "fortiweb" && a.reason === "wider wording"));
  assert.deepEqual(validateDescAcks(DESC_ACKS), []);
  assert.deepEqual(validateDescAcks([ack()]), []);
});

test("(-) acks: a malformed ack list is rejected, one case at a time", () => {
  const good = ack();
  const cases: Record<string, unknown[]> = {
    "not an object": [null],
    array: [[good.cve]],
    "bad cve": [{ ...good, cve: "CVE-24-1" }],
    "bad product": [{ ...good, product: "Forti Portal" }],
    "unknown reason": [{ ...good, reason: "looks fine" }],
    "dropped reason": [{ ...good, reason: "override row" }],
    "date only": [{ ...good, cna_date: "2025-01-14" }],
    "not a date": [{ ...good, cna_date: "yesterday" }],
    "empty note": [{ ...good, note: "" }],
    "blank note": [{ ...good, note: "   " }],
    "two-line note": [{ ...good, note: "NVD agrees\nwith the data" }],
    "line separator in note": [{ ...good, note: "one\u2028two" }],
    "DEL in note": [{ ...good, note: "one\u007ftwo" }],
    "NEL in note": [{ ...good, note: "one\u0085two" }],
    "paragraph separator in note": [{ ...good, note: "one\u2029two" }],
    "impossible date": [{ ...good, cna_date: "2025-13-45T99:99:99.000Z" }],
    "offset date": [{ ...good, cna_date: "2025-01-14T14:09:45.115+00:00" }],
    "no milliseconds": [{ ...good, cna_date: "2025-01-14T14:09:45Z" }],
    "long note": [{ ...good, note: "x".repeat(201) }],
    "unknown field": [{ ...good, extra: 1 }],
    "missing field": [{ cve: good.cve, product: good.product, reason: good.reason, note: good.note }],
    duplicate: [good, { ...good, note: "again" }],
  };
  for (const [name, list] of Object.entries(cases)) assert.ok(validateDescAcks(list).length > 0, name);
});

test("acks: a note of exactly 200 characters is valid", () => {
  assert.deepEqual(validateDescAcks([ack({ note: "x".repeat(200) })]), []);
});

// ---------- pair lines ----------
test("output: a pair prints as one line with its points and both dates", () => {
  assert.equal(pairLine(pair()), `flag CVE-2024-35278 fortinet/fortiportal 7.2.8 src=cvelistV5@${DATE} published@${PUB}`);
});

test("output: not_covered shows its reason, a truncated pair is marked, no points print as `-`", () => {
  const line = pairLine(pair({ result: "not_covered", reason: "truncated", points: [], truncated: true, publishedUpdatedAt: null }));
  assert.equal(line, `not_covered:truncated CVE-2024-35278 fortinet/fortiportal - src=cvelistV5@${DATE} published@- truncated`);
});

test("(-) output: a point with letters from the description prints as `non-numeric`, never the letters", () => {
  const line = pairLine(pair({ points: ["7.2.8", "7.2.0-some-words"] }));
  assert.ok(line.includes(" 7.2.8,non-numeric "), line);
  assert.ok(!line.includes("some-words"), line);
});

test("(-) output: a date that is not an ISO-8601 timestamp prints as `invalid-date`", () => {
  const line = pairLine(pair({ cnaDate: "see <script>", publishedUpdatedAt: "2025-01-14" }));
  assert.equal(line, "flag CVE-2024-35278 fortinet/fortiportal 7.2.8 src=cvelistV5@invalid-date published@invalid-date");
});

test("(-) output: control characters are replaced and spaces become underscores", () => {
  const line = pairLine(pair({ vendor: "for\ntinet", product: "forti\u0007portal x\u007f" }));
  assert.ok(line.includes(" for_tinet/forti_portal_x_ "), line);
  const bad = [...line].filter((ch) => ch.charCodeAt(0) < 0x20 || ch.charCodeAt(0) === 0x7f);
  assert.deepEqual(bad, []);
});

// ---------- warnings ----------
test("output: an ack void line follows a pair whose ack's date differs", () => {
  const r = resultLines([pair({ ack: "void" })], [ack({ cna_date: "2025-01-01T00:00:00.000Z" })]);
  assert.equal(r.void, 1);
  assert.equal(r.unused, 0);
  assert.deepEqual(r.lines, [
    `flag CVE-2024-35278 fortinet/fortiportal 7.2.8 src=cvelistV5@${DATE} published@${PUB}`,
    `ack void (record changed) CVE-2024-35278 fortinet/fortiportal src=cvelistV5@${DATE}`,
  ]);
});

test("output: an ack that no pair used warns `ack unused`; a used one does not", () => {
  const used = resultLines([pair({ result: "acked", ack: "used" })], [ack()]);
  assert.equal(used.unused, 0);
  assert.equal(used.lines.length, 1);
  const unused = resultLines([pair()], [ack({ cve: "CVE-2019-6697", product: "fortios", reason: "wider wording" })]);
  assert.equal(unused.unused, 1);
  assert.equal(unused.lines[1], "ack unused CVE-2019-6697 fortios (wider wording)");
});

test("(-) output: ack void and ack unused lines sanitise every field and print an invalid date as `invalid-date`", () => {
  const r = pair({ cve: "CVE-9\n\u0007 <b>", vendor: "ven\ndor <i>", product: "pro\u0007 duct\u007fx", cnaDate: "invalid-date", ack: "void" });
  const { lines } = resultLines([r], [ack()]);
  assert.equal(lines[1], "ack void (record changed) CVE-9___<b> ven_dor_<i>/pro__duct_x src=cvelistV5@invalid-date");
  assert.equal(lines[2], "ack unused CVE-2024-35278 fortiportal (description typo)");
  assert.ok(pairLine(r).startsWith("flag CVE-9___<b> ven_dor_<i>/pro__duct_x "), pairLine(r));
  const bad = lines.join("").split("").filter((ch) => ch.charCodeAt(0) < 0x20 || ch.charCodeAt(0) === 0x7f);
  assert.deepEqual(bad, []);
});

test("(-) output: `ack unused` needs both the cve and the product to match a used pair", () => {
  const results = [pair({ result: "acked", ack: "used" })];
  const otherProduct = resultLines(results, [ack({ product: "fortios" })]);
  assert.equal(otherProduct.unused, 1);
  assert.equal(otherProduct.lines[1], "ack unused CVE-2024-35278 fortios (description typo)");
  const otherCve = resultLines(results, [ack({ cve: "CVE-2019-6697" })]);
  assert.equal(otherCve.unused, 1);
  assert.equal(otherCve.lines[1], "ack unused CVE-2019-6697 fortiportal (description typo)");
});

test("(-) output: no ack note and no description text appears in any line", () => {
  const note = "private note text zq9";
  const results = [pair({ ack: "void" }), pair({ product: "fortios", points: ["7.2.0-zq9desc"] })];
  const { lines } = resultLines(results, [ack({ note }), ack({ cve: "CVE-2019-6697", product: "fortios", note })]);
  const all = `${lines.join("\n")}\n${countTable(results).join("\n")}`;
  assert.ok(!all.includes(note), all);
  assert.ok(!all.includes("zq9"), all);
});

// ---------- count table ----------
test("output: countTable has one row per vendor with the count of each result and reason", () => {
  const results = [
    pair({ vendor: "qnap", result: "acked" }),
    pair(),
    pair({ product: "fortios" }),
    pair({ result: "clean", points: [] }),
    pair({ result: "not_covered", reason: "fetch", points: [] }),
  ];
  const cols = "flag | override | acked | clean | not_covered:no_parser | not_covered:no_version_in_description | not_covered:mapping | not_covered:data_unparsed | not_covered:fetch | not_covered:truncated";
  assert.deepEqual(countTable(results), [
    `| vendor | ${cols} |`,
    `|${" --- |".repeat(11)}`,
    "| fortinet | 2 | 0 | 0 | 1 | 0 | 0 | 0 | 0 | 1 | 0 |",
    "| qnap | 0 | 0 | 1 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |",
  ]);
});

test("(-) output: countTable sanitises a vendor name; an empty date on a pair prints as `-`", () => {
  const rows = countTable([pair({ vendor: "for\ntinet" })]);
  assert.equal(rows[2], "| for_tinet | 1 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |");
  assert.equal(pairLine(pair({ cnaDate: "" })), `flag CVE-2024-35278 fortinet/fortiportal 7.2.8 src=cvelistV5@- published@${PUB}`);
});
