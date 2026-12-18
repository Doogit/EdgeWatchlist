// Tests for U4.4a, written from docs/csv-spec.md (spec 1.0). Each test name starts with the spec section.
// The spec is the oracle; the parser (src/csv.ts) is written after these tests.
import { strict as assert } from "node:assert";
import {
  type CsvParseOk,
  type CsvParseResult,
  type FileError,
  type KnownColumn,
  MAX_FILE_BYTES,
  MAX_ROWS,
  parseInventoryCsv,
} from "../src/csv.ts";

const H = "client,device,vendor,product,version,model,internet_facing,criticality";
const enc = (s: string): Uint8Array => new TextEncoder().encode(s);
const fixture = (name: string): Uint8Array => Deno.readFileSync(new URL(`./fixtures/csv/${name}`, import.meta.url));

const DEFAULTS: Record<KnownColumn, string> = {
  client: "Acme",
  device: "d1",
  vendor: "Fortinet",
  product: "FortiOS",
  version: "7.2.5",
  model: "",
  internet_facing: "",
  criticality: "",
};
const COLS = Object.keys(DEFAULTS) as KnownColumn[];
/** One data line under header H. Values must not hold commas or quotes. */
function line(over: Partial<Record<KnownColumn, string>> = {}): string {
  const v = { ...DEFAULTS, ...over };
  return COLS.map((c) => v[c]).join(",");
}
const file = (...lines: string[]): string => `${[H, ...lines].join("\n")}\n`;

function ok(input: string | Uint8Array): CsvParseOk {
  const r: CsvParseResult = parseInventoryCsv(typeof input === "string" ? enc(input) : input);
  assert.equal(r.ok, true, r.ok ? "" : `unexpected file error: ${JSON.stringify(r.error)}`);
  return r as CsvParseOk;
}
function fail(input: string | Uint8Array): FileError {
  const r = parseInventoryCsv(typeof input === "string" ? enc(input) : input);
  assert.equal(r.ok, false, "expected a file error");
  return (r as { ok: false; error: FileError }).error;
}

// ---------------------------------------------------------------- section 11 and fixtures

Deno.test("s5 s9 r1-M2 20,000 conflicting rows of one device finish, with bounded reasons and line lists", () => {
  const lines: string[] = [];
  for (let i = 0; i < MAX_ROWS; i++) lines.push(line({ version: `7.${i}` }));
  const r = ok(file(...lines));
  assert.equal(r.rows.length, 0);
  assert.equal(r.unverified.length, MAX_ROWS);
  for (const u of r.unverified) {
    assert.equal(u.code, "conflicting_duplicate");
    assert.ok(u.reason.length < 400, `reason has ${u.reason.length} chars`);
    assert.ok((u.otherLines?.length ?? 0) <= 10);
  }
  assert.match(r.unverified[0].reason, /more/);
});

Deno.test("s11 example: five rows parse (catalog resolution is U4.4b), none unverified", () => {
  const r = ok(fixture("example.csv"));
  assert.deepEqual(r.rows.map((x) => x.line), [2, 3, 4, 5, 6]);
  assert.equal(r.unverified.length, 0);
  assert.equal(r.warnings.length, 0);
  assert.equal(r.rowsRead, 5);
  assert.equal(r.rows[0].model, "60F");
  assert.equal(r.rows[0].internetFacing, true);
  assert.equal(r.rows[0].criticality, 3);
  assert.equal(r.rows[2].internetFacing, true); // TRUE
  assert.equal(r.rows[2].criticality, 3); // numeric 3 is high
  assert.equal(r.rows[3].version, "10.3(4a)");
  assert.equal(r.rows[3].internetFacing, false);
  assert.equal(r.rows[3].criticality, undefined);
  assert.equal(r.rows[4].internetFacing, undefined); // blank stays unset
  assert.equal(r.criticalityNumbersUsed, true);
});

Deno.test("s5 s9 mixed fixture: good rows plus every bad row, file order, none missing", () => {
  const r = ok(fixture("mixed.csv"));
  assert.equal(r.rowsRead, 7); // the blank line 6 is not a row; data lines 2-5 and 7-9
  assert.deepEqual(r.rows.map((x) => x.line), [2, 5]);
  assert.deepEqual(r.unverified.map((x) => [x.line, x.code]), [
    [3, "required_blank"],
    [4, "wrong_cell_count"],
    [7, "conflicting_duplicate"],
    [8, "conflicting_duplicate"],
    [9, "required_blank"],
  ]);
  assert.equal(r.rows.length + r.unverified.length, r.rowsRead);
  assert.deepEqual(r.warnings.filter((w) => w.line === 5).map((w) => w.code).sort(), [
    "criticality_invalid",
    "internet_facing_invalid",
  ]);
  assert.equal(r.criticalityNumbersUsed, false);
  assert.ok(!JSON.stringify(r).includes("SENTINEL-NOTE-7f3a"), "unknown column values never appear in the result");
});

Deno.test("s3 Excel export with blank trailing header cells and a commas-only line works", () => {
  const r = ok(fixture("excel-trailing.csv"));
  assert.deepEqual(r.rows.map((x) => x.line), [2, 4]);
  assert.equal(r.rowsRead, 2);
  assert.equal(r.unverified.length, 0);
});

// ---------------------------------------------------------------- section 2 columns

Deno.test("s2 required columns: each missing one is a file error naming the header line and what was found", () => {
  const e = fail("client,vendor,product,version,customer\nAcme,F,O,1,x\n");
  assert.equal(e.code, "missing_column");
  assert.equal(e.line, 1);
  assert.equal(e.column, "device");
  assert.equal(e.message, 'Line 1: missing required column "device". Found: client, vendor, product, version, customer.');
  for (const col of ["client", "device", "vendor", "product", "version"] as const) {
    const header = COLS.filter((c) => c !== col).join(",");
    const err = fail(`${header}\n${COLS.filter((c) => c !== col).map(() => "a").join(",")}\n`);
    assert.equal(err.code, "missing_column", col);
    assert.equal(err.column, col);
  }
});

Deno.test("s2 optional columns may be absent: only the five required are needed", () => {
  const r = ok("client,device,vendor,product,version\nAcme,d1,Fortinet,FortiOS,7.2.5\n");
  assert.equal(r.rows.length, 1);
  assert.equal(r.rows[0].model, undefined);
  assert.equal(r.rows[0].internetFacing, undefined);
  assert.equal(r.rows[0].criticality, undefined);
});

Deno.test("s2 s3 required cell blank (also whitespace only) is a row error naming the column", () => {
  for (const col of ["client", "device", "vendor", "product", "version"] as const) {
    for (const blank of ["", "  ", " "]) {
      const r = ok(file(line(), line({ device: "d2", [col]: blank })));
      const bad = r.unverified.find((u) => u.line === 3);
      assert.ok(bad, `${col} blank ${JSON.stringify(blank)}`);
      assert.equal(bad.code, "required_blank");
      assert.equal(bad.column, col);
      assert.equal(bad.reason, `Line 3: "${col}" is required and is blank.`);
      assert.deepEqual(r.rows.map((x) => x.line), [2]);
    }
  }
});

Deno.test("s2 s5 blank optional cells are unset, not an error", () => {
  const r = ok(file(line()));
  assert.equal(r.unverified.length, 0);
  assert.equal(r.warnings.length, 0);
  assert.equal(r.rows[0].model, undefined);
});

Deno.test("s2 model is kept as text for people", () => {
  assert.equal(ok(file(line({ model: "NSa 2700" }))).rows[0].model, "NSa 2700");
});

Deno.test("s2 s3 headers: case-insensitive, spaces trimmed, any column order", () => {
  const r = ok(" Version ,PRODUCT,Vendor , Device,CLIENT\n7.2.5,FortiOS,Fortinet,d1,Acme\n");
  assert.equal(r.rows.length, 1);
  assert.deepEqual(
    [r.rows[0].client, r.rows[0].device, r.rows[0].vendor, r.rows[0].product, r.rows[0].version],
    ["Acme", "d1", "Fortinet", "FortiOS", "7.2.5"],
  );
});

Deno.test("s2 s3 unknown and x_ columns are ignored and their values never read into the result", () => {
  const r = ok(`${H},x_Note,notes,notes,\nAcme,d1,Fortinet,FortiOS,7.2.5,,,,SECRET-X,SECRET-N1,SECRET-N2,SECRET-BLANKHDR\n`);
  assert.equal(r.rows.length, 1);
  assert.equal(r.unverified.length, 0);
  assert.equal(r.warnings.length, 0);
  assert.ok(!/SECRET/.test(JSON.stringify(r)));
});

Deno.test("s3 unknown column values are not validated: a 1 MB unknown cell is fine", () => {
  const r = ok(`${H},x_big\n${line()},${"z".repeat(1_000_000)}\n`);
  assert.equal(r.rows.length, 1);
});

Deno.test("s3 s9 duplicate known header is a file error, after lower-casing and trimming", () => {
  for (const dup of ["vendor", "Vendor", " VENDOR "]) {
    const e = fail(`${H},${dup}\n${line()},x\n`);
    assert.equal(e.code, "duplicate_header", dup);
    assert.equal(e.line, 1);
    assert.equal(e.column, "vendor");
    assert.equal(e.message, 'Line 1: column "vendor" appears twice.');
  }
});

// ---------------------------------------------------------------- section 3 file format

Deno.test("s3 encoding: a leading BOM is allowed and removed", () => {
  const bytes = new Uint8Array([0xef, 0xbb, 0xbf, ...enc(file(line()))]);
  const r = ok(bytes);
  assert.equal(r.rows.length, 1);
  assert.equal(r.rows[0].client, "Acme"); // header 'client' was recognised, so the BOM is gone
});

Deno.test("r1 N6: a second BOM does not hide the first header name", () => {
  const bytes = new Uint8Array([0xef, 0xbb, 0xbf, 0xef, 0xbb, 0xbf, ...enc(file(line()))]);
  const r = ok(bytes);
  assert.equal(r.rows[0].client, "Acme");
});

Deno.test("s3 s9 invalid UTF-8 is a file error with the byte offset", () => {
  const head = enc(`${H}\n`);
  const e = fail(new Uint8Array([...head, 0xc3, 0x28, ...enc("\n")]));
  assert.equal(e.code, "invalid_utf8");
  assert.equal(e.offset, head.length);
  assert.equal(
    e.message,
    `Not valid UTF-8 (first bad byte at offset ${head.length}). In Excel choose CSV UTF-8 (Comma delimited).`,
  );
});

Deno.test("s3 s9 UTF-16 file (FF FE) is not UTF-8: file error at offset 0", () => {
  const e = fail(new Uint8Array([0xff, 0xfe, 0x63, 0x00, 0x6c, 0x00]));
  assert.equal(e.code, "invalid_utf8");
  assert.equal(e.offset, 0);
});

Deno.test("s3 invalid UTF-8 inside an ignored column is still a file error", () => {
  const bytes = new Uint8Array([...enc(`${H},x_n\n${line()},`), 0xff, ...enc("\n")]);
  assert.equal(fail(bytes).code, "invalid_utf8");
});

Deno.test("s3 valid multi-byte UTF-8 is accepted", () => {
  assert.equal(ok(file(line({ client: "Café Zürich 日本" }))).rows[0].client, "Café Zürich 日本");
});

Deno.test("s3 delimiter: a header with semicolons or tabs is a file error with the delimiter message", () => {
  for (const sep of [";", "\t"]) {
    const e = fail(`${["client", "device", "vendor", "product", "version"].join(sep)}\n${["a", "b", "c", "d", "e"].join(sep)}\n`);
    assert.equal(e.code, "header_delimiter", JSON.stringify(sep));
    assert.equal(e.line, 1);
    assert.equal(
      e.message,
      "Line 1: the header uses semicolons or tabs. Only commas are accepted. In Excel choose CSV UTF-8 (Comma delimited).",
    );
  }
});

Deno.test("s3 s9 the delimiter message applies only when required columns are missing", () => {
  const r = ok(`${H},a;b\n${line()},x\n`);
  assert.equal(r.rows.length, 1);
});

Deno.test("s3 a semicolon-separated data row under a comma header is a wrong-cell-count row error", () => {
  const r = ok(file(line(), "Acme;d2;Fortinet;FortiOS;7.2.5"));
  assert.equal(r.unverified.length, 1);
  assert.equal(r.unverified[0].code, "wrong_cell_count");
  assert.equal(r.unverified[0].reason, "Line 3: expected 8 cells (the header has 8), found 1.");
});

Deno.test("s3 line endings: LF, CRLF, mixed, and no final newline all parse", () => {
  const rows = [line({ device: "a" }), line({ device: "b" }), line({ device: "c" })];
  for (const text of [
    `${H}\n${rows.join("\n")}\n`,
    `${H}\r\n${rows.join("\r\n")}\r\n`,
    `${H}\r\n${rows[0]}\n${rows[1]}\r\n${rows[2]}`,
  ]) {
    const r = ok(text);
    assert.deepEqual(r.rows.map((x) => [x.line, x.device]), [[2, "a"], [3, "b"], [4, "c"]]);
  }
});

Deno.test("s3 s9 a lone CR ending a line is a file error naming that line", () => {
  const e = fail(`${H}\n${line({ device: "a" })}\n${line({ device: "b" })}\r${line({ device: "c" })}\n`);
  assert.equal(e.code, "lone_cr");
  assert.equal(e.line, 3);
  assert.equal(
    e.message,
    "Line 3: this line ends with a lone CR. Use CRLF or LF line endings. In Excel choose CSV UTF-8 (Comma delimited).",
  );
});

Deno.test("s3 s9 an old-Mac file (CR only everywhere) is a lone-CR error on line 1", () => {
  const e = fail(`${H}\r${line()}\r`);
  assert.equal(e.code, "lone_cr");
  assert.equal(e.line, 1);
});

Deno.test("s3 a lone CR inside a quoted field is text and gives no message", () => {
  const r = ok(`${H},x_n\n${line({ model: '"a\rb"' })},"x\ry"\n${line({ device: "c" })},z\n`);
  // r2 M2: a CR in any known column (model too) is now line_break_in_cell; the unknown x_n cell gives no message.
  assert.deepEqual(r.unverified.map((u) => [u.line, u.code, u.column]), [[2, "line_break_in_cell", "model"]]);
  assert.equal(r.warnings.length, 0);
  assert.equal(r.rows[0].line, 3); // a lone CR inside quotes is not a line end
});

Deno.test("s3 s9 quoting: commas, doubled quotes and line breaks inside quotes; line number is where the record starts", () => {
  const r = ok(
    `${H},x_n\nAcme,"fw, 01",Fortinet,"Forti""OS",7.2.5,,,,"l1\nl2"\nAcme,d2,Fortinet,FortiOS,7.2.5,,,,"a\r\nb"\nAcme,d3,Fortinet,FortiOS,7.2.5,,,,z\n`,
  );
  assert.deepEqual(r.rows.map((x) => x.line), [2, 4, 6]);
  assert.equal(r.rows[0].device, "fw, 01");
  assert.equal(r.rows[0].product, 'Forti"OS');
});

Deno.test("s3 s9 an unterminated quote is a file error naming the line it began on", () => {
  const e = fail(`${H}\n${line()}\nAcme,"d2,Fortinet,FortiOS,7.2.5,,,\nmore,text\n`);
  assert.equal(e.code, "unterminated_quote");
  assert.equal(e.line, 3);
  assert.equal(e.message, "Line 3: quoted field is never closed.");
});

Deno.test("s3 whitespace outside quotes is ignored; values are trimmed of spaces, tabs and NBSP, also inside quotes", () => {
  const r = ok(
    `${H}\nAcme, "fw-1" ,\tFortinet\t," FortiOS ", 7.2.5 ,,,\n" Acme ",d2," Fortinet ",FortiOS,7.2.5,,,\n`,
  );
  assert.equal(r.unverified.length, 0);
  assert.deepEqual(
    [r.rows[0].device, r.rows[0].vendor, r.rows[0].product, r.rows[0].version],
    ["fw-1", "Fortinet", "FortiOS", "7.2.5"],
  );
  assert.equal(r.rows[1].client, "Acme");
});

Deno.test("s3 blank lines: ignored, still counted in line numbers, not counted as rows", () => {
  const r = ok(`${H}\n\n${line({ device: "a" })}\n,,\n  \n , ,\n${line({ device: "b" })}\n\n\n`);
  assert.deepEqual(r.rows.map((x) => x.line), [3, 7]);
  assert.equal(r.rowsRead, 2);
  assert.equal(r.unverified.length, 0);
});

Deno.test("s3 s9 the header is the first non-blank line, and header messages use its real line number", () => {
  const r = ok(`\n  \n,,\n${H}\n${line()}\n`);
  assert.equal(r.rows[0].line, 5);
  const e = fail("\n,,\nclient,vendor,product,version\nAcme,F,O,1\n");
  assert.equal(e.code, "missing_column");
  assert.equal(e.line, 3);
  assert.equal(e.message, 'Line 3: missing required column "device". Found: client, vendor, product, version.');
  const withBom = fail(new Uint8Array([0xef, 0xbb, 0xbf, ...enc("\nclient,vendor,product,version\nAcme,F,O,1\n")]));
  assert.equal(withBom.line, 2);
});

Deno.test("s3 s9 empty file and header-only file are file errors", () => {
  const e = fail(new Uint8Array(0));
  assert.equal(e.code, "empty_file");
  assert.equal(e.message, "File is empty. Expected a header row.");
  for (const text of [H, `${H}\n`, `${H}\r\n`, `${H}\n\n,,\n  \n`]) {
    const h = fail(text);
    assert.equal(h.code, "header_only", JSON.stringify(text));
    assert.equal(h.message, "No data rows after the header.");
  }
});

Deno.test("s3 a file whose rows are all bad is NOT header-only: every row comes back unverified", () => {
  const r = ok(file(line({ version: "" }), line({ device: "" })));
  assert.equal(r.rows.length, 0);
  assert.equal(r.unverified.length, 2);
});

Deno.test("s3 version stays text: nothing is coerced or normalised", () => {
  const versions = ["10.10", "7.00", "7.0", "007", "1e3", "7.2.5 ", "10.3(4a)"];
  const r = ok(file(...versions.map((v, i) => line({ device: `d${i}`, version: v }))));
  assert.deepEqual(r.rows.map((x) => x.version), versions.map((v) => v.trim()));
});

Deno.test("s3 formula-leading and control characters are kept verbatim at parse time (escaping is output-side, s7)", () => {
  const r = ok(file(line({ vendor: "=HYPERLINK(1)", product: "@SUM", device: "+x", version: "-1" })));
  assert.equal(r.rows[0].vendor, "=HYPERLINK(1)");
  assert.equal(r.rows[0].product, "@SUM");
  assert.equal(r.rows[0].device, "+x");
  assert.equal(r.rows[0].version, "-1");
});

Deno.test("s3 key comparison: NFC and case folding decide the device key (no locale)", () => {
  const nfc = ok(file(line({ device: "café" }), line({ device: "CAFÉ" })));
  assert.equal(nfc.rows.length, 1);
  assert.equal(nfc.warnings.filter((w) => w.code === "duplicate_repeat").length, 1);
  const fold = ok(file(line({ client: "Straße", device: "a" }), line({ client: "STRASSE", device: "b" })));
  assert.equal(fold.warnings.filter((w) => w.code === "client_spelling_merged").length, 1);
});

// ---------------------------------------------------------------- section 4 limits

Deno.test("s4 file size: exactly 10,000,000 bytes passes, one more byte is a file error", () => {
  const prefix = `${H},x_pad\n${line()},`;
  const build = (total: number) => {
    const padLen = total - enc(prefix).length - 1; // trailing newline
    return enc(`${prefix}${"p".repeat(padLen)}\n`);
  };
  const at = build(MAX_FILE_BYTES);
  assert.equal(at.length, MAX_FILE_BYTES);
  assert.equal(ok(at).rows.length, 1);
  const over = build(MAX_FILE_BYTES + 1);
  assert.equal(over.length, MAX_FILE_BYTES + 1);
  const e = fail(over);
  assert.equal(e.code, "file_too_large");
  assert.equal(e.message, "File is larger than 10 MB. Split it by client.");
});

Deno.test("s4 row count: 20,000 rows pass (blank lines do not count), 20,001 is a file error", () => {
  const mk = (n: number, extra = "") =>
    `${H}\n${Array.from({ length: n }, (_, i) => `A,d${i},V,P,1,,,`).join("\n")}\n${extra}`;
  const at = ok(mk(MAX_ROWS, "\n\n,,\n"));
  assert.equal(at.rows.length, MAX_ROWS);
  assert.equal(at.rowsRead, MAX_ROWS);
  const e = fail(mk(MAX_ROWS + 1));
  assert.equal(e.code, "too_many_rows");
  assert.equal(e.message, "More than 20000 rows. Split the file.");
});

Deno.test("s4 s9 cell lengths: at the limit passes, one over is a row error (client device vendor product model 200, version 100)", () => {
  const limits: [KnownColumn, number][] = [
    ["client", 200],
    ["device", 200],
    ["vendor", 200],
    ["product", 200],
    ["model", 200],
    ["version", 100],
  ];
  for (const [col, max] of limits) {
    const good = ok(file(line({ [col]: "a".repeat(max) })));
    assert.equal(good.rows.length, 1, `${col} at ${max}`);
    assert.equal(good.unverified.length, 0, `${col} at ${max}`);
    const bad = ok(file(line({ device: "ok" }), line({ device: "d2", [col]: "a".repeat(max + 1) })));
    assert.equal(bad.unverified.length, 1, `${col} at ${max + 1}`);
    assert.equal(bad.unverified[0].code, "cell_too_long");
    assert.equal(bad.unverified[0].column, col);
    assert.equal(bad.unverified[0].line, 3);
    assert.equal(bad.unverified[0].reason, `Line 3: "${col}" is longer than ${max} characters.`);
    assert.deepEqual(bad.rows.map((x) => x.line), [2]);
  }
});

Deno.test("s4 lengths count Unicode code points, not UTF-16 units or bytes", () => {
  const emoji = "\u{1F600}";
  assert.equal(ok(file(line({ client: emoji.repeat(200) }))).rows.length, 1);
  const bad = ok(file(line({ client: emoji.repeat(201) })));
  assert.equal(bad.unverified[0]?.code, "cell_too_long");
});

Deno.test("s4 hostile: a 1 MB value in a known column is a row error, not a crash", () => {
  const r = ok(file(line({ vendor: "v".repeat(1_000_000) }), line({ device: "d2" })));
  assert.equal(r.unverified.length, 1);
  assert.equal(r.unverified[0].code, "cell_too_long");
  assert.ok(JSON.stringify(r.unverified[0]).length < 10_000, "the over-long value is not echoed whole");
  assert.equal(r.rows.length, 1);
});

Deno.test("s4 criticality at 20 characters is within its limit (an invalid value then is a warning, not a row error)", () => {
  const r = ok(file(line({ criticality: "x".repeat(20) })));
  assert.equal(r.rows.length, 1);
  assert.equal(r.warnings[0].code, "criticality_invalid");
});

// ---------------------------------------------------------------- section 5 row handling

Deno.test("s5 s9 wrong cell count (too few and too many) is a row error with both counts", () => {
  const r = ok(file(line(), "Acme,d2,Fortinet", `${line({ device: "d3" })},extra`));
  assert.deepEqual(r.unverified.map((x) => [x.line, x.code]), [[3, "wrong_cell_count"], [4, "wrong_cell_count"]]);
  assert.equal(r.unverified[0].reason, "Line 3: expected 8 cells (the header has 8), found 3.");
  assert.equal(r.unverified[1].reason, "Line 4: expected 8 cells (the header has 8), found 9.");
  assert.deepEqual(r.rows.map((x) => x.line), [2]);
});

Deno.test("s5 every bad row is kept: 100 alternating rows come back as 50 rows plus 50 unverified, in file order", () => {
  const lines = Array.from({ length: 100 }, (_, i) => line({ device: `d${i}`, version: i % 2 ? "" : "1.0" }));
  const r = ok(file(...lines));
  assert.equal(r.rowsRead, 100);
  assert.equal(r.rows.length, 50);
  assert.equal(r.unverified.length, 50);
  assert.deepEqual(r.rows.map((x) => x.line), Array.from({ length: 50 }, (_, i) => 2 + 2 * i));
  assert.deepEqual(r.unverified.map((x) => x.line), Array.from({ length: 50 }, (_, i) => 3 + 2 * i));
});

Deno.test("s5 conflicting duplicates: different version makes every row of the device unverified, including the first", () => {
  const r = ok(file(line({ device: "fw-01", version: "7.2.5" }), line({ device: "fw-01", version: "7.2.6" }), line({ device: "other" })));
  assert.deepEqual(r.rows.map((x) => x.line), [4]);
  assert.deepEqual(r.unverified.map((x) => [x.line, x.code]), [[2, "conflicting_duplicate"], [3, "conflicting_duplicate"]]);
  assert.equal(
    r.unverified[0].reason,
    'Line 2: device "fw-01" for client "Acme" conflicts with line 3. All rows of this device are unverified.',
  );
  assert.equal(
    r.unverified[1].reason,
    'Line 3: device "fw-01" for client "Acme" conflicts with line 2. All rows of this device are unverified.',
  );
  assert.deepEqual(r.unverified[0].otherLines, [3]);
  assert.deepEqual(r.unverified[1].otherLines, [2]);
});

Deno.test("s5 conflicting duplicates: a different vendor or a different product conflicts too", () => {
  for (const over of [{ vendor: "SonicWall" }, { product: "FortiGate" }]) {
    const r = ok(file(line({ device: "fw-01" }), line({ device: "fw-01", ...over })));
    assert.equal(r.rows.length, 0, JSON.stringify(over));
    assert.equal(r.unverified.length, 2, JSON.stringify(over));
  }
});

Deno.test("s5 conflicting duplicates: three rows, one differs, all three are unverified and name the others", () => {
  const r = ok(file(line({ device: "x" }), line({ device: "x" }), line({ device: "x", version: "9.9" })));
  assert.equal(r.rows.length, 0);
  assert.deepEqual(r.unverified.map((u) => u.line), [2, 3, 4]);
  assert.deepEqual(r.unverified.map((u) => u.otherLines), [[3, 4], [2, 4], [2, 3]]);
});

Deno.test("s5 duplicate key is (client, device): same device name under another client is not a duplicate", () => {
  const r = ok(file(line({ client: "A", device: "fw" }), line({ client: "B", device: "fw", version: "1.0" })));
  assert.equal(r.rows.length, 2);
  assert.equal(r.warnings.length, 0);
});

Deno.test("s5 duplicate compare: vendor and product by key rule, version as trimmed text (case counts)", () => {
  const same = ok(file(line({ device: "x" }), line({ device: "X", vendor: "FORTINET", product: "fortios", version: " 7.2.5 " })));
  assert.equal(same.unverified.length, 0);
  assert.equal(same.rows.length, 1);
  const diff = ok(file(line({ device: "x", version: "7.2.5a" }), line({ device: "x", version: "7.2.5A" })));
  assert.equal(diff.unverified.length, 2);
});

Deno.test("s5 s9 repeat that agrees: first row used, later row gets a warning naming both lines", () => {
  const r = ok(file(line({ device: "fw-01" }), line({ device: "fw-01" })));
  assert.deepEqual(r.rows.map((x) => x.line), [2]);
  assert.equal(r.unverified.length, 0);
  assert.equal(r.warnings.length, 1);
  assert.equal(r.warnings[0].code, "duplicate_repeat");
  assert.equal(r.warnings[0].line, 3);
  assert.equal(r.warnings[0].otherLine, 2);
  assert.equal(r.warnings[0].message, 'Line 3: device "fw-01" for client "Acme" repeats line 2. This row is ignored.');
  assert.equal(r.rowsRead, 2);
});

Deno.test("s5 repeat with different tags or model: value dropped for the device, warning names column and lines", () => {
  const cases: [Partial<Record<KnownColumn, string>>, Partial<Record<KnownColumn, string>>, KnownColumn][] = [
    [{ criticality: "high" }, { criticality: "low" }, "criticality"],
    [{ internet_facing: "yes" }, { internet_facing: "no" }, "internet_facing"],
    [{ model: "60F" }, { model: "70F" }, "model"],
  ];
  for (const [a, b, col] of cases) {
    const r = ok(file(line({ device: "fw-01", ...a }), line({ device: "fw-01", ...b })));
    assert.equal(r.rows.length, 1, col);
    assert.equal(r.unverified.length, 0, col);
    const w = r.warnings.find((x) => x.code === "duplicate_tag_differs");
    assert.ok(w, col);
    assert.equal(w.column, col);
    assert.equal(w.line, 3);
    assert.equal(
      w.message,
      `Line 3: device "fw-01" for client "Acme" repeats line 2 but "${col}" differs. The value is ignored for this device.`,
    );
    assert.equal(r.rows[0].criticality, undefined, col);
    assert.equal(r.rows[0].internetFacing, undefined, col);
    assert.equal(r.rows[0].model, undefined, col);
  }
});

Deno.test("s5 repeat with tags equal by parsed value (yes vs TRUE, high vs 3) agrees: no tag warning", () => {
  const r = ok(file(
    line({ device: "d", internet_facing: "yes", criticality: "high" }),
    line({ device: "d", internet_facing: "TRUE", criticality: "3" }),
  ));
  assert.deepEqual(r.warnings.map((w) => w.code), ["duplicate_repeat"]);
  assert.equal(r.rows[0].internetFacing, true);
  assert.equal(r.rows[0].criticality, 3);
});

Deno.test("s5 repeat where one cell is blank and the other set: the set value stands, and a warning names both lines", () => {
  for (const [a, b] of [["high", ""], ["", "high"]]) {
    const r = ok(file(line({ device: "d", criticality: a }), line({ device: "d", criticality: b })));
    assert.equal(r.rows.length, 1);
    assert.equal(r.rows[0].criticality, 3);
    const w = r.warnings.filter((x) => x.line === 3);
    assert.ok(w.length >= 1);
    assert.ok(w.some((x) => x.otherLine === 2));
  }
});

Deno.test("s5 repeat where one value is invalid and the other valid differs: the tag is dropped", () => {
  const r = ok(file(line({ device: "d", criticality: "high" }), line({ device: "d", criticality: "urgent" })));
  assert.equal(r.rows[0].criticality, undefined);
  assert.ok(r.warnings.some((w) => w.code === "duplicate_tag_differs" && w.column === "criticality"));
});

Deno.test("s5 s9 client spelling merged: case-only difference warns once per later spelling and keeps the first spelling", () => {
  const r = ok(file(line({ client: "Acme", device: "a" }), line({ client: "ACME", device: "b" }), line({ client: "Acme", device: "c" })));
  assert.equal(r.rows.length, 3);
  assert.deepEqual(r.rows.map((x) => x.client), ["Acme", "Acme", "Acme"]);
  const w = r.warnings.filter((x) => x.code === "client_spelling_merged");
  assert.equal(w.length, 1);
  assert.equal(w[0].line, 3);
  assert.equal(w[0].otherLine, 2);
  assert.equal(w[0].message, 'Line 3: client "ACME" is treated as "Acme" from line 2.');
});

Deno.test("s5 a device differing only in case within a client is a duplicate", () => {
  const r = ok(file(line({ device: "FW-01" }), line({ device: "fw-01" })));
  assert.equal(r.rows.length, 1);
  assert.equal(r.warnings.filter((w) => w.code === "duplicate_repeat").length, 1);
});

Deno.test("s5 s9 bad internet_facing is a warning, the row stays valid, the raw value is kept for the priority code", () => {
  const r = ok(file(line({ internet_facing: "maybe", criticality: "high" })));
  assert.equal(r.unverified.length, 0);
  assert.equal(r.rows.length, 1);
  assert.equal(r.rows[0].internetFacing, undefined);
  assert.equal(r.rows[0].internetFacingInvalid, "maybe");
  assert.equal(r.rows[0].criticality, 3); // each tag stands alone
  assert.equal(r.warnings.length, 1);
  assert.equal(r.warnings[0].code, "internet_facing_invalid");
  assert.equal(
    r.warnings[0].message,
    'Line 2: "internet_facing" must be yes, no, true, false, 1 or 0, not "maybe". This tag is ignored.',
  );
});

Deno.test("s5 s9 bad criticality is a warning, the valid internet_facing=no survives", () => {
  const r = ok(file(line({ internet_facing: "no", criticality: "urgent" })));
  assert.equal(r.unverified.length, 0);
  assert.equal(r.rows[0].internetFacing, false);
  assert.equal(r.rows[0].criticality, undefined);
  assert.equal(r.rows[0].criticalityInvalid, "urgent");
  assert.equal(r.warnings.length, 1);
  assert.equal(r.warnings[0].code, "criticality_invalid");
  assert.equal(
    r.warnings[0].message,
    'Line 2: "criticality" must be low, medium, high, 1, 2 or 3, not "urgent". This tag is ignored.',
  );
});

Deno.test("s5 both tags bad: two warnings on one valid row", () => {
  const r = ok(file(line({ internet_facing: "maybe", criticality: "urgent" })));
  assert.equal(r.rows.length, 1);
  assert.deepEqual(r.warnings.map((w) => w.code).sort(), ["criticality_invalid", "internet_facing_invalid"]);
});

Deno.test("s2 internet_facing accepts yes no true false 1 0 in any case; blank is unset with no warning", () => {
  const truthy = ["yes", "YES", "Yes", "true", "True", "TRUE", "1"];
  const falsy = ["no", "NO", "false", "False", "0", " no "];
  const r = ok(file(...[...truthy, ...falsy, ""].map((v, i) => line({ device: `d${i}`, internet_facing: v }))));
  assert.equal(r.warnings.length, 0);
  assert.deepEqual(r.rows.map((x) => x.internetFacing), [...truthy.map(() => true), ...falsy.map(() => false), undefined]);
});

Deno.test("s2 internet_facing values outside the list are invalid", () => {
  for (const v of ["y", "n", "2", "yes please", "t", "-1"]) {
    const r = ok(file(line({ internet_facing: v })));
    assert.equal(r.rows[0].internetFacing, undefined, v);
    assert.equal(r.warnings[0]?.code, "internet_facing_invalid", v);
  }
});

// ---------------------------------------------------------------- section 6 criticality

Deno.test("s6 criticality words and numbers: low or 1 is 1, medium or 2 is 2, high or 3 is 3, any case", () => {
  const table: [string, 1 | 2 | 3][] = [
    ["low", 1], ["Low", 1], ["1", 1],
    ["medium", 2], ["MEDIUM", 2], ["2", 2],
    ["high", 3], ["High", 3], ["3", 3], [" high ", 3],
  ];
  const r = ok(file(...table.map(([v], i) => line({ device: `d${i}`, criticality: v }))));
  assert.equal(r.warnings.length, 0);
  assert.deepEqual(r.rows.map((x) => x.criticality), table.map(([, n]) => n));
});

Deno.test("s6 criticality: blank is unset, other values are a warning", () => {
  const r = ok(file(line({ device: "a", criticality: "" })));
  assert.equal(r.rows[0].criticality, undefined);
  assert.equal(r.warnings.length, 0);
  for (const v of ["urgent", "0", "4", "1.0", "p1", "critical"]) {
    const bad = ok(file(line({ criticality: v })));
    assert.equal(bad.rows[0].criticality, undefined, v);
    assert.equal(bad.warnings[0]?.code, "criticality_invalid", v);
    assert.equal(bad.unverified.length, 0, v);
  }
});

Deno.test("s5 s6 criticalityNumbersUsed is true when any row used 1, 2 or 3, false for words only or none", () => {
  assert.equal(ok(file(line({ criticality: "2" }))).criticalityNumbersUsed, true);
  assert.equal(ok(file(line({ device: "a", criticality: "high" }), line({ device: "b", criticality: "3" }))).criticalityNumbersUsed, true);
  assert.equal(ok(file(line({ criticality: "high" }))).criticalityNumbersUsed, false);
  assert.equal(ok(file(line())).criticalityNumbersUsed, false);
});

// ---------------------------------------------------------------- section 9 hygiene

Deno.test("s9 file errors are typed results, never thrown, for hostile bytes", () => {
  for (const bytes of [new Uint8Array(0), new Uint8Array([0]), new Uint8Array([0xff, 0xff]), enc('"'), enc("\r"), enc(",,,")]) {
    const r = parseInventoryCsv(bytes);
    assert.equal(r.ok, false);
  }
});

Deno.test("s9 control characters in a known cell do not break parsing", () => {
  const r = ok(file(line({ vendor: "a\u0000b\u0007c", product: "p" })));
  assert.equal(r.rows.length, 1);
});

// ---------------------------------------------------------------- settled by orchestrator 2026-12-05, spec silent

// settled by orchestrator 2026-12-05, spec silent
Deno.test("settled 1: text after a closing quote is a malformed_quote row error", () => {
  const r = ok(file(line({ device: "ok" }), 'Acme,"b"x,Fortinet,FortiOS,7.2.5,,,'));
  assert.deepEqual(r.rows.map((x) => x.line), [2]);
  assert.equal(r.unverified.length, 1);
  assert.equal(r.unverified[0].line, 3);
  assert.equal(r.unverified[0].code, "malformed_quote");
  assert.equal(r.unverified[0].reason, "Line 3: a quoted cell has text after its closing quote.");
});

// settled by orchestrator 2026-12-05, spec silent
Deno.test("settled 1: spaces after a closing quote are fine; a quote inside an unquoted cell is plain text", () => {
  const r = ok(file('Acme,"d1" ,Fortinet,FortiOS,7.2.5,,,', 'Acme,12" rack,Fortinet,FortiOS,7.2.5,,,'));
  assert.equal(r.unverified.length, 0);
  assert.equal(r.warnings.length, 0);
  assert.deepEqual(r.rows.map((x) => x.device), ["d1", '12" rack']);
});

// settled by orchestrator 2026-12-05, spec silent
Deno.test("settled 2: a file of only blank lines, or only a BOM, is the empty-file error", () => {
  const bom = [0xef, 0xbb, 0xbf];
  const inputs: Uint8Array[] = [
    enc("\n"),
    enc("\n\n  \n"),
    enc(",,\n \n"),
    new Uint8Array(bom),
    new Uint8Array([...bom, ...enc("\n \n")]),
  ];
  for (const bytes of inputs) {
    const e = fail(bytes);
    assert.equal(e.code, "empty_file", JSON.stringify([...bytes]));
    assert.equal(e.message, "File is empty. Expected a header row.");
  }
});

// settled by orchestrator 2026-12-05, spec silent
Deno.test("settled 3: length limits apply to the value after trimming", () => {
  const nbsp = " ";
  const good = ok(file(line({ version: `${"a".repeat(100)}   ${nbsp}`, client: `  ${"c".repeat(200)}${nbsp}` })));
  assert.equal(good.rows.length, 1);
  assert.equal(good.unverified.length, 0);
  const bad = ok(file(line({ version: `${"a".repeat(101)} ` })));
  assert.equal(bad.unverified[0]?.code, "cell_too_long");
  assert.equal(bad.unverified[0]?.column, "version");
});

Deno.test("U4.20 E: versions of 65 to 100 characters are valid CSV rows (resolve, not the parser, makes them unverified)", () => {
  const band = Array.from({ length: 36 }, (_, i) => 65 + i);
  const r = ok(file(...band.map((n, i) => line({ device: `e-${i}`, version: "1".repeat(n) }))));
  assert.equal(r.unverified.length, 0);
  assert.deepEqual(
    r.rows.map((x) => x.version.length),
    band,
  );
});

// settled by orchestrator 2026-12-05, spec silent
Deno.test("settled 4: criticality over 20 characters is a row error; internet_facing has no length limit", () => {
  const r = ok(file(line({ device: "a", criticality: "x".repeat(21) }), line({ device: "b", internet_facing: "y".repeat(300) })));
  assert.equal(r.unverified.length, 1);
  assert.equal(r.unverified[0].line, 2);
  assert.equal(r.unverified[0].code, "cell_too_long");
  assert.equal(r.unverified[0].column, "criticality");
  assert.equal(r.unverified[0].reason, 'Line 2: "criticality" is longer than 20 characters.');
  assert.deepEqual(r.rows.map((x) => x.line), [3]);
  assert.deepEqual(r.warnings.map((w) => [w.line, w.code]), [[3, "internet_facing_invalid"]]);
});

// settled by orchestrator 2026-12-05, spec silent
Deno.test("settled 5: a row with several problems gives one unverified entry, with the first problem in the fixed order", () => {
  const long = (n: number) => "a".repeat(n);
  type Case = { text: string; code: string; column?: KnownColumn };
  const cases: Case[] = [
    // wrong cell count beats a blank required cell and a too-long cell
    { text: `,d,${long(300)}`, code: "wrong_cell_count" },
    // blank required beats too long
    { text: line({ client: "", version: long(101) }), code: "required_blank", column: "client" },
    { text: line({ vendor: "", model: long(201) }), code: "required_blank", column: "vendor" },
    // blank required columns in order client, device, vendor, product, version
    { text: line({ client: "", device: "" }), code: "required_blank", column: "client" },
    { text: line({ device: "", product: "", version: "" }), code: "required_blank", column: "device" },
    { text: line({ vendor: "", product: "" }), code: "required_blank", column: "vendor" },
    { text: line({ product: "", version: "" }), code: "required_blank", column: "product" },
    // too long columns in order client, device, vendor, product, model, version, criticality
    { text: line({ client: long(201), version: long(101) }), code: "cell_too_long", column: "client" },
    { text: line({ device: long(201), vendor: long(201) }), code: "cell_too_long", column: "device" },
    { text: line({ vendor: long(201), product: long(201) }), code: "cell_too_long", column: "vendor" },
    { text: line({ product: long(201), model: long(201) }), code: "cell_too_long", column: "product" },
    { text: line({ model: long(201), version: long(101) }), code: "cell_too_long", column: "model" },
    { text: line({ version: long(101), criticality: long(21) }), code: "cell_too_long", column: "version" },
  ];
  for (const c of cases) {
    const r = ok(file(c.text));
    assert.equal(r.unverified.length, 1, c.text);
    assert.equal(r.rows.length, 0, c.text);
    assert.equal(r.unverified[0].code, c.code, c.text);
    assert.equal(r.unverified[0].column, c.column, c.text);
  }
});

// settled by orchestrator 2026-12-05, spec silent
Deno.test("settled 6: file-error precedence", () => {
  const code = (input: string | Uint8Array) => fail(input).code;
  const rows = (n: number) => Array.from({ length: n }, (_, i) => `A,d${i},V,P,1,,,`).join("\n");

  // over file size beats invalid UTF-8
  const big = new Uint8Array(MAX_FILE_BYTES + 1).fill(0x61);
  big[big.length - 1] = 0xff;
  assert.equal(code(big), "file_too_large");

  // invalid UTF-8 beats a scan error and an empty file
  assert.equal(code(new Uint8Array([...enc(`${H}\r${line()}\n`), 0xff])), "invalid_utf8");
  assert.equal(code(new Uint8Array([...enc("\n\n"), 0xff])), "invalid_utf8");

  // the first scan error in file order: lone CR before an unterminated quote
  const crFirst = fail(`${H}\n${line({ device: "a" })}\r${line({ device: "b" })}\n"never closed\n`);
  assert.equal(crFirst.code, "lone_cr");
  assert.equal(crFirst.line, 2);
  // and an unterminated quote before a lone CR (the CR is then inside the quote)
  const quoteFirst = fail(`${H}\n"never closed\r${line()}\n`);
  assert.equal(quoteFirst.code, "unterminated_quote");
  assert.equal(quoteFirst.line, 2);

  // scan errors beat header problems and header-only
  assert.equal(code(`client,vendor,product,version\nA,V,P,1\rA,V,P,1\n`), "lone_cr");
  assert.equal(code(`${H}\n"never closed\n`), "unterminated_quote");
  assert.equal(code(`${H},vendor\n${line()},x\rmore\n`), "lone_cr");

  // header semicolons beat duplicate and missing column
  assert.equal(code("client,client,device;vendor\nA,A,d;v\n"), "header_delimiter");
  // missing column beats duplicate known header
  const missingDup = fail("client,client,device,vendor,product\nA,A,d,v,p\n");
  assert.equal(missingDup.code, "missing_column");
  assert.equal(missingDup.column, "version");
  // missing column names the first missing in the order client, device, vendor, product, version
  const first = fail("version,product\n1,p\n");
  assert.equal(first.code, "missing_column");
  assert.equal(first.column, "client");
  assert.equal(fail("client,version,vendor\nA,1,v\n").column, "device");
  assert.equal(fail("client,device,version\nA,d,1\n").column, "vendor");
  assert.equal(fail("client,device,vendor,version\nA,d,v,1\n").column, "product");
  // duplicate known header beats header only and over row limit
  assert.equal(code(`${H},vendor\n`), "duplicate_header");
  assert.equal(code(`${H},vendor\n${rows(MAX_ROWS + 1)}\n`), "duplicate_header");
  // header only beats nothing else here, and over row limit is last
  assert.equal(code(`${H}\n`), "header_only");
  assert.equal(code(`${H}\n${rows(MAX_ROWS + 1)}\n`), "too_many_rows");
});

// settled by orchestrator 2026-12-05, spec silent
Deno.test("settled 7: the invalid UTF-8 offset is the raw byte offset and counts the BOM", () => {
  const head = enc(`${H}\n`);
  const e = fail(new Uint8Array([0xef, 0xbb, 0xbf, ...head, 0xc3, 0x28, ...enc("\n")]));
  assert.equal(e.code, "invalid_utf8");
  assert.equal(e.offset, 3 + head.length);
  assert.equal(
    e.message,
    `Not valid UTF-8 (first bad byte at offset ${3 + head.length}). In Excel choose CSV UTF-8 (Comma delimited).`,
  );
});

// settled by orchestrator 2026-12-05, spec silent
Deno.test("settled 8: a row with a row error still takes part in conflict detection when client and device are usable", () => {
  const r = ok(file(line({ device: "fw", version: "1.0" }), line({ device: "fw", version: "v".repeat(101) })));
  // Ruling (2), 2026-12-07: the row's own error wins over a conflict. The failed row is
  // unverified for its own reason; the valid row keeps its verdict and gets a warning naming it.
  assert.equal(r.rows.length, 1);
  assert.deepEqual(r.unverified.map((u) => [u.line, u.code]), [[3, "cell_too_long"]]); // one entry per row
  assert.deepEqual(r.warnings.filter((w) => w.code === "duplicate_row_failed").map((w) => [w.line, w.otherLine]), [[2, 3]]);
});

// settled by orchestrator 2026-12-05, spec silent
Deno.test("settled 8: a row with a blank or too-long client or device takes no part in duplicate detection", () => {
  const cases = [
    line({ device: "", version: "9.9" }),
    line({ client: "", version: "9.9" }),
    line({ device: "d".repeat(201), version: "9.9" }),
    line({ client: "c".repeat(201), version: "9.9" }),
  ];
  for (const bad of cases) {
    const r = ok(file(line({ device: "x" }), bad));
    assert.equal(r.unverified.length, 1, bad.slice(0, 40));
    assert.equal(r.unverified[0].line, 3, bad.slice(0, 40));
    assert.notEqual(r.unverified[0].code, "conflicting_duplicate", bad.slice(0, 40));
  }
  // the good row beside a too-long device or client stays valid and is not made a conflict
  const r = ok(file(line({ device: "x" }), line({ device: "x".repeat(201), version: "9.9" })));
  assert.deepEqual(r.rows.map((x) => x.line), [2]);
  const r2 = ok(file(line({ device: "x" }), line({ client: "", device: "x", version: "9.9" })));
  assert.deepEqual(r2.rows.map((x) => x.line), [2]);
});

// settled by orchestrator 2026-12-05, spec silent
Deno.test("settled 9: blank against set on a repeated device warns duplicate_tag_blank and the set value stands", () => {
  for (const col of ["criticality", "internet_facing"] as const) {
    const set = col === "criticality" ? "high" : "yes";
    for (const [a, b] of [[set, ""], ["", set]]) {
      const r = ok(file(line({ device: "fw-01", [col]: a }), line({ device: "fw-01", [col]: b })));
      assert.equal(r.rows.length, 1, `${col} ${a}/${b}`);
      assert.equal(r.unverified.length, 0, `${col} ${a}/${b}`);
      if (col === "criticality") assert.equal(r.rows[0].criticality, 3);
      else assert.equal(r.rows[0].internetFacing, true);
      const w = r.warnings.find((x) => x.code === "duplicate_tag_blank");
      assert.ok(w, `${col} ${a}/${b}`);
      assert.equal(w.line, 3);
      assert.equal(w.otherLine, 2);
      assert.equal(w.column, col);
      assert.equal(
        w.message,
        `Line 3: device "fw-01" for client "Acme" repeats line 2; "${col}" is blank on one row. The set value is used.`,
      );
      assert.ok(!r.warnings.some((x) => x.code === "duplicate_tag_differs"));
    }
  }
});

Deno.test("s3 r1-S1 sharp s: STRASSE case folding merges clients and devices", () => {
  const c = ok(file(line({ client: "Straße", device: "d1" }), line({ client: "STRAẞE", device: "d2" })));
  assert.ok(c.warnings.some((w) => w.code === "client_spelling_merged" && w.line === 3));
  const d = ok(file(line({ device: "device ß", version: "1.0" }), line({ device: "device ẞ", version: "2.0" })));
  assert.equal(d.rows.length, 0);
  assert.deepEqual(d.unverified.map((u) => u.code), ["conflicting_duplicate", "conflicting_duplicate"]);
});

Deno.test("s3 r1-S2 a line break in a required cell is a row error (stray quote swallow)", () => {
  const r = ok(`${H}\nAcme,"fw-1,Fortinet,FortiOS,7.2.5,,,\nAcme,fw-2",Fortinet,FortiOS,7.2.5,,,\n`);
  assert.equal(r.rows.length, 0);
  assert.equal(r.unverified.length, 1);
  assert.equal(r.unverified[0].line, 2);
  assert.equal(r.unverified[0].code, "line_break_in_cell");
  assert.equal(r.unverified[0].column, "device");
  assert.equal(r.unverified[0].reason, 'Line 2: "device" holds a line break; check for a stray quote.');
  for (const col of ["client", "vendor", "product", "version"] as const) {
    const v = ok(file(line({ [col]: '"a\nb"' })));
    assert.equal(v.unverified[0]?.code, "line_break_in_cell", col);
    assert.equal(v.unverified[0]?.column, col);
  }
  // r2 M2 reverses the old expectation here: a line break in `model` is now a row error too.
  for (const col of ["model", "internet_facing", "criticality"] as const) {
    const m = ok(file(line({ [col]: '"a\nb"' })));
    assert.equal(m.rows.length, 0, col);
    assert.equal(m.unverified[0]?.code, "line_break_in_cell", col);
    assert.equal(m.unverified[0]?.column, col);
  }
});

Deno.test("s5 r2-M2 a stray quote in model swallows the next device: row error, not silence", () => {
  const r = ok(
    `${H}\nAcme,fw-1,Fortinet,FortiOS,7.2.5,"60F,yes,high\nAcme,fw-2,Fortinet,FortiOS,6.0.1,60F",yes,high\n`,
  );
  assert.equal(r.rows.length, 0);
  assert.deepEqual(r.unverified.map((u) => [u.line, u.code, u.column]), [[2, "line_break_in_cell", "model"]]);
  assert.equal(r.unverified[0].reason, 'Line 2: "model" holds a line break; check for a stray quote.');
});

Deno.test("s5 r2-M2 a record spanning lines through an unknown column gets a warning naming both lines", () => {
  const r = ok(
    `${H},notes\nAcme,fw-1,Fortinet,FortiOS,7.2.5,60F,yes,high,"n1\nAcme,fw-2,Fortinet,FortiOS,6.0.1,60F,yes,high,n2"\n`,
  );
  assert.equal(r.rows.length, 1);
  const w = r.warnings.filter((x) => (x.code as string) === "row_spans_lines");
  assert.equal(w.length, 1);
  assert.equal(w[0].line, 2);
  assert.equal(w[0].message, "Line 2: this row spans lines 2 to 3; check for a stray quote.");
  // A record on one line gets no such warning.
  const one = ok(`${H},notes\nAcme,fw-1,Fortinet,FortiOS,7.2.5,60F,yes,high,"n1, n2"\n`);
  assert.equal(one.warnings.length, 0);
});

Deno.test("s5 r2-M1 20,000 repeats with a 200-character model and one differing row finish in linear time", () => {
  const m = `${"m".repeat(199)}a`;
  const lines: string[] = [];
  for (let i = 0; i < MAX_ROWS; i++) {
    const mid = i === MAX_ROWS / 2;
    lines.push(
      line({
        device: "same",
        model: mid ? `${"m".repeat(199)}b` : m,
        internet_facing: mid ? "yes" : "no",
        criticality: mid ? "high" : "low",
      }),
    );
  }
  const input = enc(file(...lines));
  const t0 = performance.now();
  const r = ok(input);
  const ms = performance.now() - t0;
  assert.equal(r.rows.length, 1);
  assert.equal(r.rows[0].model, undefined);
  assert.equal(r.rows[0].criticality, undefined);
  assert.equal(r.rows[0].internetFacing, undefined);
  assert.ok(ms < 2000, `took ${Math.round(ms)} ms`);
});

Deno.test("s5 r1-S3 a third repeat with another tag value still gets a differs warning", () => {
  const r = ok(
    file(
      line({ device: "fw-01", criticality: "high" }),
      line({ device: "fw-01", criticality: "low" }),
      line({ device: "fw-01", criticality: "medium" }),
    ),
  );
  const d = r.warnings.filter((w) => w.code === "duplicate_tag_differs");
  assert.deepEqual(d.map((w) => w.line), [3, 4]);
  assert.ok(d.every((w) => w.otherLine === 2 && w.column === "criticality"));
  assert.equal(r.rows[0].criticality, undefined);
});

Deno.test("s5 r1-S4 differs warning names the line the other value came from", () => {
  const r = ok(
    file(
      line({ device: "d", criticality: "" }),
      line({ device: "d", criticality: "high" }),
      line({ device: "d", criticality: "low" }),
    ),
  );
  const d = r.warnings.find((w) => w.code === "duplicate_tag_differs");
  assert.equal(d?.line, 4);
  assert.equal(d?.otherLine, 3);
  assert.match(d?.message ?? "", /repeats line 3 but "criticality" differs/);
});

Deno.test("s5 r1-S5 blank versus internet_facing=no says priority is lowered", () => {
  const no = ok(file(line({ device: "d" }), line({ device: "d", internet_facing: "no" })));
  const w = no.warnings.find((x) => x.code === "duplicate_tag_blank");
  assert.match(w?.message ?? "", /lowers priority/);
  const yes = ok(file(line({ device: "d" }), line({ device: "d", internet_facing: "yes" })));
  const w2 = yes.warnings.find((x) => x.code === "duplicate_tag_blank");
  assert.doesNotMatch(w2?.message ?? "", /lowers priority/);
});

Deno.test("s5 r1-S6 own error row in an agreeing group: warning on the valid row, no conflict", () => {
  const r = ok(file(line({ device: "d", model: "x".repeat(201) }), line({ device: "d" })));
  assert.deepEqual(r.unverified.map((u) => [u.line, u.code]), [[2, "cell_too_long"]]);
  assert.equal(r.rows.length, 1);
  const w = r.warnings.find((x) => (x.code as string) === "duplicate_row_failed");
  assert.equal(w?.line, 3);
  assert.equal(w?.otherLine, 2);
  assert.match(w?.message ?? "", /line 2/);
});

Deno.test("s5 rulings 2 and 4: own error wins over conflict; blank required cell is not a conflict", () => {
  const r = ok(
    file(line({ device: "d", model: "x".repeat(201) }), line({ device: "d" }), line({ device: "d", vendor: "" })),
  );
  assert.deepEqual(r.unverified.map((u) => [u.line, u.code]), [[2, "cell_too_long"], [4, "required_blank"]]);
  assert.equal(r.rows.length, 1);
});

Deno.test("s5 ruling 3: identical invalid tags do not differ", () => {
  const r = ok(
    file(line({ device: "d", internet_facing: "maybe" }), line({ device: "d", internet_facing: "maybe" })),
  );
  assert.equal(r.warnings.filter((w) => w.code === "duplicate_tag_differs").length, 0);
  const r2 = ok(
    file(line({ device: "d", internet_facing: "maybe" }), line({ device: "d", internet_facing: "perhaps" })),
  );
  assert.equal(r2.warnings.filter((w) => w.code === "duplicate_tag_differs").length, 1);
});

// ---------------------------------------------------------------- r1 S7, S8, S9

/** r2 S4 and N10: a code-point check (no control-character regex), including LRM, RLM, ALM and zero-width marks. */
const isUnsafe = (c: number): boolean =>
  c < 0x20 ||
  (c >= 0x7f && c <= 0x9f) ||
  c === 0x061c ||
  (c >= 0x200b && c <= 0x200f) ||
  c === 0x2028 ||
  c === 0x2029 ||
  (c >= 0x202a && c <= 0x202e) ||
  (c >= 0x2066 && c <= 0x2069) ||
  c === 0xfeff;
const UNSAFE = { test: (s: string): boolean => [...s].some((ch) => isUnsafe(ch.codePointAt(0) as number)) };
const allText = (r: CsvParseOk): string[] => [...r.warnings.map((w) => w.message), ...r.unverified.map((u) => u.reason)];

Deno.test("r1 S7: control characters in an invalid tag value are escaped in the warning", () => {
  // r2 M2: a line break in internet_facing is now a row error, so BEL stands in for the forged line start.
  const r = ok(file(line({ internet_facing: '"\u001b[2J\u0007Line 9: fake"' })));
  const w = r.warnings.find((x) => x.code === "internet_facing_invalid");
  assert.ok(w);
  assert.equal(UNSAFE.test(w.message), false, JSON.stringify(w.message));
  assert.ok(w.message.includes("\\u001b[2J\\u0007Line 9: fake"), w.message);
});

Deno.test("r1 S7: client and device names with line breaks, ESC, bidi and quotes are escaped in every message", () => {
  const evil = 'x\u001b[2J\nLine 9: "y"‮';
  const q = (s: string) => `"${s.replaceAll('"', '""')}"`;
  const r = ok(
    file(
      `${q(evil)},${q(evil)},Fortinet,FortiOS,7.2.5,,,`,
      `${q(evil)},${q(evil)},Fortinet,FortiOS,7.2.5,,,`,
      `${q(evil.toUpperCase())},d2,Fortinet,FortiOS,7.2.5,,,`,
      `Acme,${q(evil)}2,Fortinet,FortiOS,7.2.5,,,`,
      `Acme,${q(evil)}2,Fortinet,FortiOS,7.2.6,,,`,
    ),
  );
  const texts = allText(r);
  assert.ok(texts.length >= 3);
  for (const t of texts) assert.equal(UNSAFE.test(t), false, JSON.stringify(t));
  for (const t of texts) assert.equal(/Line 9: "/.test(t), false, t);
});

Deno.test("r1 S8: keyOf is exported and follows the section 3 key rule", async () => {
  const m = (await import("../src/csv.ts")) as unknown as { keyOf?: (s: string) => string };
  assert.equal(typeof m.keyOf, "function");
  assert.equal(m.keyOf?.("CAFÉ"), m.keyOf?.("café"));
  assert.equal(m.keyOf?.("Straße"), m.keyOf?.("STRASSE"));
});

Deno.test("r1 S8: warnings carry structured client and device, and the merged spelling", () => {
  const r = ok(
    file(line({ client: "Acme", device: "d" }), line({ client: "Acme", device: "d" }), line({ client: "ACME", device: "e" })),
  );
  const rep = r.warnings.find((w) => w.code === "duplicate_repeat");
  assert.ok(rep);
  assert.equal(rep.client, "Acme");
  assert.equal(rep.device, "d");
  const sp = r.warnings.find((w) => w.code === "client_spelling_merged");
  assert.ok(sp);
  assert.equal(sp.client, "Acme");
  assert.equal(sp.spelling, "ACME");
});

Deno.test("r1 S9: a large duplicate group finishes quickly", () => {
  const rows: string[] = [];
  for (let i = 0; i < 5000; i++) rows.push(line({ device: "same", version: i === 4999 ? "9.9" : "7.2.5" }));
  const t0 = performance.now();
  const r = ok(file(...rows));
  assert.equal(r.rows.length, 0);
  assert.equal(r.unverified.length, 5000);
  assert.ok(performance.now() - t0 < 5000);
});

Deno.test("r1 S9: U+1E9E folds like ss in a key", () => {
  const r = ok(file(line({ device: "STRAẞE" }), line({ device: "strasse" })));
  assert.equal(r.rows.length, 1);
  assert.equal(r.warnings.filter((w) => w.code === "duplicate_repeat").length, 1);
});

Deno.test("r1 S9: blank-versus-set repeat gives exactly one duplicate_tag_blank warning naming line 2", () => {
  for (const [a, b] of [["high", ""], ["", "high"]]) {
    const r = ok(file(line({ device: "d", criticality: a }), line({ device: "d", criticality: b })));
    const w = r.warnings.filter((x) => x.code === "duplicate_tag_blank");
    assert.equal(w.length, 1);
    assert.equal(w[0].line, 3);
    assert.equal(w[0].otherLine, 2);
    assert.equal(w[0].column, "criticality");
  }
});

Deno.test("r1 S9: conflict reason names several lines", () => {
  const r = ok(file(line({ device: "x" }), line({ device: "x" }), line({ device: "x", version: "9.9" })));
  assert.equal(
    r.unverified[0].reason,
    'Line 2: device "x" for client "Acme" conflicts with lines 3, 4. All rows of this device are unverified.',
  );
});

Deno.test("r1 S9: a line break in a key cell is a row error and does not merge devices", () => {
  const r = ok(file('Acme,"d\nx",Fortinet,FortiOS,7.2.5,,,', line({ device: "dx" })));
  assert.equal(r.rows.length, 1);
  assert.equal(r.unverified.length, 1);
});

// ---------------------------------------------------------------- r2 S1 to S4, nits

Deno.test("s9 r2-S1 duplicate_row_failed names every failed line, past 10", () => {
  const bad = Array.from({ length: 12 }, () => line({ device: "fw", version: "" }));
  const r = ok(file(line({ device: "fw" }), ...bad));
  const w = r.warnings.filter((x) => x.code === "duplicate_row_failed");
  assert.equal(r.unverified.length, 12);
  assert.deepEqual(w.map((x) => x.otherLine), Array.from({ length: 12 }, (_, i) => i + 3));
});

Deno.test("s5 r2-S2 after a drop, the differs warning names a line whose value differs", () => {
  const r = ok(
    file(
      line({ device: "fw", criticality: "low" }),
      line({ device: "fw", criticality: "high" }),
      line({ device: "fw", criticality: "low" }),
    ),
  );
  const d = r.warnings.filter((w) => w.code === "duplicate_tag_differs");
  assert.deepEqual(d.map((w) => [w.line, w.otherLine]), [[3, 2], [4, 3]]);
  assert.match(d[1].message, /repeats line 3 but "criticality" differs/);
});

Deno.test("s5 r2-S3 invalid tags compare by full text; the row keeps the full raw value", () => {
  const a = `${"x".repeat(100)}a`;
  const b = `${"x".repeat(100)}b`;
  const r = ok(file(line({ device: "d", internet_facing: a }), line({ device: "d", internet_facing: b })));
  assert.equal(r.warnings.filter((w) => w.code === "duplicate_tag_differs").length, 1);
  assert.equal(r.rows[0].internetFacingInvalid, undefined);
  const one = ok(file(line({ internet_facing: a })));
  assert.equal(one.rows[0].internetFacingInvalid, a);
  const w = one.warnings.find((x) => x.code === "internet_facing_invalid");
  assert.ok(w);
  assert.ok(w.message.includes("...") && !w.message.includes(a), w.message);
});

Deno.test("s9 r2-S4 esc writes LRM, RLM, ALM, zero-width marks and BOM as \\uXXXX", async () => {
  const m = (await import("../src/csv.ts")) as unknown as { esc: (s: string) => string };
  assert.equal(m.esc("a‎b‏c؜d"), "a\\u200eb\\u200fc\\u061cd");
  assert.equal(m.esc("a​b‍c﻿d"), "a\\u200bb\\u200dc\\ufeffd");
  const r = ok(file(line({ internet_facing: "x‎y" })));
  for (const t of allText(r)) assert.equal(UNSAFE.test(t), false, JSON.stringify(t));
});

Deno.test("s3 r2-N1 a malformed quoted header cell is a file error, not a dropped column", () => {
  const e = fail('"client"zzz,device,vendor,product,version\nAcme,d,Fortinet,FortiOS,7.2.5\n');
  assert.equal(e.code as string, "header_malformed_quote");
  assert.equal(e.line, 1);
  assert.equal(e.message, "Line 1: a quoted header cell has text after its closing quote.");
});

Deno.test("s5 r2-N4 criticalityNumbersUsed counts only values that reach a used row", () => {
  const conflict = ok(file(line({ device: "d", criticality: "3" }), line({ device: "d", version: "9" })));
  assert.equal(conflict.criticalityNumbersUsed, false);
  const dropped = ok(file(line({ device: "d", criticality: "high" }), line({ device: "d", criticality: "1" })));
  assert.equal(dropped.criticalityNumbersUsed, false);
  const filled = ok(file(line({ device: "d" }), line({ device: "d", criticality: "3" })));
  assert.equal(filled.criticalityNumbersUsed, true);
});

Deno.test("s3 r2-N6 spellings equal after NFC are one spelling: no merge warning", () => {
  const r = ok(file(line({ client: "Café", device: "a" }), line({ client: "Café", device: "b" })));
  assert.equal(r.warnings.filter((w) => w.code === "client_spelling_merged").length, 0);
  assert.deepEqual(r.rows.map((x) => x.client), ["Café", "Café"]);
});

Deno.test("s3 r2-N7 NBSP before an opening quote is outside the quotes", () => {
  const r = ok(file(line({ version: ' "7.2"' })));
  assert.equal(r.rows[0].version, "7.2");
});

Deno.test("s3 r2-N9 U+FEFF inside a header name is not removed", () => {
  const e = fail(`cli﻿ent,device,vendor,product,version\nAcme,d,Fortinet,FortiOS,7.2.5\n`);
  assert.equal(e.code, "missing_column");
  assert.equal(e.column, "client");
  const lead = ok(`﻿﻿client,device,vendor,product,version\nAcme,d,Fortinet,FortiOS,7.2.5\n`);
  assert.equal(lead.rows.length, 1);
});

Deno.test("s9 r3-M1 a header that spans lines is a file error naming the lines, not a swallowed device", () => {
  for (const extra of ["notes", "x_notes"]) {
    const e = fail(
      `client,device,vendor,product,version,"${extra}\nAcme,fw-01,Fortinet,FortiOS,7.2.5,"\nAcme,fw-02,Fortinet,FortiOS,7.2.5,x\n`,
    );
    assert.equal(e.code as string, "header_line_break", extra);
    assert.equal(e.line, 1);
    assert.equal(e.message, "Line 1: a header cell holds a line break (the header spans lines 1 to 2); check for a stray quote.");
  }
  // The header's real line number after blank lines.
  const late = fail(`\n,,\nclient,device,vendor,product,version,"n\nAcme,fw-01,Fortinet,FortiOS,7.2.5,"\nA,b,c,d,e,f\n`);
  assert.equal(late.code as string, "header_line_break");
  assert.equal(late.line, 3);
  // A lone CR inside a quoted header cell: many editors show it as a line break.
  const cr = fail(`client,device,vendor,product,version,"n\rAcme,fw-01,Fortinet,FortiOS,7.2.5,"\nAcme,fw-02,Fortinet,FortiOS,7.2.5,x\n`);
  assert.equal(cr.code as string, "header_line_break");
  assert.equal(cr.message, "Line 1: a header cell holds a line break; check for a stray quote.");
});

Deno.test("s9 r3-S1 a lone CR inside a quoted unknown cell gets the row_spans_lines warning", () => {
  const r = ok(
    "client,device,vendor,product,version,x_n\r\nAcme,fw-01,Fortinet,FortiOS,7.2.5,\"note\rAcme,fw-02,Fortinet,FortiOS,6.0.0,\"\r\n",
  );
  assert.deepEqual(r.rows.map((x) => x.device), ["fw-01"]);
  const w = r.warnings.filter((x) => x.code === "row_spans_lines");
  assert.equal(w.length, 1);
  assert.equal(w[0].line, 2);
  assert.equal(
    w[0].message,
    "Line 2: a quoted cell holds a lone CR, which many editors show as a line break; check for a stray quote.",
  );
});

Deno.test("s9 r3-S2 a line break in a known cell also names the lines the record spans", () => {
  const r = ok(
    `${H}\nAcme,fw-01,Fortinet,FortiOS,"7.2.5\nAcme,fw-02,Fortinet,FortiOS,6.0.0",,,\nAcme,fw-03,Fortinet,FortiOS,7.0.1,,,\n`,
  );
  assert.deepEqual(r.unverified.map((u) => [u.line, u.code, u.column]), [[2, "line_break_in_cell", "version"]]);
  assert.deepEqual(r.rows.map((x) => x.line), [4]);
  const w = r.warnings.filter((x) => x.code === "row_spans_lines");
  assert.deepEqual(w.map((x) => [x.line, (x as { endLine?: number }).endLine]), [[2, 3]]);
  assert.equal(w[0].message, "Line 2: this row spans lines 2 to 3; check for a stray quote.");
});

Deno.test("s5 r3-S3 a blank repeat names the line the set value came from", () => {
  const r = ok(
    file(line({ device: "fw" }), line({ device: "fw", internet_facing: "no" }), line({ device: "fw" })),
  );
  const w = r.warnings.filter((x) => x.code === "duplicate_tag_blank");
  assert.deepEqual(w.map((x) => [x.line, x.otherLine]), [[3, 2], [4, 3]]);
  assert.equal(
    w[1].message,
    'Line 4: device "fw" for client "Acme" repeats line 3; "internet_facing" is blank on one row. The set value is used. This lowers priority: a blank would be treated as internet-facing.',
  );
  assert.equal(r.rows[0].internetFacing, false);
});

Deno.test("s9 r3-S4 section 9 names every code and has a duplicate_tag_blank row", () => {
  const spec = Deno.readTextFileSync(new URL("../../../docs/csv-spec.md", import.meta.url));
  const s9 = spec.slice(spec.indexOf("## 9."), spec.indexOf("## 10."));
  const codes = [
    "invalid_utf8", "lone_cr", "empty_file", "header_only", "file_too_large", "too_many_rows", "header_delimiter",
    "header_malformed_quote", "header_line_break", "missing_column", "duplicate_header", "unterminated_quote",
    "wrong_cell_count", "required_blank", "cell_too_long", "conflicting_duplicate", "malformed_quote",
    "line_break_in_cell", "duplicate_repeat", "duplicate_tag_differs", "duplicate_tag_blank", "duplicate_row_failed",
    "row_spans_lines", "client_spelling_merged", "internet_facing_invalid", "criticality_invalid",
  ];
  for (const c of codes) assert.ok(s9.includes(`| \`${c}\` |`), `section 9 has no code cell for ${c}`);
  assert.ok(s9.includes("`Line N: duplicate_tag_blank.`"));
});

Deno.test("s3 r3-N1 a line of only NBSP and commas is blank, like spaces and tabs", () => {
  const r = ok(file(line(), " , ,,,,,,", "\t,,,,,,,"));
  assert.equal(r.rowsRead, 1);
  assert.equal(r.unverified.length, 0);
});

Deno.test("s3 r3-N2 a space after a leading BOM in the first header name is trimmed", () => {
  const r = ok("﻿﻿ client,device,vendor,product,version\nAcme,d,Fortinet,FortiOS,7.2.5\n");
  assert.equal(r.rows.length, 1);
});

Deno.test("s9 r3-N4 esc writes a line feed as \\u000a", async () => {
  const m = (await import("../src/csv.ts")) as unknown as { esc: (s: string) => string };
  assert.equal(m.esc("a\nb\rc"), "a\\u000ab\\u000dc");
});
