// U4.14 expected behaviour (D-69): every CVE item row of the check output carries `condition` (a line
// built from the CNA and CISA-ADP CVSS vectors) and `upgrade_url` (the catalog product's link, only if
// it is a safe link). Written from the U4.14 spec and ARCHITECTURE 4.3 before the code; every expected
// string is a literal here, none is computed with the display helpers or the writer.
import { strict as assert } from "node:assert";
import schema from "../../../schemas/v1/cli-output.1.1.schema.json" with { type: "json" };
import { runCheck } from "../src/check.ts";
import { run } from "../src/commands/check.ts";
import { buildClientFiles, headerFrom } from "../src/output.ts";
import { diskStore, readLocalIndex, type Store } from "../src/sync.ts";
import { checkStore, csv, fresh, HEADER, rewriteVendor } from "./check-fixtures.ts";
import type { Json } from "./sync-fixtures.ts";

const CVE = "CVE-2025-43892"; // the sample's FortiOS item, affected at 7.2.5
const ROW = [HEADER, "Acme,fw-1,Fortinet,FortiOS,7.2.5,,,"];

const V31_NET_NOLOGIN = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H";
const V31_NET_ADMIN = "CVSS:3.1/AV:N/AC:L/PR:H/UI:N/S:U/C:H/I:H/A:H";
const V31_NET_USER_UI = "CVSS:3.1/AV:N/AC:L/PR:L/UI:R/S:U/C:H/I:H/A:H";
const V40_LOCAL_ADMIN = "CVSS:4.0/AV:L/AC:L/AT:N/PR:H/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N";

const metric = (vector: string) => ({ score: 7.5, version: vector.slice(5, 8), vector });

type Opts = { cna?: string; adp?: string; adpScore?: number; cnaInvalid?: boolean; upgrade?: string | null; lines?: string[] };

/** One run of the sample item with the given vectors and the catalog's FortiOS upgrade_url; returns the client file. */
async function file(o: Opts = {}) {
  const store = await checkStore({
    catalog: (c) => {
      const p = c.vendors.find((v: Json) => v.slug === "fortinet").products.find((x: Json) => x.slug === "fortios");
      if (o.upgrade !== undefined) p.upgrade_url = o.upgrade;
    },
  });
  await rewriteVendor(store, "fortinet", (f) => {
    const item = f.cves.find((x: Json) => x.id === CVE);
    delete item.cvss_cna;
    delete item.cvss_adp;
    delete item.cvss_cna_invalid;
    if (o.cna) item.cvss_cna = metric(o.cna);
    if (o.adp) item.cvss_adp = { ...metric(o.adp), ...(o.adpScore === undefined ? {} : { score: o.adpScore }) };
    if (o.cnaInvalid) item.cvss_cna_invalid = true;
  });
  return await filesOf(store, o.lines ?? ROW);
}

async function filesOf(store: Store, lines: string[]) {
  const out = await runCheck({ csv: csv(lines), store, now: fresh });
  assert.ok(out.ok, out.ok ? "" : out.message);
  const idx = readLocalIndex(store);
  assert.ok(idx);
  const [f] = await buildClientFiles(out.result, headerFrom(idx, fresh()));
  return f;
}

const cveRows = (f: { json: Json }): Json[] => (f.json.rows as Json[]).filter((r) => r.cve === CVE);
const rowOf = async (o: Opts) => {
  const rows = cveRows(await file(o));
  assert.equal(rows.length, 1, JSON.stringify(rows));
  return rows[0];
};

// ---------------------------------------------------------------------------------------------
// The condition line

Deno.test("U4.14 (+) condition: CNA vector only", async () => {
  assert.equal((await rowOf({ cna: V31_NET_NOLOGIN })).condition, "Per CVSS vector (CNA): network, no login");
});

Deno.test("U4.14 (+) condition: ADP vector only, with a user action and a low-privilege account", async () => {
  assert.equal(
    (await rowOf({ adp: V31_NET_USER_UI })).condition,
    "Per CVSS vector (CISA-ADP): network, needs any valid account (for example a VPN user), needs a user action",
  );
});

Deno.test("U4.14 (+) condition: CNA and ADP that differ say so, in one line", async () => {
  assert.equal(
    (await rowOf({ cna: V31_NET_ADMIN, adp: V31_NET_NOLOGIN })).condition,
    "Per CVSS vector (CNA and CISA-ADP): network, no login (sources differ)",
  );
});

Deno.test("U4.14 (+) C-04: CNA and ADP differ and priority used the ADP: the line says so and priority_reasons holds cvss_adp", async () => {
  // Priority takes the ADP metric when its score is higher (display cvss.ts chooseCvss).
  const r = await rowOf({ cna: V31_NET_ADMIN, adp: V31_NET_NOLOGIN, adpScore: 9.8 });
  assert.equal(r.condition, "Per CVSS vector (CNA and CISA-ADP): network, no login (sources differ)");
  assert.ok((r.priority_reasons as string[]).includes("cvss_adp"), JSON.stringify(r.priority_reasons));
});

Deno.test("U4.14 (-) condition: a CVE named in missing-records has no record, so the vector is not available", async () => {
  const id = "CVE-2026-99998";
  const store = await checkStore({ missing: [{ vendor: "fortinet", cve: id, reason: "the record could not be read" }] });
  const rows = ((await filesOf(store, ROW)).json.rows as Json[]).filter((r) => r.cve === id);
  assert.deepEqual(rows.map((r) => [r.code, r.condition]), [["record_missing", "CVSS vector not available"]]);
});

Deno.test("U4.14 (+) condition: a D-13 unmapped-product CVE reads the vector of its record", async () => {
  const id = "CVE-2026-99999";
  const store = await checkStore();
  await rewriteVendor(store, "fortinet", (f) => {
    const item = structuredClone(f.cves.find((x: Json) => x.id === CVE));
    item.id = id;
    item.entries = [];
    delete item.cvss_adp;
    delete item.cvss_cna_invalid;
    item.cvss_cna = metric(V31_NET_NOLOGIN);
    f.cves.push(item);
    f.unmapped_products = [{ product_raw: "FortiOS-6K7K", cves: [id] }];
  });
  const rows = ((await filesOf(store, ROW)).json.rows as Json[]).filter((r) => r.cve === id);
  assert.deepEqual(rows.map((r) => [r.code, r.condition]), [["unmapped_product", "Per CVSS vector (CNA): network, no login"]]);
});

Deno.test("U4.14 (+) condition: a CVSS 4.0 vector reads local and admin", async () => {
  assert.equal((await rowOf({ cna: V40_LOCAL_ADMIN })).condition, "Per CVSS vector (CNA): local, needs an admin account");
});

Deno.test("U4.14 (-) condition: no vector at all says it is not available", async () => {
  assert.equal((await rowOf({})).condition, "CVSS vector not available");
});

Deno.test("U4.14 (-) condition: an invalid CNA CVSS is no vector, never guessed; a valid ADP vector stands alone", async () => {
  assert.equal(
    (await rowOf({ cnaInvalid: true, adp: V31_NET_USER_UI })).condition,
    "Per CVSS vector (CISA-ADP): network, needs any valid account (for example a VPN user), needs a user action",
  );
});

Deno.test("U4.14 (-) condition: an unparseable vector on the only container says it is not available", async () => {
  assert.equal((await rowOf({ cna: "CVSS:3.1/AV:X" })).condition, "CVSS vector not available");
});

// ---------------------------------------------------------------------------------------------
// upgrade_url

const GOOD = "https://docs.example.com/upgrade-tool";

Deno.test("U4.14 (+) upgrade_url: the catalog product's link is on every CVE item row of the device", async () => {
  const f = await file({ upgrade: GOOD, cna: V31_NET_NOLOGIN });
  const rows = (f.json.rows as Json[]).filter((r) => r.line === 2 && r.cve !== null);
  assert.ok(rows.length > 0);
  for (const r of rows) assert.equal(r.upgrade_url, GOOD, r.cve);
});

Deno.test("U4.14 (-) upgrade_url: null when the catalog product has null or no link", async () => {
  assert.equal((await rowOf({ upgrade: null })).upgrade_url, null);
  const absent = await rowOf({});
  assert.equal(absent.upgrade_url, null);
  assert.equal(typeof absent.condition, "string", "the row has the new fields at all");
});

Deno.test("U4.14 (-) upgrade_url: a link that is not safe is never printed", async () => {
  const unsafe = [
    "http://docs.example.com/upgrade",
    "javascript:alert(1)",
    "HTTPS://docs.example.com/upgrade",
    "https://docs.example.com/up grade",
    "https://docs.example.com/up\tgrade",
    "https://docs.example.com/\u0000",
    "https://docs.example.com/\u202e",
    "https://dôcs.example.com/upgrade",
    `https://docs.example.com/${"a".repeat(300)}`, // 324 characters
    "",
  ];
  for (const u of unsafe) {
    const r = await rowOf({ upgrade: u });
    assert.equal(r.upgrade_url, null, JSON.stringify(u));
    assert.equal(typeof r.condition, "string", "the row has the new fields at all");
  }
});

Deno.test("U4.14 (+) upgrade_url: a link of exactly 300 characters is kept", async () => {
  const u = `https://docs.example.com/${"a".repeat(300 - "https://docs.example.com/".length)}`;
  assert.equal(u.length, 300);
  assert.equal((await rowOf({ upgrade: u })).upgrade_url, u);
});

// ---------------------------------------------------------------------------------------------
// Rows that have no CVE or are change reports; input rows

Deno.test("U4.14 (-) a whole-device unverified row has condition and upgrade_url null; input rows gain neither field", async () => {
  const store = await checkStore({
    index: (i) => (i.out_of_sync = ["fortinet"]),
    catalog: (c) => {
      c.vendors.find((v: Json) => v.slug === "fortinet").products.find((x: Json) => x.slug === "fortios").upgrade_url = GOOD;
    },
  });
  const f = await filesOf(store, [...ROW, "Acme,bad-02,Nope,Nothing,1.0.0,,,"]);
  const whole = (f.json.rows as Json[]).find((r) => r.cve === null);
  assert.ok(whole);
  assert.equal(whole.condition, null);
  assert.equal(whole.upgrade_url, null);
  const inputs = f.json.input_rows as Json[];
  assert.ok(inputs.length > 0);
  for (const r of inputs) {
    assert.ok(!Object.hasOwn(r, "condition") && !Object.hasOwn(r, "upgrade_url"));
  }
});

Deno.test("U4.14 (-) a withdrawn change row has condition and upgrade_url null, in JSON and CSV", async () => {
  const dir = await Deno.makeTempDir();
  try {
    const mem = await checkStore({
      catalog: (c) => {
        c.vendors.find((v: Json) => v.slug === "fortinet").products.find((x: Json) => x.slug === "fortios").upgrade_url = GOOD;
      },
    });
    const disk = diskStore(`${dir}/data`);
    for (const [name, bytes] of mem.files) disk.write(name, bytes);
    await Deno.writeFile(`${dir}/inventory.csv`, csv(ROW));
    const dirs = { data: `${dir}/data`, state: `${dir}/state`, config: `${dir}/config` };
    const check = async (at: Date) => {
      const [o, e] = [console.log, console.error];
      console.log = console.error = () => {};
      try {
        assert.equal(await run(["--inventory", `${dir}/inventory.csv`], dirs, { now: () => at }), 0);
      } finally {
        [console.log, console.error] = [o, e];
      }
      const name = [...Deno.readDirSync(`${dir}/state/output`)].find((x) => x.name.endsWith(".json"))?.name;
      assert.ok(name);
      return {
        json: JSON.parse(Deno.readTextFileSync(`${dir}/state/output/${name}`)),
        csv: Deno.readTextFileSync(`${dir}/state/output/${name.replace(/\.json$/, ".csv")}`),
      };
    };
    const first = await check(fresh());
    const live = (first.json.rows as Json[]).find((r) => r.cve === CVE);
    assert.equal(live?.upgrade_url, GOOD, "the live row carries the link");
    await rewriteVendor(disk, "fortinet", (f) => {
      const c = f.cves.find((x: Json) => x.id === CVE);
      c.state = "withdrawn";
      delete c.entries;
    });
    const second = await check(new Date(fresh().getTime() + 60_000));
    const w = (second.json.rows as Json[]).find((r) => r.cve === CVE);
    assert.equal(w?.change, "withdrawn");
    assert.equal(w?.condition, null);
    assert.equal(w?.upgrade_url, null);
    const lines = second.csv.slice(1).split("\r\n").filter((l) => l !== "");
    const head = cells(lines[0]);
    const wr = lines.slice(1).map(cells).find((c) => c[head.indexOf("cve")] === CVE);
    assert.ok(wr);
    assert.equal(wr[head.indexOf("condition")], "");
    assert.equal(wr[head.indexOf("upgrade_url")], "");
  } finally {
    for (const rel of walk(dir).reverse()) Deno.removeSync(`${dir}/${rel.replace(/\/$/, "")}`);
    Deno.removeSync(dir);
  }
});

function walk(dir: string, prefix = ""): string[] {
  const out: string[] = [];
  for (const e of Deno.readDirSync(dir)) {
    const rel = prefix ? `${prefix}/${e.name}` : e.name;
    if (e.isDirectory) out.push(`${rel}/`, ...walk(`${dir}/${e.name}`, rel));
    else out.push(rel);
  }
  return out.sort();
}

// ---------------------------------------------------------------------------------------------
// CSV

const cells = (line: string): string[] => line.slice(1, -1).split('","').map((c) => c.replaceAll('""', '"'));

Deno.test("U4.14 (+) CSV: condition and upgrade_url precede the coverage columns; values match the JSON; blank for null", async () => {
  const f = await file({ cna: V31_NET_NOLOGIN, upgrade: GOOD, lines: [...ROW, "Acme,fw-2,Fortinet,FortiOS,7.6.1,,,"] });
  const lines = f.csv.slice(1).split("\r\n").filter((l) => l !== "");
  const head = cells(lines[0]);
  assert.deepEqual(head.slice(-5), ["ack_note", "condition", "upgrade_url", "coverage_since=2024-01-01", "coverage_plus_kev=true"]);
  assert.deepEqual(head.slice(0, 5), ["schema_version", "generated_at", "data_seq", "data_as_of", "line"]);
  const rows = f.json.rows as Json[];
  assert.ok(rows.length > 0);
  for (const [i, r] of rows.entries()) {
    const c = cells(lines[i + 1]);
    assert.equal(c[head.indexOf("condition")], r.condition ?? "");
    assert.equal(c[head.indexOf("upgrade_url")], r.upgrade_url ?? "");
  }
  const cve = rows.find((r) => r.cve === CVE);
  assert.ok(cve);
  assert.equal(cells(lines[rows.indexOf(cve) + 1])[head.indexOf("condition")], "Per CVSS vector (CNA): network, no login");
  // Input rows keep both cells blank.
  const store = await checkStore();
  const g = await filesOf(store, [...ROW, "Acme,bad-02,Nope,Nothing,1.0.0,,,"]);
  const gl = g.csv.slice(1).split("\r\n").filter((l) => l !== "");
  assert.equal(cells(gl.at(-1) as string)[head.indexOf("upgrade_url")], "");
  assert.equal(cells(gl.at(-1) as string)[head.indexOf("condition")], "");
  assert.equal(cells(gl[0])[head.indexOf("condition")], "condition");
});

// ---------------------------------------------------------------------------------------------
// The schema

Deno.test("U4.14 (+) schema: the file is 1.1 and the 1.1 schema declares condition and upgrade_url on a row", async () => {
  const f = await file({ cna: V31_NET_NOLOGIN, upgrade: GOOD });
  assert.equal(f.json.schema_version, "1.1");
  const rowProps = ((schema as Json).properties.rows.items as Json).properties ?? {};
  const declared = Object.keys(rowProps);
  assert.ok(declared.includes("condition") && declared.includes("upgrade_url"));
  for (const r of f.json.rows as Json[]) {
    for (const k of Object.keys(r)) {
      const all = { ...rowProps, ...((schema as Json).definitions.device?.properties ?? {}) };
      assert.ok(Object.hasOwn(all, k), `row field ${k} is not declared`);
    }
    assert.ok(Object.hasOwn(r, "condition") && Object.hasOwn(r, "upgrade_url"));
  }
});

// ---------------------------------------------------------------------------------------------
// Never an input to priority or verdict

Deno.test("U4.14 (-) upgrade_url never changes a verdict or a priority; an unsafe one changes no other field", async () => {
  const base = { cna: V31_NET_NOLOGIN, lines: [HEADER, "Acme,fw-1,Fortinet,FortiOS,7.2.5,,yes,high", "Acme,fw-2,Fortinet,FortiOS,7.6.1,,,"] };
  const strip = (f: { json: Json }) => (f.json.rows as Json[]).map(({ condition: _c, upgrade_url: _u, ...rest }) => rest);
  const none = await file({ ...base });
  const good = await file({ ...base, upgrade: GOOD });
  const bad = await file({ ...base, upgrade: "javascript:alert(1)" });
  const goodRows = good.json.rows as Json[];
  assert.ok(goodRows.some((r) => r.upgrade_url === GOOD), "the link reached the rows");
  assert.deepEqual(strip(good), strip(none));
  assert.deepEqual(strip(bad), strip(none));
  for (const r of goodRows) for (const k of ["verdict", "priority", "priority_label", "priority_reasons"]) assert.ok(k in r);
  assert.ok((bad.json.rows as Json[]).every((r) => r.upgrade_url === null && typeof r.condition === "string"));
});

// ---------------------------------------------------------------------------------------------
// No misleading wording. The whole P3a corpus is checked in packages/display/test/condition.test.ts;
// here built vectors cover every AV, PR and UI value of 3.1 and 4.0, and 2.0, in both containers.

/** Every AV x PR x UI combination for 3.1 and 4.0, plus 2.0 AV x Au, alternating CNA and ADP. */
function builtVectors(): Array<{ container: string; vector: string }> {
  const out: string[] = [];
  for (const av of ["N", "A", "L", "P"]) {
    for (const pr of ["N", "L", "H"]) {
      for (const ui of ["N", "R"]) out.push(`CVSS:3.1/AV:${av}/AC:L/PR:${pr}/UI:${ui}/S:U/C:H/I:H/A:H`);
      for (const ui of ["N", "P", "A"]) out.push(`CVSS:4.0/AV:${av}/AC:L/AT:N/PR:${pr}/UI:${ui}/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N`);
    }
  }
  for (const av of ["N", "A", "L"]) for (const au of ["N", "S", "M"]) out.push(`AV:${av}/AC:L/Au:${au}/C:C/I:C/A:C`);
  return out.map((vector, i) => ({ container: i % 2 === 0 ? "cna" : "adp", vector }));
}

Deno.test("U4.14 (-) over built vectors of every kind the line never says 'needs login', 'not remotely exploitable' or 'enabled'", async () => {
  const vectors = builtVectors();
  const store = await checkStore();
  await rewriteVendor(store, "fortinet", (f) => {
    const base = f.cves.find((x: Json) => x.id === CVE);
    for (const [i, v] of vectors.entries()) {
      const item = structuredClone(base);
      item.id = `CVE-2099-${10000 + i}`;
      delete item.cvss_cna;
      delete item.cvss_adp;
      item[v.container === "cna" ? "cvss_cna" : "cvss_adp"] = metric(v.vector);
      f.cves.push(item);
    }
  });
  const f = await filesOf(store, ROW);
  const rows = (f.json.rows as Json[]).filter((r) => String(r.cve).startsWith("CVE-2099-"));
  assert.equal(rows.length, vectors.length);
  for (const r of rows) {
    assert.equal(typeof r.condition, "string", r.cve);
    assert.ok(/^(Per CVSS vector \(.+\): .+|CVSS vector not available)$/.test(r.condition), r.condition);
    for (const bad of [/needs login/i, /not remotely exploitable/i, /enabled/i]) assert.ok(!bad.test(r.condition), r.condition);
  }
});
