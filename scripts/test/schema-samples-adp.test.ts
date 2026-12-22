// Expected behaviour: the sample generator picks a vendor file's ADP notes the way the publisher does
// (supabase/functions/worker/publish.ts). Ingest stores ADP entries with vendor_id null (notes only, never matched),
// so an ADP entry belongs to the vendor's file when its vendor string, trimmed and without case, is one this
// record's CNA entries for that vendor use. Matching on vendor_id would give every sample an empty adp_notes list.
import assert from "node:assert/strict";
import { test } from "node:test";
import type { EntryRow } from "../../supabase/functions/ingest-cves/parse.ts";
import { adpNotesFor } from "../schema-samples.ts";

const entry = (container: string, vendor_raw: string, vendor_id: number | null, product_raw = "FortiOS"): EntryRow => ({
  container,
  vendor_raw,
  product_raw,
  vendor_id,
  product_id: vendor_id === null ? null : 1,
  default_status: "unaffected",
  platforms: [],
  rules: [],
  has_unparsed: false,
  exact_only: false,
  normalizer_version: "6",
  entry_sha256: "0".repeat(64),
});

test("an ADP entry (vendor_id null) whose vendor string a CNA entry of this vendor uses is a note", () => {
  const notes = adpNotesFor([entry("cna", "Fortinet", 1), entry("CISA-ADP", "Fortinet", null)], 1);
  assert.deepEqual(notes, [{ container: "CISA-ADP", vendor_raw: "Fortinet", product_raw: "FortiOS", default_status: "unaffected", rules: [] }]);
});

test("the vendor string compares trimmed and without case, on both sides, from any ADP container", () => {
  const notes = adpNotesFor([entry("cna", " FORTINET  ", 1), entry("CISA-ADP", "  fortinet ", null), entry("other-adp", "Fortinet", null)], 1);
  assert.deepEqual(
    notes.map((n) => n.container),
    ["CISA-ADP", "other-adp"],
  );
});

test("in a multi-vendor record only this vendor's ADP entries are notes; CNA entries never are", () => {
  const entries = [
    entry("cna", "Fortinet", 1),
    entry("cna", "SonicWall", 2, "SonicOS"),
    entry("CISA-ADP", "SonicWall", null, "SonicOS"),
    entry("CISA-ADP", "Fortinet", null, "FortiProxy"),
  ];
  assert.deepEqual(
    adpNotesFor(entries, 1).map((n) => `${n.container}/${n.vendor_raw}/${n.product_raw}`),
    ["CISA-ADP/Fortinet/FortiProxy"],
  );
  assert.deepEqual(
    adpNotesFor(entries, 2).map((n) => `${n.container}/${n.vendor_raw}/${n.product_raw}`),
    ["CISA-ADP/SonicWall/SonicOS"],
  );
  // With no CNA entry of this vendor, no ADP entry belongs to its file.
  assert.deepEqual(adpNotesFor([entry("CISA-ADP", "Fortinet", null)], 1), []);
});

// Item 15: an override-only entry (vendor_raw "", one u2-16:override rule) names no CNA vendor string, so an ADP
// entry with no vendor is not this vendor's note through it. A real CNA entry of the vendor still credits its own.
test("an override-only entry credits no ADP entry with vendor_raw \"\" as a note; the real CNA entry's string still does", () => {
  const only: EntryRow = { ...entry("cna", "", 1, ""), default_status: "unknown", rules: [{ kind: "unparsed", status: "unknown", parser: "u2-16:override", raw: {} }] };
  assert.deepEqual(adpNotesFor([only, entry("CISA-ADP", "", null, "Some product")], 1), []);
  assert.deepEqual(
    adpNotesFor([entry("cna", "Fortinet", 1), only, entry("CISA-ADP", "", null, "Some product"), entry("CISA-ADP", "Fortinet", null)], 1).map((n) => n.vendor_raw),
    ["Fortinet"],
  );
  // A real CNA entry that carries the override rule after its own rule is not override-only: it still credits its note.
  const overridden: EntryRow = { ...entry("cna", "Fortinet", 1), rules: [{ kind: "unspecified", status: "affected", parser: "generic", raw: {} }, ...only.rules] };
  assert.deepEqual(
    adpNotesFor([overridden, entry("CISA-ADP", "Fortinet", null)], 1).map((n) => n.vendor_raw),
    ["Fortinet"],
  );
});
