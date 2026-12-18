// The set A and G inputs as static JSON imports, for the 127.0.0.1-only net step, which may read no file but
// the audit log (test/privacy/README.md). set-a.test.ts checks that this list matches catalog/vendors and that
// the imports equal the files read from disk, so the two cannot drift.
import cisco from "../../../../catalog/vendors/cisco.json" with { type: "json" };
import fortinet from "../../../../catalog/vendors/fortinet.json" with { type: "json" };
import pfsense from "../../../../catalog/vendors/pfsense.json" with { type: "json" };
import qnap from "../../../../catalog/vendors/qnap.json" with { type: "json" };
import sonicwall from "../../../../catalog/vendors/sonicwall.json" with { type: "json" };
import ubiquiti from "../../../../catalog/vendors/ubiquiti.json" with { type: "json" };
import watchguard from "../../../../catalog/vendors/watchguard.json" with { type: "json" };
import labelledSet from "../../../../docs/labels/labelled-set.json" with { type: "json" };
import labelledCves from "../../../matcher/fixtures/labelled-cves.json" with { type: "json" };
import type { CatalogFile, Fixture } from "./inventory-fixtures.ts";
import type { Label } from "./set-a.ts";

/** In file-name order, as catalogFiles() returns them. */
export const STATIC_CATALOG: CatalogFile[] = [cisco, fortinet, pfsense, qnap, sonicwall, ubiquiti, watchguard];
export const STATIC_LABELS: Label[] = labelledSet.labels as Label[];
export const STATIC_FIXTURES: Fixture[] = labelledCves as unknown as Fixture[];
