// Measure the size of the per-CVE texts file (U6.11 fields) over a cvelistV5 checkout.
// Usage: node measure-texts-size.mjs <cves-dir> <catalog-vendors-dir> [sample-out.json]
// <cves-dir> is the `cves/` directory of cvelistV5 (contains <year>/<nnxxx>/CVE-*.json).
// Deterministic: records are sorted by CVE ID. No dependencies. Records are untrusted data: parsed only.
import { readdirSync, readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { gzipSync } from "node:zlib";

const [cvesDir, catalogDir, sampleOut] = process.argv.slice(2);
if (!cvesDir || !catalogDir) {
	console.error("usage: node measure-texts-size.mjs <cves-dir> <catalog-vendors-dir> [sample-out.json]");
	process.exit(2);
}
const SINCE = "2024-01-01";

// vendor string (lowercase) -> catalog slug
const vendorByString = new Map();
for (const f of readdirSync(catalogDir).filter((n) => n.endsWith(".json")).sort()) {
	const { vendor } = JSON.parse(readFileSync(join(catalogDir, f), "utf8"));
	for (const s of vendor.vendor_strings) vendorByString.set(s.toLowerCase(), vendor.slug);
}

// Plain strings from a CNA list of {lang, value, ...}. English entries only (lang "en" or "en-*").
// Entries with no lang are kept (CVE schema defaults lang to en). Non-English-only lists give [].
const isEn = (e) => typeof e?.value === "string" && (!e.lang || /^en([-_]|$)/i.test(e.lang));
const strings = (list) => (Array.isArray(list) ? list.filter(isEn).map((e) => e.value) : []);

const files = [];
// A CVE ID year can differ from its publish year (e.g. CVE-2023-* published in 2024), so every year directory is scanned.
for (const year of readdirSync(cvesDir).sort()) {
	if (!/^\d{4}$/.test(year)) continue;
	for (const bucket of readdirSync(join(cvesDir, year))) {
		for (const f of readdirSync(join(cvesDir, year, bucket))) {
			if (f.startsWith("CVE-") && f.endsWith(".json")) files.push(join(cvesDir, year, bucket, f));
		}
	}
}

const perVendor = {};
const entries = []; // [id, entry]
let scanned = 0;
for (const file of files) {
	scanned++;
	let rec;
	try {
		rec = JSON.parse(readFileSync(file, "utf8"));
	} catch {
		continue;
	}
	const meta = rec.cveMetadata;
	if (!meta || meta.state !== "PUBLISHED") continue;
	if (typeof meta.datePublished !== "string" || meta.datePublished.slice(0, 10) < SINCE) continue;
	const cna = rec.containers?.cna;
	if (!cna) continue;
	const slugs = new Set();
	for (const a of Array.isArray(cna.affected) ? cna.affected : []) {
		const s = vendorByString.get(String(a?.vendor ?? "").toLowerCase());
		if (s) slugs.add(s);
	}
	if (slugs.size === 0) continue;
	for (const s of slugs) perVendor[s] = (perVendor[s] ?? 0) + 1;
	entries.push([
		meta.cveId,
		{
			description: strings(cna.descriptions).join("\n\n"),
			solutions: strings(cna.solutions),
			workarounds: strings(cna.workarounds),
			configurations: strings(cna.configurations),
		},
	]);
}
entries.sort((a, b) => (a[0] < b[0] ? -1 : a[0] > b[0] ? 1 : 0));

const texts = {};
for (const [id, e] of entries) texts[id] = e;
const json = JSON.stringify({ schema_version: "1.0", texts });
const raw = Buffer.byteLength(json);
const gz6 = gzipSync(json).length; // node default level (6)
const gz9 = gzipSync(json, { level: 9 }).length;

const withField = (k) => entries.filter(([, e]) => (Array.isArray(e[k]) ? e[k].length > 0 : e[k] !== "")).length;
const perRecord = entries.map(([id, e]) => ({ id, bytes: Buffer.byteLength(JSON.stringify(e)) }));
const sizes = perRecord.map((r) => r.bytes).sort((a, b) => a - b);

console.log(
	JSON.stringify(
		{
			files_scanned: scanned,
			total_records: entries.length,
			per_vendor_records: Object.fromEntries(Object.entries(perVendor).sort()),
			with_description: withField("description"),
			with_solutions: withField("solutions"),
			with_workarounds: withField("workarounds"),
			with_configurations: withField("configurations"),
			raw_bytes: raw,
			gzip_default_bytes: gz6,
			gzip_level9_bytes: gz9,
			per_record_bytes: {
				mean: Math.round(sizes.reduce((a, b) => a + b, 0) / (sizes.length || 1)),
				median: sizes[Math.floor(sizes.length / 2)] ?? 0,
				p95: sizes[Math.floor(sizes.length * 0.95)] ?? 0,
				max: sizes[sizes.length - 1] ?? 0,
			},
		},
		null,
		2,
	),
);

if (sampleOut && perRecord.length >= 5) {
	// five IDs spread evenly across the sorted list; bytes = JSON.stringify of the record's value object
	const pick = [0, 1, 2, 3, 4].map((i) => perRecord[Math.floor(((i + 0.5) * perRecord.length) / 5)]);
	writeFileSync(sampleOut, `${JSON.stringify({ note: "bytes = Buffer.byteLength(JSON.stringify(entry)) for the entry {description,solutions,workarounds,configurations}", samples: pick }, null, 2)}\n`);
}
