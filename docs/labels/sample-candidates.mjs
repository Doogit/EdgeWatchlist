// Seeded candidate sampler for U2.13a. Plain Node 22, node:* imports only.
// Usage: node sample-candidates.mjs <cves-dir> <output.json> [release] [asset]
// Reads catalog/vendors/*.json and CVE Program (cvelistV5) records. Never reads the matcher.
import { readdirSync, readFileSync, writeFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const SEED = 20261204;
const WINDOW_START = "2024-01-01";
const PER_VENDOR = 15;
const MIN_PRODUCT_LEN = 3;

const [cvesDir, outPath, release = "", asset = ""] = process.argv.slice(2);
if (!cvesDir || !outPath) {
	console.error("usage: node sample-candidates.mjs <cves-dir> <output.json> [release] [asset]");
	process.exit(2);
}

const here = dirname(fileURLToPath(import.meta.url));
const catalogDir = resolve(here, "../../catalog/vendors");

const norm = (s) => String(s ?? "").trim().toLowerCase();

// Catalog: vendor id = slug. Vendor strings = name, vendor_strings, alias vendors.
const vendors = [];
for (const f of readdirSync(catalogDir).filter((n) => n.endsWith(".json"))) {
	const j = JSON.parse(readFileSync(join(catalogDir, f), "utf8"));
	const vs = new Set([j.vendor.name, ...(j.vendor.vendor_strings ?? [])].map(norm));
	const ps = new Set();
	for (const p of j.products) {
		ps.add(norm(p.name));
		for (const a of p.aliases ?? []) {
			vs.add(norm(a.vendor));
			ps.add(norm(a.product));
		}
	}
	vs.delete("");
	ps.delete("");
	vendors.push({
		id: j.vendor.slug,
		vendors: vs,
		products: [...ps].filter((p) => p.length >= MIN_PRODUCT_LEN),
	});
}
vendors.sort((a, b) => (a.id < b.id ? -1 : a.id > b.id ? 1 : 0));

function productMatches(v, product) {
	const p = norm(product);
	if (p.length < MIN_PRODUCT_LEN) return false;
	return v.products.some((c) => p.includes(c) || c.includes(p));
}

function* walk(dir) {
	for (const e of readdirSync(dir, { withFileTypes: true }).sort((a, b) =>
		a.name < b.name ? -1 : 1,
	)) {
		const full = join(dir, e.name);
		if (e.isDirectory()) yield* walk(full);
		else if (/^CVE-\d{4}-\d+\.json$/.test(e.name)) yield full;
	}
}

const pools = Object.fromEntries(vendors.map((v) => [v.id, new Set()]));
for (const file of walk(cvesDir)) {
	let rec;
	try {
		rec = JSON.parse(readFileSync(file, "utf8"));
	} catch {
		continue;
	}
	const m = rec?.cveMetadata;
	if (m?.state !== "PUBLISHED") continue;
	if (!m.datePublished || m.datePublished.slice(0, 10) < WINDOW_START) continue;
	const affected = rec?.containers?.cna?.affected;
	if (!Array.isArray(affected)) continue;
	for (const a of affected) {
		if (!a || typeof a !== "object") continue;
		const vn = norm(a.vendor);
		for (const v of vendors) {
			if (v.vendors.has(vn) && productMatches(v, a.product)) pools[v.id].add(m.cveId);
		}
	}
}

function mulberry32(seed) {
	let a = seed >>> 0;
	return () => {
		a = (a + 0x6d2b79f5) >>> 0;
		let t = a;
		t = Math.imul(t ^ (t >>> 15), t | 1);
		t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
		return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
	};
}

const rand = mulberry32(SEED);
const perVendor = {};
for (const v of vendors) {
	const ids = [...pools[v.id]].sort();
	for (let i = ids.length - 1; i > 0; i--) {
		const j = Math.floor(rand() * (i + 1));
		[ids[i], ids[j]] = [ids[j], ids[i]];
	}
	perVendor[v.id] = { pool_size: ids.length, candidates: ids.slice(0, PER_VENDOR) };
}

const out = {
	seed: SEED,
	source: { repo: "CVEProject/cvelistV5", release, asset },
	window_start: WINDOW_START,
	rule: "state PUBLISHED, datePublished >= window_start, and a cna.affected[] entry whose vendor equals a catalog vendor name/vendor_string/alias vendor and whose product is a case-insensitive substring match (either way, length >= 3) of a catalog product name or alias product",
	per_vendor: perVendor,
};
writeFileSync(outPath, `${JSON.stringify(out, null, "\t")}\n`);
