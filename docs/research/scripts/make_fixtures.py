"""One-off: turn saved NVD API 2.0 result pages into offline fixtures and a catalog seed.

    python3 -I make_fixtures.py <nvd_pages_dir> <fixtures_out.json> <catalog_out_dir>

Pages are files named <cohort>_<startIndex>.json holding the raw API response for one
month (services.nvd.nist.gov/rest/json/cves/2.0?pubStartDate=..&pubEndDate=..).
Only records naming a pilot vendor are kept, and only the fields the matcher needs.
"""
import collections, glob, json, os, re, sys

PILOT = {
    "fortinet": ("Fortinet", r"\bfortinet\b"),
    "sonicwall": ("SonicWall", r"\bsonicwall\b"),
    "cisco": ("Cisco", r"\bcisco\b"),
    "ubiquiti": ("Ubiquiti", r"\b(ubiquiti|unifi)\b"),
    "watchguard": ("WatchGuard", r"\bwatchguard\b"),
    "qnap": ("QNAP", r"\bqnap\b"),
    "pfsense": ("Netgate (pfSense)", r"\b(netgate|pfsense|rubicon)\b"),
}
PAT = {k: re.compile(v[1], re.I) for k, v in PILOT.items()}
slug = lambda s: re.sub(r"[^a-z0-9]+", "-", s.lower()).strip("-")

pages_dir, fixtures_out, catalog_dir = sys.argv[1:4]
fixtures, seen = [], set()
cat = {k: {"vendor_strings": collections.Counter(), "cna": collections.Counter(), "products": {}} for k in PILOT}

for path in sorted(glob.glob(os.path.join(pages_dir, "*.json"))):
    cohort = os.path.basename(path).split("_")[0]
    for item in json.load(open(path))["vulnerabilities"]:
        c = item["cve"]
        if c["id"] in seen or c.get("vulnStatus") == "Rejected":
            continue
        seen.add(c["id"])
        kept = []
        for a in c.get("affected", []):
            for e in a.get("affectedData", []):
                hit = next((k for k, p in PAT.items() if p.search(str(e.get("vendor", "")))), None)
                if not hit:
                    continue
                cpe_products = sorted({":".join(x.split(":")[3:5]) for x in e.get("cpes", []) if x.count(":") > 5})
                entry = {k: e[k] for k in ("vendor", "product", "defaultStatus", "platforms", "versions") if k in e}
                if cpe_products:
                    entry["cpeProducts"] = cpe_products
                kept.append(entry)
                v = cat[hit]
                v["vendor_strings"][e.get("vendor")] += 1
                v["cna"][a.get("source") or c.get("sourceIdentifier")] += 1
                p = v["products"].setdefault(str(e.get("product", "")).strip(), {"cves": set(), "cpe": set(), "versions": [], "platforms": set()})
                p["cves"].add(c["id"]); p["cpe"].update(cpe_products); p["platforms"].update(e.get("platforms") or [])
                for ver in (e.get("versions") or [])[:2]:
                    s = ver.get("lessThan") or ver.get("lessThanOrEqual") or ver.get("version")
                    if s and s not in p["versions"] and len(p["versions"]) < 3:
                        p["versions"].append(s)
        if not kept:
            continue
        fixtures.append({
            "id": c["id"], "cohort": cohort, "published": c["published"], "lastModified": c["lastModified"],
            "filedBy": c.get("sourceIdentifier"), "hasNvdCpe": bool(c.get("configurations")), "kev": "cisaExploitAdd" in c,
            "description": next((d["value"] for d in c.get("descriptions", []) if d.get("lang") == "en"), "")[:600],
            "refs": [r["url"] for r in c.get("references", [])][:6], "affected": kept,
        })

json.dump(fixtures, open(fixtures_out, "w"), separators=(",", ":"))
for k, v in cat.items():
    products = [{
        "slug": slug(name), "name": name, "kind": None, "reviewed": False,
        "aliases": [{"source": "cna", "vendor": vs, "product": name} for vs in v["vendor_strings"]],
        "cpe": sorted(p["cpe"]), "platforms": sorted(p["platforms"]),
        "observed": {"cves": len(p["cves"]), "version_examples": p["versions"]},
    } for name, p in sorted(v["products"].items(), key=lambda x: -len(x[1]["cves"]))]
    json.dump({
        "vendor": {"slug": k, "name": PILOT[k][0], "profile": k, "status": "pilot",
                   "vendor_strings": sorted(v["vendor_strings"]), "filed_by": [s for s, _ in v["cna"].most_common()]},
        "products": products,
    }, open(os.path.join(catalog_dir, k + ".json"), "w"), indent=1)
    print(f"{k:11} {len(products):3d} products")
print(len(fixtures), "CVEs ->", fixtures_out, f"({os.path.getsize(fixtures_out)/1e6:.2f} MB)")
