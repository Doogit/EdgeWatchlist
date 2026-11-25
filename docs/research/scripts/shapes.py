import json, sys, re, glob, collections
V = {"Fortinet": r"\bfortinet\b", "SonicWall": r"\bsonicwall\b", "Cisco": r"\bcisco\b", "Ubiquiti": r"\b(ubiquiti|unifi)\b",
     "WatchGuard": r"\bwatchguard\b", "QNAP": r"\bqnap\b", "pfSense": r"\b(pfsense|netgate|rubicon)\b"}
P = {k: re.compile(v, re.I) for k, v in V.items()}
def shape(s):
    if s is None: return None
    return re.sub(r"[a-z]+", "a", re.sub(r"[A-Z]+", "A", re.sub(r"\d+", "9", str(s))))
vendnames = collections.defaultdict(collections.Counter); prods = collections.defaultdict(collections.Counter)
combos = collections.defaultdict(collections.Counter); ex = {}; ncve = collections.Counter(); seen = set(); defst = collections.defaultdict(collections.Counter)
for f in sorted(glob.glob(sys.argv[1] + "/*.json")):
    if "/jul_" in f: continue
    for item in json.load(open(f))["vulnerabilities"]:
        c = item["cve"]
        if c["id"] in seen or c.get("vulnStatus") == "Rejected": continue
        seen.add(c["id"]); hitv = set()
        for a in c.get("affected", []):
            for e in a.get("affectedData", []):
                for k, p in P.items():
                    if p.search(str(e.get("vendor", ""))):
                        hitv.add(k); vendnames[k][e.get("vendor")] += 1; prods[k][e.get("product")] += 1
                        defst[k][e.get("defaultStatus")] += 1
                        for v in e.get("versions") or []:
                            key = (shape(v.get("version")), "lt:" + str(shape(v.get("lessThan"))) if "lessThan" in v else ("le:" + str(shape(v.get("lessThanOrEqual"))) if "lessThanOrEqual" in v else "-"), v.get("status"), v.get("versionType"), "chg" if v.get("changes") else "")
                            combos[k][key] += 1
                            ex.setdefault((k, key), (c["id"], e.get("product"), v.get("version"), v.get("lessThan") or v.get("lessThanOrEqual")))
        for k in hitv: ncve[k] += 1
for k in V:
    print(f"\n===== {k}: {ncve[k]} CVEs; vendor strings {dict(vendnames[k])}; defaultStatus {dict(defst[k])}")
    print("  products:", prods[k].most_common(40))
    for key, n in combos[k].most_common(22):
        print(f"   {n:5d} {key}  e.g. {ex[(k, key)]}")
