import json, sys, re, glob, collections

VENDORS = {
 "Fortinet": r"\bfortinet\b", "Cisco": r"\bcisco\b", "Palo Alto": r"\bpalo alto\b",
 "SonicWall": r"\bsonicwall\b", "Ivanti": r"\bivanti\b", "Citrix/NetScaler": r"\b(citrix|netscaler)\b",
 "Juniper": r"\bjuniper\b", "Zyxel": r"\bzyxel\b", "QNAP": r"\bqnap\b", "Synology": r"\bsynology\b",
 "Ubiquiti": r"\b(ubiquiti|unifi)\b", "MikroTik": r"\bmikrotik\b", "WatchGuard": r"\bwatchguard\b",
 "Sophos": r"\bsophos\b", "VMware/Broadcom": r"\b(vmware|broadcom)\b", "F5": r"\bf5\b",
 "Check Point": r"\bcheck ?point\b", "HPE/Aruba": r"\b(aruba|hewlett packard enterprise|hpe)\b",
 "D-Link": r"\bd-?link\b", "TP-Link": r"\btp-?link\b", "Netgear": r"\bnetgear\b", "DrayTek": r"\bdraytek\b",
 "Barracuda": r"\bbarracuda\b", "Tenda": r"\btenda\b", "TOTOLINK": r"\btotolink\b", "ASUS": r"\basus(tek)?\b",
 "Linksys": r"\blinksys\b", "Arista": r"\barista\b", "Extreme": r"\bextreme networks\b",
 "Ruckus": r"\bruckus\b", "Teltonika": r"\bteltonika\b", "Moxa": r"\bmoxa\b", "Western Digital": r"\bwestern digital\b",
 "Grandstream": r"\bgrandstream\b", "Hikvision": r"\bhikvision\b", "Dahua": r"\bdahua\b",
 "pfSense/OPNsense": r"\b(pfsense|netgate|opnsense)\b", "Proxmox": r"\bproxmox\b", "Supermicro": r"\bsupermicro\b",
}
PAT = {k: re.compile(v, re.I) for k, v in VENDORS.items()}
NA = {"", "n/a", "na", "unspecified", "unknown", "-", "*", "none", "all", "not applicable"}
FREE = re.compile(r"(\s|<|>|=|prior|before|all|through|earlier|and |up to|later|unspecified|unknown|n/a)", re.I)
VER = re.compile(r"^v?\d+([._\-]\w+|\(\w+\)\w*)*$", re.I)

def classify_versions(entries):
    """return (kinds set, n_items) for affected-status items across entries"""
    kinds = collections.Counter()
    for e in entries:
        vs = e.get("versions") or []
        for v in vs:
            if v.get("status", "affected") != "affected":
                continue
            ver = str(v.get("version", "")).strip()
            hi = v.get("lessThan") or v.get("lessThanOrEqual")
            hi = str(hi).strip() if hi is not None else None
            if hi is not None:
                if hi.lower() in NA:
                    kinds["unbounded"] += 1
                elif VER.match(hi) and (VER.match(ver) or ver.lower() in NA or ver == "0"):
                    kinds["range"] += 1
                else:
                    kinds["free"] += 1
            else:
                if ver.lower() in NA or ver == "0":
                    kinds["unbounded"] += 1
                elif VER.match(ver):
                    kinds["exact"] += 1
                elif FREE.search(ver):
                    kinds["free"] += 1
                else:
                    kinds["free"] += 1
    return kinds

def cve_class(kinds):
    clean = kinds["range"] + kinds["exact"]
    if clean and not kinds["free"]:
        return "clean"
    if clean and kinds["free"]:
        return "mixed"
    if kinds["free"]:
        return "freetext"
    if kinds["unbounded"]:
        return "allversions"
    return "noversion"

rows = collections.defaultdict(lambda: collections.Counter())
tot = collections.Counter()
seen = set()
examples = collections.defaultdict(list)
vtypes = collections.Counter()
for cohort in sys.argv[2:]:
    for f in sorted(glob.glob(f"{sys.argv[1]}/{cohort}_*.json")):
        for item in json.load(open(f))["vulnerabilities"]:
            c = item["cve"]
            if c["id"] in seen or c.get("vulnStatus") == "Rejected":
                continue
            seen.add(c["id"])
            entries = [e for a in c.get("affected", []) for e in a.get("affectedData", [])]
            vend_text = " | ".join(str(e.get("vendor", "")) for e in entries)
            desc = " ".join(d["value"] for d in c.get("descriptions", []) if d.get("lang") == "en")
            hit = [k for k, p in PAT.items() if p.search(vend_text)]
            via = "vendorfield"
            if not hit and not entries:
                hit = [k for k, p in PAT.items() if p.search(desc[:300])]
                via = "desc"
            if not hit:
                continue
            ents = [e for e in entries if any(PAT[k].search(str(e.get("vendor", ""))) for k in hit)] or entries
            has_nvd = bool(c.get("configurations"))
            named = any(str(e.get("vendor", "")).strip().lower() not in NA and str(e.get("product", "")).strip().lower() not in NA for e in ents)
            kinds = classify_versions(ents)
            cls = cve_class(kinds) if named else "nostructured"
            cna_cpe = any(e.get("cpes") for e in ents)
            kev = "cisaExploitAdd" in c
            for e in ents:
                for v in e.get("versions") or []:
                    vtypes[v.get("versionType", "(absent)")] += 1
            for k in hit[:1]:
                r = rows[k]
                r["n"] += 1; r["nvd"] += has_nvd; r[cls] += 1; r["cnacpe"] += cna_cpe; r["kev"] += kev
                r["nonvd"] += (not has_nvd)
                if not has_nvd:
                    r["nonvd_" + cls] += 1
                if cls in ("freetext", "mixed", "nostructured", "noversion") and len(examples[cls]) < 6:
                    ex = [(e.get("product"), [(v.get("version"), v.get("lessThan") or v.get("lessThanOrEqual")) for v in (e.get("versions") or [])][:3]) for e in ents][:2]
                    examples[cls].append((c["id"], k, ex))
            tot["n"] += 1; tot["nvd"] += has_nvd; tot[cls] += 1; tot["cnacpe"] += cna_cpe; tot["kev"] += kev
            tot["via_" + via] += 1
            if not has_nvd:
                tot["nonvd"] += 1; tot["nonvd_" + cls] += 1
            if kev:
                tot["kev_" + cls] += 1; tot["kev_nvd"] += has_nvd

def pct(a, b): return f"{100*a/b:5.1f}%" if b else "   - "
cols = ["clean", "mixed", "freetext", "allversions", "noversion", "nostructured"]
print(f"{'vendor':18} {'n':>5} {'NVDcpe':>7} " + " ".join(f"{c[:9]:>9}" for c in cols) + f" {'CNAcpe':>7} {'KEV':>4}")
for k, r in sorted(rows.items(), key=lambda x: -x[1]["n"]):
    print(f"{k:18} {r['n']:5d} {pct(r['nvd'], r['n']):>7} " + " ".join(f"{pct(r[c], r['n']):>9}" for c in cols) + f" {pct(r['cnacpe'], r['n']):>7} {r['kev']:4d}")
print(f"{'TOTAL':18} {tot['n']:5d} {pct(tot['nvd'], tot['n']):>7} " + " ".join(f"{pct(tot[c], tot['n']):>9}" for c in cols) + f" {pct(tot['cnacpe'], tot['n']):>7} {tot['kev']:4d}")
print("\nmatched via:", tot["via_vendorfield"], "vendor field;", tot["via_desc"], "description only")
print("\nAmong appliance-vendor CVEs with NO NVD CPE: n =", tot["nonvd"])
for c in cols:
    print(f"  {c:13} {tot['nonvd_'+c]:5d} {pct(tot['nonvd_'+c], tot['nonvd'])}")
print("\nKEV-listed in set:", tot["kev"], "with NVD CPE:", tot["kev_nvd"], {c: tot['kev_'+c] for c in cols})
print("\nversionType distribution:", vtypes.most_common(12))
for cls, ex in examples.items():
    print("\n==", cls)
    for e in ex: print("  ", e)
