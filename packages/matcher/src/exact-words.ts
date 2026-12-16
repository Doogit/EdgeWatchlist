// Known exact words (U2.10f, D-21): every letter run in an exact value that one release is written with.
// Derived 2026-12-15 from the hosted export of 2026-12-13 (4,416 CNA entries; 19,355 distinct exact values as
// normalised): the lower-cased letter runs of every exact value read as one release, which leaves out the words
// found only in the 6 values read as no release (fortios, fortiproxy, fortiswitchmanager, to, ld, pfsense, suricata,
// package). No word of PROSE or of the UNREAD_EXACT word clause is in the set. Every exact in the real fixtures
// (fixtures/*.json) that is read as one release uses only these words (test/u2-10f-unread-exacts.test.ts).
// Fail safe: an exact with any other letter run (an English, foreign or glued word, a product name) cannot be
// compared, so its entry gives no clear verdict (unverified). When a new real spelling appears, add its word here
// with a test that names the record. Evaluation only: the normaliser does not read this set.
export const KNOWN_EXACT_WORDS: ReadonlySet<string> = new Set([
  "a", "ae", "agent", "airgap", "alaw", "amq", "ap", "as", "asp", "aws", "b", "bc", "be", "beta", "bs", "bsp", "bw",
  "bx", "by", "bz", "c", "ca", "ccgm", "ce", "cg", "cisco", "cmm", "connector", "cs", "cscvz", "cscwf", "cscwi",
  "cscwj", "cscwk", "cscwm", "cscwn", "cscwp", "cscws", "cscwu", "csp", "cx", "cy", "cz", "d", "da", "dd", "de",
  "denali", "dp", "ds", "dx", "dy", "e", "ea", "eb", "ec", "ee", "eft", "ej", "ek", "es", "esm", "et", "eu", "eula",
  "everest", "ew", "ewa", "ex", "excelissue", "ey", "ez", "f", "fc", "fed", "fileupload", "fips", "fuji", "fx", "fy",
  "fz", "g", "gb", "gc", "gsmu", "h", "hf", "i", "ia", "ic", "im", "images", "imagess", "ipfm", "ira", "irb", "irc",
  "ird", "ire", "irf", "irg", "irh", "issue", "ixa", "ixb", "ixc", "ixd", "ixe", "ixf", "ixg", "ixh", "j", "ja",
  "jaa", "jab", "jal", "jam", "jan", "jao", "jap", "jax", "jaz", "jb", "jbb", "jc", "jca", "jd", "jda", "jdc", "jdd",
  "jde", "je", "jea", "jeb", "jec", "jed", "jee", "jf", "jg", "jh", "jha", "jhc", "ji", "jj", "jk", "jl", "jma",
  "jmb", "jmc", "jn", "jnb", "jnc", "jnd", "jnp", "jpb", "jpc", "jpd", "jpi", "jpj", "jpk", "jpl", "jpm", "jpn",
  "jpo", "jpp", "jpq", "jpr", "jps", "jpt", "jpu", "jul", "jun", "jx", "jy", "k", "ks", "l", "la", "launchpad", "li",
  "m", "may", "mb", "mc", "md", "mda", "mdb", "mdnac", "me", "monthly", "mpp", "mppsr", "mr", "mra", "mrb",
  "msoauth", "msr", "mv", "mx", "n", "nuancemix", "o", "on", "oos", "p", "party", "patch", "permalink", "psirtaug",
  "q", "r", "rd", "revup", "rh", "ri", "ritz", "rollback", "roomos", "rtpfallback", "s", "sb", "sbc", "sca", "scb",
  "scc", "scd", "sce", "scf", "scg", "sch", "sci", "scj", "se", "sea", "seb", "sec", "security", "securitypatch",
  "sed", "see", "sef", "seg", "sg", "sga", "smu", "sn", "so", "sp", "sq", "sqd", "sr", "sra", "srb", "src", "srd",
  "sre", "ssl", "ste", "stepupg", "streaming", "su", "sv", "sva", "svb", "svc", "svd", "sve", "svf", "svg", "svj",
  "sw", "sx", "sxa", "sxb", "sxd", "sxe", "sxf", "sxh", "sxi", "sxj", "sy", "sz", "t", "tm", "tms", "tpc",
  "transcribe", "ts", "tsagent", "u", "ua", "uccx", "uj", "update", "upg", "uv", "v", "va", "w", "wo", "x", "xa",
  "xb", "xbs", "xc", "xd", "xe", "xf", "xg", "xh", "xi", "xj", "xk", "xl", "xm", "xn", "xo", "xp", "xq", "xr", "xs",
  "xt", "xu", "xv", "xw", "xx", "xy", "xz", "y", "ya", "yc", "yd", "ye", "yf", "yg", "yh", "yi", "yj", "yk", "yl",
  "ym", "yn", "yo", "yp", "yq", "yr", "ys", "yt", "yu", "yv", "yw", "yx", "yy", "yz", "z", "za", "zb", "zc", "zd",
  "ze", "zf", "zg", "zh", "zj", "zl", "zp", "zu", "zx", "zy", "zya",
]);

/** An exact value with a letter run (compared case-insensitively) that is not a known exact word. */
export const hasUnknownWord = (value: string): boolean => (value.match(/[A-Za-z]+/g) ?? []).some((w) => !KNOWN_EXACT_WORDS.has(w.toLowerCase()));

// Words that stand alone (a letter run between spaces or the value's ends) in an exact read as one release.
// Derived 2026-12-15 from the same hosted export: 26 words, every one from a Cisco entry ("3.3 Patch 2",
// "12.5(1) SU ET", "3.1.5-VA on AWS"); no other vendor writes a word alone. A word standing alone anywhere else
// is a connector ("7.0 e 8.0", "da 7.0.6"), so the exact cannot be compared (fail safe). The Cisco profile carries
// this set; every other profile allows no word alone. Known limit: a Cisco exact joining two runs with one of these
// words ("7.0 et 8.0") is still compared by equality.
export const CISCO_SPACED_WORDS: ReadonlySet<string> = new Set([
  "agent", "aws", "ccgm", "cg", "cisco", "connector", "et", "images", "jan", "launchpad", "li", "me", "mpp", "mr", "mv",
  "mx", "on", "party", "patch", "roomos", "security", "stepupg", "su", "uccx", "update", "va",
]);

// The Cisco spaced words that may come first: product names only ("RoomOS 10.11.2.2", "MX 18.211.2", "Agent 5.0").
// Derived from the same hosted export; no other spaced word comes first there, and no other vendor's word does.
// Any other word first names the release after it in prose ("on 7.0.6", "update 7.0.6"), so the exact is unread.
// A profile with lead words may also glue a word to the first run (Cisco "Fuji-16.9.5", "RI.2021.02").
export const CISCO_LEAD_WORDS: ReadonlySet<string> = new Set([
  "agent", "cg", "cisco", "connector", "mr", "mv", "mx", "roomos", "uccx", "va",
]);

// QNAP: no hosted exact writes a word alone, but a pre-release "5.2.0.2737 beta" is one release (U2.10e adversary r11).
export const QNAP_SPACED_WORDS: ReadonlySet<string> = new Set(["beta"]);

// WatchGuard: "12.5.9 Update 2" is one release (adversary r4 N4). No hosted exact writes it so far.
export const WATCHGUARD_SPACED_WORDS: ReadonlySet<string> = new Set(["update"]);

const NONE: ReadonlySet<string> = new Set();

/**
 * An exact value with a letter run standing alone that is not in `spaced`, or a first token of letters that is not in
 * `lead` (no word may stand alone without a set, and none may come first without lead words).
 */
export const hasUnknownSpacedWord = (value: string, spaced: ReadonlySet<string> = NONE, lead: ReadonlySet<string> = NONE): boolean =>
  value
    .trim()
    .split(/\s+/)
    .some((t, i) => /^[A-Za-z]+$/.test(t) && !(i === 0 ? lead : spaced).has(t.toLowerCase()));

/** A word glued to the first run with punctuation ("da-7.0.6", "da.7.0.6"), unread for a profile without lead words. */
export const hasGluedLeadWord = (value: string, lead?: ReadonlySet<string>): boolean => lead === undefined && /^[A-Za-z]+[-_.+]\d/.test(value.trim());
