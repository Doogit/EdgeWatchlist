// U7.3d (G7): count the places in built JavaScript that can start a navigation or set a URL. CSP stops fetches to
// other hosts but not a top-level navigation, so a bundled dependency could carry inventory out in a URL (rule 3).
// The build fails when the counts differ from ALLOWED (nav-sinks-cli.ts). This is a tripwire for added or changed
// sinks, not a proof: an obfuscated sink can evade a text scan. See the "Dependencies" section of the web README.
const SINKS: Record<string, RegExp> = {
  "location-write": /\blocation\s*(?:\.\s*(?:href|search|hash|pathname|host|hostname|protocol|port)\s*)?=(?!=)/g,
  "location-call": /\blocation\s*\.\s*(?:assign|replace)\s*\(/g,
  "open-call": /\bopen\s*\(/g,
  "href-write": /\.\s*href\s*=(?!=)/g,
  "src-write": /\.\s*(?:src|action|formAction)\s*=(?!=)/g,
  "attr-url": /setAttribute\s*\(\s*["'`](?:href|src|action|formaction|http-equiv)["'`]/gi,
  click: /\.\s*click\s*\(\s*\)/g,
  submit: /\.\s*(?:requestSubmit|submit)\s*\(/g,
  history: /\b(?:pushState|replaceState)\s*\(/g,
  "navigation-api": /\bnavigation\s*\.\s*navigate\s*\(/g,
  "meta-refresh": /http-?equiv|["'`]refresh["'`]/gi,
  computed: /\[\s*["'`](?:location|open|href|src|action|assign|replace|navigate|pushState|replaceState)["'`]\s*\]/g,
};

// Reviewed counts for the current bundle (React DOM 18.3.1, React Router 7.18.7 and the app; reviewed 2026-12-21).
// Change only as the README's "Dependencies" section says.
export const ALLOWED: Record<string, number> = {
  history: 3, // React Router's browser history: pushState and replaceState, same-origin only by the browser's rule.
  "location-call": 1, // React Router: location.assign of the same route URL when pushState throws.
  "location-write": 1, // React Router Link: full-page load for reloadDocument or an external link the app renders.
  "meta-refresh": 4, // React DOM's httpEquiv attribute name table (2); React Router's server-render redirect (2).
  "src-write": 1, // React DOM: commits an <img> src prop the app renders.
  "href-write": 1, // The app's device-list download: an <a> with a same-origin blob: URL (check-page.tsx).
  click: 1, // The same download link.
};

/** Each sink kind found in text, with about 60 characters around each hit. Kinds with no hit are left out. */
export function countSinks(text: string): Record<string, string[]> {
  const out: Record<string, string[]> = {};
  for (const [kind, re] of Object.entries(SINKS)) {
    for (const m of text.matchAll(re)) {
      if (kind === "href-write" && /location\s*$/.test(text.slice(Math.max(0, m.index - 12), m.index))) continue;
      const at = m.index;
      out[kind] = out[kind] ?? [];
      out[kind].push(text.slice(Math.max(0, at - 30), at + m[0].length + 30).replace(/\s+/g, " "));
    }
  }
  return out;
}

/** One line per kind whose count differs from the reviewed count. */
export function diffCounts(found: Record<string, number>, allowed: Record<string, number>): string[] {
  const kinds = [...new Set([...Object.keys(found), ...Object.keys(allowed)])].sort();
  const out: string[] = [];
  for (const k of kinds) {
    const d = (found[k] ?? 0) - (allowed[k] ?? 0);
    if (d > 0) out.push(`${k}: ${d} more than reviewed (${allowed[k] ?? 0})`);
    if (d < 0) out.push(`${k}: ${-d} fewer than reviewed (${allowed[k] ?? 0})`);
  }
  return out;
}
