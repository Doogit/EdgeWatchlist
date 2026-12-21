// U7.3d (G7): count the places in built JavaScript that can start a navigation or set a URL. CSP stops fetches to
// other hosts but not a top-level navigation, so a bundled dependency could carry inventory out in a URL (rule 3).
// The build fails when the counts differ from ALLOWED (nav-sinks-cli.ts). This is a tripwire for added or changed
// sinks, not a proof: an obfuscated sink can evade a text scan. See the "Dependencies" section of the web README.
// A call may be optional (`f?.(x)`).
const CALL = String.raw`\s*(?:\?\.\s*)?\(`;
const SINKS: Record<string, RegExp> = {
  "location-write": /\blocation\s*(?:\.\s*(?:href|search|hash|pathname|host|hostname|protocol|port)\s*)?=(?!=)/g,
  "location-call": new RegExp(String.raw`\blocation\s*\.\s*(?:assign|replace)${CALL}`, "g"),
  // Every mention of location or open, so an alias (`L=location; L.assign(u)`, `o=window.open; o(u)`) still counts.
  "location-ref": /\blocation\b/g,
  "open-call": /\bopen\b/g,
  "href-write": /\.\s*href\s*=(?!=)/g,
  "href-prop": /["'`]?\bhref["'`]?\s*:/g,
  "src-write": /\.\s*(?:src|action|formAction)\s*=(?!=)/g,
  "attr-url": /setAttribute(?:NS)?\s*\(\s*(?:[^,()]*,\s*)?["'`](?:href|src|action|formaction|http-equiv)["'`]/gi,
  "attr-ns": /\bsetAttributeNS\b/g,
  click: new RegExp(String.raw`\.\s*click${CALL}`, "g"),
  "dispatch-event": /\bdispatchEvent\b/g,
  submit: new RegExp(String.raw`\.\s*(?:requestSubmit|submit)${CALL}`, "g"),
  "html-write": /\b(?:innerHTML|outerHTML|insertAdjacentHTML)\b/g,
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
  // React Router's handler for a redirect thrown during render: a full-page load for an external or reloadDocument
  // redirect. Its URL comes from the app's own route redirects (today only <Navigate> to /cve/<id>, Cve.tsx).
  "location-write": 1,
  // React DOM's httpEquiv attribute name table (2); the not-yet-hydrated fallback of the same redirect handler (2).
  "meta-refresh": 4,
  "src-write": 1, // React DOM: commits an <img> src prop the app renders.
  "href-write": 1, // The app's device-list download: an <a> with a same-origin blob: URL (check-page.tsx).
  click: 1, // The same download link.
  // Every mention: React Router's history and router state (location objects, window.location reads, the two
  // sinks above), React DOM's same-origin iframe check and its key-event field table, and router error messages.
  "location-ref": 56,
  // React DOM's boolean attribute table, the matcher's "generic:open-head" rule id, and the <details open> state
  // in the app. No window.open.
  "open-call": 4,
  // React Router's prefetch and modulepreload links and its Link <a>, its error-page link, and the app's nav link.
  "href-prop": 6,
  "attr-ns": 1, // React DOM's generic attribute setter (setAttributeNS for namespaced props, else setAttribute).
  "dispatch-event": 1, // React DOM re-dispatching a replayed event to its own target.
  // React DOM: the innerHTML prop name, setting innerHTML for dangerouslySetInnerHTML and SVG (the app uses
  // neither, test/policy.test.ts), and its <script> creation trick.
  "html-write": 5,
};

/** Each sink kind found in text, with about 60 characters around each hit. Kinds with no hit are left out. */
export function countSinks(text: string): Record<string, string[]> {
  const out: Record<string, string[]> = {};
  for (const [kind, re] of Object.entries(SINKS)) {
    for (const m of text.matchAll(re)) {
      if (kind === "href-write" && /\blocation\s*$/.test(text.slice(Math.max(0, m.index - 12), m.index))) continue;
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
