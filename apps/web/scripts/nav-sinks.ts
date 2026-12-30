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
  // A link's URL or any part of it (`a.hostname=h` rewrites an existing link); `location.x=` is location-write.
  // Plain, compound and logical assignment (`a.href+=x`, `a.search||=q`).
  "href-write":
    /\.\s*(?:href|host|hostname|search|pathname|protocol|port|hash|username|password|ping)\s*(?:\+|\|\||&&|\?\?)?=(?!=)/g,
  // Every quoted "href" (`Reflect.set(a,"href",u)`, `createAttribute("href")`), every href key, and shorthand
  // `{href}`.
  "href-prop": /["'`]href["'`]|\bhref\s*:|[{,]\s*href\b(?=\s*[,}])/g,
  // Object keys for the other URL parts and form targets (`Object.assign(a,{search:q})`).
  "url-key": /["'`]?\b(?:host|hostname|search|pathname|protocol|port|hash|username|password|action|formAction|ping)["'`]?\s*:/g,
  "src-write": /\.\s*(?:src|action|formAction)\s*(?:\+|\|\||&&|\?\?)?=(?!=)/g,
  "attr-url": /setAttribute(?:NS)?\s*\(\s*(?:[^,()]*,\s*)?["'`](?:href|src|action|formaction|http-equiv)["'`]/gi,
  // Every setAttribute, so a name held in a variable (`e.setAttribute(n,u)`) still counts, and every attribute-node
  // write (`a.attributes.href.value=u`, `a.getAttributeNode(n).value=u`, `setAttributeNode`, `setNamedItem`).
  "attr-ns": /\b[gs]etAttributeNode(?:NS)?\b|\bsetAttribute(?:NS)?\b|\bsetNamedItem(?:NS)?\b|\battributes\b/g,
  // Every `.click` mention, so `HTMLAnchorElement.prototype.click.call(a)` still counts.
  click: /\.\s*click\b/g,
  "dispatch-event": /\bdispatchEvent\b/g,
  submit: /\.\s*(?:requestSubmit|submit)\b/g,
  "html-write":
    /\b(?:innerHTML|outerHTML|insertAdjacentHTML|createContextualFragment|setHTMLUnsafe|parseHTMLUnsafe|DOMParser)\b|\bdocument\s*\.\s*write/g,
  history: /\b(?:pushState|replaceState)\s*\(/g,
  // Every mention of navigation, so an alias or optional call (`N=window.navigation; N.navigate(u)`) still counts.
  "navigation-api": /\bnavigation\b/g,
  // A computed key in an object literal (`Object.assign(a,{[k]:u})`, `{get [k](){...}}`), which can set href from a
  // variable name.
  "computed-key": /(?:[{,]|\b[gs]et)\s*\[[^[\]]*\]\s*[:(]/g,
  "meta-refresh": /http-?equiv|["'`]refresh["'`]/gi,
  computed: /\[\s*["'`](?:location|open|href|src|action|assign|replace|navigate|pushState|replaceState)["'`]\s*\]/g,
};

// Reviewed counts for the current bundle (React DOM 18.3.1, React Router 7.18.8 and the app; reviewed 2026-12-28).
// Change only as the README's "Dependencies" section says.
export const ALLOWED: Record<string, number> = {
  history: 3, // React Router's browser history: pushState and replaceState, same-origin only by the browser's rule.
  "location-call": 1, // React Router: location.assign of the same route URL when pushState throws.
  // React Router's redirect boundary for redirect errors thrown by server components (RSC router context): a full-page
  // load for an external or reloadDocument redirect. Not reached here: the app uses HashRouter (src/App.tsx) and no
  // server components, and <Navigate> does not use it.
  "location-write": 1,
  // React DOM's httpEquiv attribute name table (2); the not-yet-hydrated <meta refresh> fallback of the same RSC
  // redirect boundary (2), not reached here for the same reason.
  "meta-refresh": 4,
  "src-write": 1, // React DOM: commits an <img> src prop the app renders.
  // The app's device-list download: an <a> with a same-origin blob: URL (check-page.tsx) (1); React Router setting
  // pathname, search and hash on its own plain path objects while parsing and resolving route paths (11, including
  // resolveTo's `pathname+="/"`), and on a URL object in its single-fetch `.data` URL builder, used only for
  // same-origin fetches and prefetch links, always built on window.location.origin (5).
  "href-write": 17,
  // React Router's location objects ({pathname, search, hash}) and ternary reads of them (`f?f.pathname:"/"`), React
  // DOM's input type table (password, search), React's state-update queue and React Router's route and fetcher `action`
  // fields, React Router's history update `action` (the navigation type: push, pop or replace), its <Form> action prop (the app does not use <Form>; CSP form-action 'none'), and
  // packages/display's "user action needed" flag (condition.ts). None sets a link or the page's location.
  "url-key": 72,
  click: 1, // The same download link (.click()).
  // Every mention: React Router's history and router state (location objects, window.location reads, the two
  // sinks above), React DOM's same-origin iframe check and its key-event field table, and router error messages.
  "location-ref": 56,
  // React DOM's boolean attribute table, the matcher's "generic:open-head" rule id, and the <details open> state
  // in the app. No window.open.
  "open-call": 4,
  // React Router's prefetch (2) and modulepreload (1) links and its Link <a> (1), all same-origin route URLs; the
  // app's static literal links: header /coverage.html and GitHub releases (2), footer /coverage.html,
  // /coverage.html#method, GitHub releases, and GitHub repo (4), and Home #/check and #/versions (2); and the app's SafeLink
  // (src/templates/links.tsx): user-clicked links to NVD, CVE.org (built from a validated CVE ID) and fetched https
  // URLs that pass linkUrl, so other hosts, but never inventory (the checker links only to its own #/cve/<id>).
  // Quoted: React DOM's URL attribute name list (1) and React Router reading a <base> element's href (1).
  "href-prop": 15,
  // React DOM's generic attribute setter (setAttributeNS for namespaced props, else setAttribute: 3), its
  // `oninput` feature test on a detached <div> (1), and its <option value> setter (1).
  "attr-ns": 5,
  // React Router's "External navigation is not allowed" errors (3) and its reads of router navigation state
  // (`navigation.location.pathname`, 3). No window.navigation.
  "navigation-api": 6,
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
