// U6.9 round 1 (F2): the public data download starts only when a page that reads it is open. Rendering the home
// page or a not-found route starts no sync and fetches nothing; the first `useData` consumer (/check or /cve/:id)
// starts exactly one sync, and moving between those routes keeps it (one download, one device list).
//
// Effects do not run in server rendering, so this file mounts the real `App` with react-dom's client renderer on
// a minimal in-memory document (no DOM library is installed). The shim implements only what React and the hash
// router touch while mounting; it lives in this file so that no other test runs with a global `window`.
import assert from "node:assert/strict";
import { test } from "node:test";

type Listener = (e: unknown) => void;

class FakeNode {
  childNodes: FakeNode[] = [];
  options: FakeNode[] = []; // react-dom reads select.options when /check renders its product picker
  parentNode: FakeNode | null = null;
  listeners = new Map<string, Listener[]>();
  attributes = new Map<string, string>();
  style: Record<string, unknown> & { setProperty?: (k: string, v: string) => void } = { setProperty: () => {} };
  nodeValue: string | null = null;
  namespaceURI = "http://www.w3.org/1999/xhtml";
  constructor(
    public nodeType: number,
    public nodeName: string,
    public ownerDocument: FakeNode | null,
  ) {}
  get tagName() {
    return this.nodeName;
  }
  get firstChild(): FakeNode | null {
    return this.childNodes[0] ?? null;
  }
  get lastChild(): FakeNode | null {
    return this.childNodes.at(-1) ?? null;
  }
  get textContent(): string {
    return this.nodeType === 3 ? (this.nodeValue ?? "") : this.childNodes.map((c) => c.textContent).join("");
  }
  set textContent(v: string) {
    for (const c of this.childNodes) c.parentNode = null;
    this.childNodes = [];
    if (v !== "" && v !== null && this.ownerDocument) this.appendChild(fakeText(this.ownerDocument, String(v)));
  }
  appendChild(c: FakeNode) {
    c.parentNode?.removeChild(c);
    this.childNodes.push(c);
    c.parentNode = this;
    return c;
  }
  insertBefore(c: FakeNode, before: FakeNode | null) {
    if (!before) return this.appendChild(c);
    c.parentNode?.removeChild(c);
    this.childNodes.splice(this.childNodes.indexOf(before), 0, c);
    c.parentNode = this;
    return c;
  }
  removeChild(c: FakeNode) {
    this.childNodes = this.childNodes.filter((x) => x !== c);
    c.parentNode = null;
    return c;
  }
  setAttribute(k: string, v: string) {
    this.attributes.set(k, String(v));
  }
  getAttribute(k: string) {
    return this.attributes.get(k) ?? null;
  }
  removeAttribute(k: string) {
    this.attributes.delete(k);
  }
  hasAttribute(k: string) {
    return this.attributes.has(k);
  }
  addEventListener(t: string, l: Listener) {
    this.listeners.set(t, [...(this.listeners.get(t) ?? []), l]);
  }
  removeEventListener(t: string, l: Listener) {
    this.listeners.set(
      t,
      (this.listeners.get(t) ?? []).filter((x) => x !== l),
    );
  }
  focus() {}
  blur() {}
}
const fakeText = (doc: FakeNode, text: string) => {
  const n = new FakeNode(3, "#text", doc);
  n.nodeValue = text;
  return n;
};

/** A window and document good enough for react-dom's client renderer and the hash router. */
function installDom(hash: string) {
  const doc = new FakeNode(9, "#document", null);
  const body = new FakeNode(1, "BODY", doc);
  doc.appendChild(body);
  const window = new FakeNode(0, "#window", null) as FakeNode & Record<string, unknown> & { history: { pushState: (s: unknown, t: string, url?: string) => void } };
  const location = { hash, href: `https://example.test/${hash}`, origin: "https://example.test", pathname: "/", search: "" };
  let state: unknown = null;
  let length = 1; // entries in the back list: a push adds one, a replace none
  const setUrl = (url?: string) => {
    if (typeof url !== "string") return;
    const i = url.indexOf("#");
    location.hash = i < 0 ? "" : url.slice(i);
    location.href = `https://example.test/${location.hash}`;
  };
  Object.assign(doc, {
    body,
    defaultView: window,
    documentElement: body,
    activeElement: body,
    createElement: (tag: string) => new FakeNode(1, tag.toUpperCase(), doc),
    createElementNS: (_ns: string, tag: string) => new FakeNode(1, tag.toUpperCase(), doc),
    createTextNode: (text: string) => fakeText(doc, text),
    querySelector: () => null,
    getElementById: () => null,
  });
  Object.assign(window, {
    document: doc,
    location,
    history: {
      get state() {
        return state;
      },
      get length() {
        return length;
      },
      pushState: (s: unknown, _t: string, url?: string) => {
        state = s;
        length += 1;
        setUrl(url);
      },
      replaceState: (s: unknown, _t: string, url?: string) => {
        state = s;
        setUrl(url);
      },
      go: () => {},
    },
    navigator: { userAgent: "node" },
    HTMLIFrameElement: class {},
    getSelection: () => null,
    scrollTo: () => {},
  });
  const g = globalThis as Record<string, unknown>;
  g.window = window;
  g.document = doc;
  g.IS_REACT_ACT_ENVIRONMENT = true;
  /** Moves the hash router to another route, as the browser does on back or a hash change. */
  const go = (to: string) => {
    const idx = ((state as { idx?: number } | null)?.idx ?? 0) + 1;
    window.history.pushState({ usr: null, key: `k${idx}`, idx }, "", `#${to}`);
    for (const l of window.listeners.get("popstate") ?? []) l({ type: "popstate" });
  };
  return { body, go, location, history: () => length };
}

/** Counts every request; each answers 404, so a started sync ends at once with a failed result. */
function countFetch() {
  const urls: string[] = [];
  (globalThis as Record<string, unknown>).fetch = async (input: unknown) => {
    urls.push(String(input));
    return new Response(null, { status: 404 });
  };
  return urls;
}

const settle = () => new Promise((r) => setTimeout(r, 50));

async function mountApp(hash: string) {
  const { body, go, location, history } = installDom(hash);
  const urls = countFetch();
  const React = await import("react");
  const { createRoot } = await import("react-dom/client");
  const { App } = await import("../src/App.tsx");
  const container = new FakeNode(1, "DIV", body.ownerDocument);
  body.appendChild(container);
  const root = createRoot(container as unknown as Element);
  const act = React.act as (cb: () => unknown) => Promise<void>;
  await act(async () => {
    root.render(React.createElement(App));
  });
  await act(settle);
  const nav = async (to: string) => {
    await act(async () => go(to));
    await act(settle);
  };
  const unmount = async () => act(async () => root.unmount());
  return { urls, nav, unmount, text: () => container.textContent, hash: () => location.hash, historyLength: history };
}

const indexFetches = (urls: string[]) => urls.filter((u) => u.endsWith("/v1/index.json")).length;

// U6.7 (D-68): the home page shows the lowest-version table, so it is now a data reader; a not-found route still is not.
test("F2 (-) a not-found route starts no sync and fetches nothing", async () => {
  const app = await mountApp("#/no-such-page");
  try {
    assert.match(app.text(), /Page not found/, "the not-found route rendered");
    assert.deepEqual(app.urls, [], "a not-found route fetched nothing");
  } finally {
    await app.unmount();
  }
});

test("F2 (+) the first data reader starts exactly one sync, kept across /, /check, /cve/:id and back", async () => {
  const app = await mountApp("#/no-such-page");
  try {
    assert.equal(indexFetches(app.urls), 0, "nothing before a data reader is open");
    await app.nav("/");
    assert.equal(indexFetches(app.urls), 1, "the home page started the one sync");
    await app.nav("/check");
    assert.equal(indexFetches(app.urls), 1, "/check reused it");
    await app.nav("/cve/CVE-2026-104286");
    assert.match(app.text(), /CVE-2026-104286/, "the CVE page rendered");
    await app.nav("/check");
    await app.nav("/");
    await app.nav("/cve/CVE-2026-104286");
    assert.equal(indexFetches(app.urls), 1, "moving between routes started no second sync");
    for (const u of app.urls) assert.ok(!u.toLowerCase().includes("cve-2026-104286"), u);
  } finally {
    await app.unmount();
  }
});

test("PRI-3 (-) a route that is not a CVE ID starts no sync and fetches nothing", async () => {
  const app = await mountApp("#/cve/garbage");
  try {
    assert.match(app.text(), /This is not a CVE ID\./, "the not-a-CVE page rendered");
    assert.deepEqual(app.urls, [], "an invalid ID fetched nothing");
  } finally {
    await app.unmount();
  }
});

test("24 (+) a lower-case ID is replaced in the address by the upper-case one, adding nothing to the back list", async () => {
  const app = await mountApp("#/cve/cve-2026-104286");
  try {
    assert.equal(app.hash(), "#/cve/CVE-2026-104286");
    assert.equal(app.historyLength(), 1, "replaced, not pushed");
    assert.match(app.text(), /CVE-2026-104286/);
  } finally {
    await app.unmount();
  }
});

test("R4-3 (+) unknown ID: two vendors with the same display name each get their unlisted sentence, keyed apart", async () => {
  const { body } = installDom("#/");
  const React = await import("react");
  const { createRoot } = await import("react-dom/client");
  const { MemoryRouter, Route, Routes } = await import("react-router");
  const { realCatalog, syncOf, vendorFile } = await import("./cve-helpers.ts");
  const { DataContext } = await import("../src/data.tsx");
  const { CvePage } = await import("../src/pages/Cve.tsx");
  const catalog = realCatalog();
  const named = (catalog.vendors as { slug: string; name: string }[]).filter((v) => v.slug === "fortinet" || v.slug === "sonicwall");
  for (const v of named) v.name = "Same Name";
  const unlisted = [{ product_raw: "Widget" }];
  const result = syncOf([["fortinet", [vendorFile("fortinet", [], unlisted)]], ["sonicwall", [vendorFile("sonicwall", [], unlisted)]]], { catalog });
  const value = { load: { state: "done" as const, result }, rows: [], setRows: () => {}, retry: () => {}, cancel: () => {} };
  const h = React.createElement;
  const container = new FakeNode(1, "DIV", body.ownerDocument);
  body.appendChild(container);
  const root = createRoot(container as unknown as Element);
  const act = React.act as (cb: () => unknown) => Promise<void>;
  const errors: string[] = [];
  const saved = console.error;
  console.error = (...a: unknown[]) => errors.push(a.map(String).join(" "));
  try {
    await act(async () => {
      root.render(h(MemoryRouter, { initialEntries: ["/cve/CVE-2099-0000001"] }, h(DataContext.Provider, { value }, h(Routes, null, h(Route, { path: "/cve/:id", element: h(CvePage) })))));
    });
    assert.equal(container.textContent.split("Same Name's data has a product name").length - 1, 2, container.textContent);
    assert.deepEqual(errors.filter((e) => /same key/.test(e)), [], "each sentence has its own key");
  } finally {
    console.error = saved;
    await act(async () => root.unmount());
  }
});

test("R4-4 (+) the minute tick re-renders the page without working out the page model again", async (t) => {
  // The data is 30 seconds short of stale, so the tick's re-render shows the stale warning.
  const now = Date.parse("2026-12-18T12:00:00.000Z");
  t.mock.timers.enable({ apis: ["setInterval", "Date"], now });
  const { body } = installDom("#/");
  const React = await import("react");
  const { createRoot } = await import("react-dom/client");
  const { MemoryRouter, Route, Routes } = await import("react-router");
  const { corpusSync } = await import("./cve-helpers.ts");
  const { DataContext } = await import("../src/data.tsx");
  const { CvePage } = await import("../src/pages/Cve.tsx");
  const result = corpusSync(["CVE-2026-104286"]);
  result.index.status.last_ingest_at = new Date(now - 24 * 3600_000 + 30_000).toISOString();
  const vendors = (result.catalog as { vendors: { slug: string; products: Record<string, unknown>[] }[] }).vendors;
  const fortimail = vendors.find((v) => v.slug === "fortinet")?.products.find((p) => p.slug === "fortimail");
  assert.ok(fortimail);
  const trains = fortimail.trains;
  let reads = 0;
  Object.defineProperty(fortimail, "trains", {
    get: () => {
      reads++;
      return trains;
    },
  });
  const value = { load: { state: "done" as const, result }, rows: [], setRows: () => {}, retry: () => {}, cancel: () => {} };
  const h = React.createElement;
  const container = new FakeNode(1, "DIV", body.ownerDocument);
  body.appendChild(container);
  const root = createRoot(container as unknown as Element);
  const act = React.act as (cb: () => unknown) => Promise<void>;
  try {
    await act(async () => {
      root.render(h(MemoryRouter, { initialEntries: ["/cve/CVE-2026-104286"] }, h(DataContext.Provider, { value }, h(Routes, null, h(Route, { path: "/cve/:id", element: h(CvePage) })))));
    });
    assert.match(container.textContent, /FortiMail/);
    assert.doesNotMatch(container.textContent, /data is stale/);
    const first = reads;
    assert.ok(first > 0, "the page model read the train rows");
    await act(async () => t.mock.timers.tick(60_000));
    assert.match(container.textContent, /data is stale/, "the tick re-rendered the page");
    assert.equal(reads, first, "the re-render read no train rows");
  } finally {
    await act(async () => root.unmount());
  }
});

test("R5-3 (+) a page left open across a date change shows the new day's end-of-life state", async (t) => {
  // The one train row ends on 2026-12-19: supported on the 18th, end of life once the clock passes midnight UTC.
  const now = Date.parse("2026-12-18T23:59:30.000Z");
  t.mock.timers.enable({ apis: ["setInterval", "Date"], now });
  const { body } = installDom("#/");
  const React = await import("react");
  const { createRoot } = await import("react-dom/client");
  const { MemoryRouter, Route, Routes } = await import("react-router");
  const { syncOf, vendorFile } = await import("./cve-helpers.ts");
  const { DataContext } = await import("../src/data.tsx");
  const { CvePage } = await import("../src/pages/Cve.tsx");
  const rule = { kind: "exact", status: "affected", value: "7.2.5", parser: "generic:exact", raw: { version: "7.2.5" } };
  const entry = { product: "fortios", default_status: "unaffected", platforms: [], rules: [rule], has_unparsed: false, exact_only: true };
  const cve = { id: "CVE-2026-90033", state: "published", title: null, published_at: "2026-11-01T00:00:00.000Z", updated_at: "2026-11-01T00:00:00.000Z", references: [], entries: [entry] };
  const result = syncOf([["fortinet", [vendorFile("fortinet", [cve])]]]);
  const vendors = (result.catalog as { vendors: { slug: string; products: Record<string, unknown>[] }[] }).vendors;
  const fortios = vendors.find((v) => v.slug === "fortinet")?.products.find((p) => p.slug === "fortios");
  assert.ok(fortios);
  const trains = [{ train: "7.2", status: "supported", eol_date: "2026-12-19", source_url: null, as_of: "2026-12-01" }];
  // Each build of the page model reads the train rows; a re-render that reuses the model reads none.
  let reads = 0;
  Object.defineProperty(fortios, "trains", {
    get: () => {
      reads++;
      return trains;
    },
  });
  const value = { load: { state: "done" as const, result }, rows: [], setRows: () => {}, retry: () => {}, cancel: () => {} };
  const h = React.createElement;
  const container = new FakeNode(1, "DIV", body.ownerDocument);
  body.appendChild(container);
  const root = createRoot(container as unknown as Element);
  const act = React.act as (cb: () => unknown) => Promise<void>;
  try {
    await act(async () => {
      root.render(h(MemoryRouter, { initialEntries: ["/cve/CVE-2026-90033"] }, h(DataContext.Provider, { value }, h(Routes, null, h(Route, { path: "/cve/:id", element: h(CvePage) })))));
    });
    assert.match(container.textContent, /Train 7\.2: supported/);
    const built = reads;
    assert.ok(built > 0, "the page model read the train rows");
    await act(async () => t.mock.timers.tick(60_000));
    assert.match(container.textContent, /Train 7\.2: end of life/, "the tick after midnight shows the new state");
    assert.doesNotMatch(container.textContent, /Train 7\.2: supported/);
    const rebuilt = reads;
    assert.ok(rebuilt > built, "the new day rebuilt the page model");
    await act(async () => t.mock.timers.tick(60_000));
    await act(async () => t.mock.timers.tick(60_000));
    assert.equal(reads, rebuilt, "later ticks the same day reuse the new day's model");
    assert.match(container.textContent, /Train 7\.2: end of life/);
  } finally {
    await act(async () => root.unmount());
  }
});
