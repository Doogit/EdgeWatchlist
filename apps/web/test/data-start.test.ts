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

test("F2 (-) the home page and a not-found route start no sync and fetch nothing", async () => {
  const app = await mountApp("#/");
  try {
    assert.match(app.text(), /Edge Watchlist/, "the home page rendered");
    assert.deepEqual(app.urls, [], "opening the home page fetched nothing");
    await app.nav("/no-such-page");
    assert.match(app.text(), /Page not found/, "the not-found route rendered");
    assert.deepEqual(app.urls, [], "a not-found route fetched nothing");
  } finally {
    await app.unmount();
  }
});

test("F2 (+) the first data reader starts exactly one sync, kept across /check, /cve/:id and back", async () => {
  const app = await mountApp("#/");
  try {
    assert.equal(indexFetches(app.urls), 0, "nothing before a data reader is open");
    await app.nav("/check");
    assert.equal(indexFetches(app.urls), 1, "/check started the one sync");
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
