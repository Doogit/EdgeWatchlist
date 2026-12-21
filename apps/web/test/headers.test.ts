// U6.1 / U4.21 expected behaviour: Netlify `_headers` sets a strict CSP whose connect-src is 'self'
// only (ARCHITECTURE 9, C23, D-50 2026-12-19), drops the Supabase origin, names no third-party script
// domain, and sends no referrer (D-68).
import assert from "node:assert/strict";
import { existsSync, readFileSync } from "node:fs";
import { test } from "node:test";
import * as config from "../src/config.ts";

const headersPath = new URL("../public/_headers", import.meta.url);

function rootHeaders(): Map<string, string> {
  assert.ok(existsSync(headersPath), "public/_headers exists");
  const lines = readFileSync(headersPath, "utf8").split(/\r?\n/);
  const start = lines.findIndex((l) => l.trim() === "/*");
  assert.ok(start >= 0, "_headers has a /* block");
  const out = new Map<string, string>();
  for (const line of lines.slice(start + 1)) {
    if (!/^\s+\S/.test(line)) break;
    const i = line.indexOf(":");
    out.set(line.slice(0, i).trim().toLowerCase(), line.slice(i + 1).trim());
  }
  return out;
}

function csp(): Map<string, string[]> {
  const value = rootHeaders().get("content-security-policy");
  assert.ok(value, "Content-Security-Policy is set");
  const out = new Map<string, string[]>();
  for (const part of value.split(";")) {
    const [name, ...sources] = part.trim().split(/\s+/);
    if (name) out.set(name, sources);
  }
  return out;
}

test("the data base is same-origin /data/ with no external host", () => {
  assert.equal((config as Record<string, unknown>).DATA_BASE, "/data/");
  const raw = readFileSync(new URL("../src/config.ts", import.meta.url), "utf8");
  assert.doesNotMatch(raw, /supabase\.co/i, "Supabase host is dropped from config.ts");
});

test("connect-src is 'self' only and drops the Supabase origin", () => {
  assert.deepEqual(csp().get("connect-src"), ["'self'"]);
  const raw = readFileSync(headersPath, "utf8");
  assert.doesNotMatch(raw, /supabase\.co/i, "Supabase origin is dropped from _headers");
});

test("default-src, object-src, base-uri, form-action and frame-ancestors are locked down", () => {
  const p = csp();
  assert.deepEqual(p.get("default-src"), ["'none'"]);
  assert.deepEqual(p.get("object-src"), ["'none'"]);
  assert.deepEqual(p.get("base-uri"), ["'none'"]);
  assert.deepEqual(p.get("form-action"), ["'none'"]);
  assert.deepEqual(p.get("frame-ancestors"), ["'none'"]);
});

test("scripts and styles come from the page's own origin only", () => {
  const p = csp();
  assert.deepEqual(p.get("script-src"), ["'self'"]);
  assert.deepEqual(p.get("style-src"), ["'self'"]);
  for (const [name, sources] of p) {
    for (const s of sources) {
      assert.ok(!/unsafe-inline|unsafe-eval|\*/.test(s), `${name} allows ${s}`);
    }
  }
});

// A unit that adds a Web Worker must add worker-src 'self'; default-src 'none' blocks it otherwise.

test("no referrer, no MIME sniffing, no framing", () => {
  const h = rootHeaders();
  assert.doesNotMatch(h.get("permissions-policy") ?? "", /interest-cohort/, "obsolete feature logs a console warning");
  assert.equal(h.get("referrer-policy"), "no-referrer");
  assert.equal(h.get("x-content-type-options"), "nosniff");
  assert.equal(h.get("x-frame-options"), "DENY");
});
