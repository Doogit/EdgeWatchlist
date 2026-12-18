// U7.9 fixture hygiene (panel ruling 1, "committed fixture hygiene"): the raw exports and inventories under
// fixtures/csv/exports hold only documentation IPs and MACs, `example.*` or `.test` domains and `FAKE-`
// serials. Recipes and READMEs cite real documentation URLs and are not scanned for domains. Gitleaks covers
// tokens in CI.
import { strict as assert } from "node:assert";
import { ROOT } from "./inventory-fixtures.ts";
import { EXPORTS } from "./set-cd.ts";

const DOC_V4 = [/^192\.0\.2\.\d+$/, /^198\.51\.100\.\d+$/, /^203\.0\.113\.\d+$/];
const DOC_MAC = /^00[:-]?00[:-]?5e[:-]?00[:-]?53[:-]?[0-9a-f]{2}$/i;

/** Problems in one data file's text, empty when clean. */
export function hygiene(text: string): string[] {
  const bad: string[] = [];
  // A four-part number is often a version (ASA 9.16.4.19, SMA 10.2.1.14), so addresses are read only from
  // address fields: JSON keys and XML tags naming ip, address or uri, and CSV columns whose header does.
  const addressValues: string[] = [];
  const addressKey = (k: string) => !/mac/i.test(k) && /^(?:ip.*|.*ips?|.*addr(?:ess)?(?:es)?|uri)$/i.test(k);
  for (const m of text.matchAll(/"([^"]*)"\s*:\s*(\[[^\]]*\]|"[^"]*")/g)) if (addressKey(m[1] as string)) addressValues.push(m[2] as string);
  for (const m of text.matchAll(/<([a-z-]*(?:ip|address)[a-z-]*)>([^<]*)<\/\1>/gi)) addressValues.push(m[2] as string);
  const lines = text.split(/\r?\n/);
  const header = (lines[0] ?? "").split(",").map((h) => h.trim().replace(/^"|"$/g, ""));
  const cols = header.map((h, i) => (/ip|address/i.test(h) ? i : -1)).filter((i) => i >= 0);
  if (!text.trimStart().startsWith("{") && !text.trimStart().startsWith("[") && !text.trimStart().startsWith("<")) {
    for (const l of lines.slice(1)) for (const i of cols) addressValues.push(l.split(",")[i] ?? "");
  }
  for (const v of addressValues) {
    for (const m of v.matchAll(/\d{1,3}(?:\.\d{1,3}){3}/g)) if (!DOC_V4.some((r) => r.test(m[0]))) bad.push(`IPv4 ${m[0]}`);
    for (const m of v.matchAll(/\b[0-9a-f]{1,4}(?::[0-9a-f]{0,4}){2,7}\b/gi)) if (!/^2001:db8:/i.test(m[0])) bad.push(`IPv6 ${m[0]}`);
  }
  for (const m of text.matchAll(/\b([0-9a-f]{2}(?:[:-][0-9a-f]{2}){5}|[0-9a-f]{12})\b/gi)) {
    const mac = m[1] as string;
    if (/[a-f]/i.test(mac) || mac.includes(":") || mac.includes("-")) if (!DOC_MAC.test(mac)) bad.push(`MAC ${mac}`);
  }
  for (const m of text.matchAll(/\b((?:[a-z0-9-]+\.)+(?:com|net|org|io|local|lan|corp|internal|co|uk|de|us))\b/gi)) {
    const host = (m[1] as string).toLowerCase();
    if (!/(^|\.)example\.(com|net|org)$/.test(host)) bad.push(`domain ${host}`);
  }
  if (/https?:\/\//i.test(text)) bad.push("URL in a data file");
  for (const m of text.matchAll(/"(?:sn|serial|serialNumber|x_raw_id)"\s*:\s*"([^"]*)"/g)) {
    if (!(m[1] as string).startsWith("FAKE-")) bad.push(`serial ${m[1]}`);
  }
  for (const m of text.matchAll(/<serial>([^<]*)<\/serial>|<entry name="([^"]*)"/g)) {
    const v = (m[1] ?? m[2]) as string;
    if (!v.startsWith("FAKE-")) bad.push(`serial ${v}`);
  }
  return bad;
}

Deno.test("U7.9 fixture hygiene: raw exports and inventories hold only documentation identifiers", async () => {
  const base = new URL(EXPORTS, ROOT);
  const bad: string[] = [];
  let files = 0;
  for await (const dir of Deno.readDir(base)) {
    if (!dir.isDirectory) continue;
    for await (const f of Deno.readDir(new URL(`${dir.name}/`, base))) {
      if (!/^(raw[.-]|inventory\.csv$)/.test(f.name)) continue;
      files++;
      const text = await Deno.readTextFile(new URL(`${dir.name}/${f.name}`, base));
      for (const p of hygiene(text)) bad.push(`${dir.name}/${f.name}: ${p}`);
    }
  }
  assert.ok(files > 0, "no data files scanned");
  assert.deepEqual(bad, []);
});

Deno.test("U7.9 fixture hygiene: the scan catches a planted real address, MAC, domain and serial", () => {
  assert.deepEqual(hygiene('{"ip":"192.0.2.7","mac":"00:00:5E:00:53:01","name":"fw.example.com","sn":"FAKE-1"}'), []);
  assert.equal(hygiene('{"ip":"10.1.2.3"}').length, 1);
  assert.equal(hygiene('{"ipAddresses":["198.51.100.4","172.16.0.9"]}').length, 1);
  assert.equal(hygiene("<ip-address>10.3.4.137</ip-address>").length, 1);
  assert.equal(hygiene("name,lan_ip,version\nfw,192.168.1.1,10.2.1.14").length, 1);
  assert.deepEqual(hygiene('{"version":"10.2.1.14","description":"upgraded from 10.2.1.13","macAddress":"00:00:5E:00:53:0A"}'), []);
  assert.equal(hygiene('{"mac":"f4:e2:c6:c2:3f:13"}').length, 1);
  assert.equal(hygiene('{"name":"fw.acme-dental.com"}').length, 1);
  assert.equal(hygiene('{"sn":"FGT60F1234567890"}').length, 1);
  assert.equal(hygiene("<entry name=\"007200002517\">").length, 1);
});
