// Tests for the capped body read: a record or deltaLog body is read in chunks
// and the read stops once the text passes its cap, so an oversize body is never
// held whole. No network: each test builds a Response over a counted stream.
import { assert, assertEquals } from "jsr:@std/assert@1";
import * as F from "./fetch.ts";
import { DELTALOG_URL, LIMITS, recordUrl } from "./parse.ts";

// Read loosely so a missing export fails each test, not the whole file.
const FX = F as unknown as Record<string, unknown>;
type ReadCapped = (res: Response, cap: number) => Promise<string>;
type CapFor = (url: string) => number;
const readCapped = (res: Response, cap: number) => (FX.readCapped as ReadCapped)(res, cap);
const capFor = (url: string) => (FX.capFor as CapFor)(url);

// A stream of the given chunks that counts how many were pulled and whether it was cancelled.
function counted(chunks: Uint8Array[]) {
  const state = { pulled: 0, cancelled: false };
  const body = new ReadableStream<Uint8Array>({
    pull(c) {
      if (state.pulled >= chunks.length) return c.close();
      c.enqueue(chunks[state.pulled++]);
    },
    cancel() {
      state.cancelled = true;
    },
  }, { highWaterMark: 0 });
  return { res: new Response(body), state };
}

const enc = new TextEncoder();

Deno.test("S1 (+) a body under the cap is read whole", async () => {
  const { res, state } = counted([enc.encode('{"a":'), enc.encode("1}")]);
  assertEquals(await readCapped(res, 100), '{"a":1}');
  assertEquals(state.pulled, 2);
});

Deno.test("S2 (+) a body exactly at the cap is read whole", async () => {
  const { res } = counted([enc.encode("abcd"), enc.encode("efgh")]);
  assertEquals(await readCapped(res, 8), "abcdefgh");
});

Deno.test("S3 (-) a body over the cap stops early and comes back longer than the cap", async () => {
  const chunk = enc.encode("x".repeat(10));
  const { res, state } = counted(Array.from({ length: 100 }, () => chunk));
  const text = await readCapped(res, 25);
  assert(text.length > 25, `text length ${text.length} should pass the cap so the parser rejects it`);
  assert(state.pulled < 100, `pulled ${state.pulled} of 100 chunks; the read should stop at the cap`);
  assert(state.cancelled, "the stream should be cancelled once the cap is passed");
});

Deno.test("S4 (+) a multi-byte character split across chunks decodes intact", async () => {
  const bytes = enc.encode("é€😀");
  const { res } = counted([bytes.slice(0, 1), bytes.slice(1, 4), bytes.slice(4)]);
  assertEquals(await readCapped(res, 100), "é€😀");
});

Deno.test("S5 (+) a response with no body reads as empty text", async () => {
  assertEquals(await readCapped(new Response(null, { status: 404 }), 100), "");
});

Deno.test("S6 (+) records are capped at maxRecordChars, the deltaLog at its own larger cap", () => {
  assertEquals(capFor(recordUrl("CVE-2024-20481") ?? "unreachable"), LIMITS.maxRecordChars);
  assert(capFor(DELTALOG_URL) > LIMITS.maxRecordChars, "the deltaLog (~27 MB) must not get the 4 MiB record cap");
  assertEquals(capFor(DELTALOG_URL), 128 * 1024 * 1024);
});
