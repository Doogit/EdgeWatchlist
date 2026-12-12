// Capped body reads for ingest-cves. A body is read in chunks and the read
// stops once the text passes its cap, so an oversize body is never held whole.
// The text then comes back longer than the cap, and the existing checks reject
// it: the deltaLog size check in handler.ts and the record size check in
// parse.ts. ingest-kev's fetchText uses readCapped too.
import { MAX_DELTALOG_CHARS } from "./handler.ts";
import { DELTALOG_URL, LIMITS } from "./parse.ts";

export function capFor(url: string): number {
  return url === DELTALOG_URL ? MAX_DELTALOG_CHARS : LIMITS.maxRecordChars;
}

// No redirects (a redirect throws), and a timeout on the whole fetch, body included.
export async function fetchCapped(
  url: string,
  timeoutMs: number,
  doFetch: typeof fetch = fetch,
): Promise<{ status: number; text: string }> {
  const res = await doFetch(url, { redirect: "error", signal: AbortSignal.timeout(timeoutMs) });
  return { status: res.status, text: await readCapped(res, capFor(url)) };
}

export async function readCapped(res: Response, cap: number): Promise<string> {
  if (res.body === null) return "";
  const reader = res.body.getReader();
  const decoder = new TextDecoder();
  let text = "";
  try {
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      text += decoder.decode(value, { stream: true });
      if (text.length > cap) break;
    }
    if (text.length <= cap) text += decoder.decode();
  } finally {
    await reader.cancel().catch(() => {});
  }
  return text;
}
