// U6.9 (spec Q12): fetched or route text shown inside the page's copy. Control, bidi and invisible characters
// become visible `\uXXXX` escapes, so they cannot reorder or hide the text around them, and the result is cut
// to `max` characters with "…". Markup characters are left alone: React renders the result as a text node.

// Cc control, Cf format (bidi marks and isolates, zero-width characters, BOM), Zl/Zp separators, lone surrogates.
const HIDDEN = /[\p{Cc}\p{Cf}\p{Zl}\p{Zp}\p{Cs}]/u;

export const ROUTE_MAX = 64;
export const URL_MAX = 300;

export function escapeVisible(text: string, max: number): string {
  let out = "";
  for (const ch of text) {
    const piece = HIDDEN.test(ch) ? `\\u${(ch.codePointAt(0) ?? 0).toString(16).toUpperCase().padStart(4, "0")}` : ch;
    if (out.length + piece.length > max) return `${out}…`;
    out += piece;
  }
  return out;
}
