// U6.9 (spec Q12): fetched or route text shown inside the page's copy. Control, bidi and invisible characters
// become visible `\uXXXX` escapes, so they cannot reorder or hide the text around them, and the result is cut
// to `max` characters with "…". Markup characters are left alone: React renders the result as a text node.
// The pre-wrap blocks (vendor text and quotes) use escapeBlock, which keeps line breaks and shows a tab as 4 spaces;
// a tab in inline text is escaped like any other control character.

// Cc control, Cf format (bidi marks and isolates, zero-width characters, BOM), Zl/Zp separators, lone surrogates,
// default-ignorable letters (Hangul fillers, variation selectors) and the blank braille pattern U+2800.
const HIDDEN = /[\p{Cc}\p{Cf}\p{Zl}\p{Zp}\p{Cs}\p{Default_Ignorable_Code_Point}\u2800]/u;

/** `\uXXXX` for a BMP code point, `\u{XXXXX}` above it, so an astral escape cannot read as one plus a digit. */
const escapeOf = (cp: number): string => {
  const hex = cp.toString(16).toUpperCase();
  return cp > 0xffff ? `\\u{${hex}}` : `\\u${hex.padStart(4, "0")}`;
};

export const ROUTE_MAX = 64;
export const URL_MAX = 300;

export function escapeVisible(text: string, max: number): string {
  let out = "";
  for (const ch of text) {
    const piece = HIDDEN.test(ch) ? escapeOf(ch.codePointAt(0) ?? 0) : ch;
    if (out.length + piece.length > max) return `${out}…`;
    out += piece;
  }
  return out;
}

/** Vendor text for a `white-space: pre-wrap` block: line breaks stay, a tab is 4 spaces, each line is escaped and cut by escapeVisible. */
export const escapeBlock = (text: string, lineMax: number): string =>
  text
    .split(/\r\n|\r|\n/)
    .map((l) => escapeVisible(l.replaceAll("\t", "    "), lineMax))
    .join("\n");
