// How a fetched string is shown in one table cell, shared by the CLI's `safe-versions` and the web table.
export const MAX_CELL = 200;

// Fetched strings are untrusted (rule 5): control, format, surrogate and line-separator characters
// are shown as \xNN or \u{N}, as are combining marks and spaces other than U+0020. Runs of spaces
// collapse to one so a cell cannot draw columns, and a long string is clipped.
export function show(s: string): string {
  const chars = Array.from(s);
  const clipped = chars.length > MAX_CELL ? `${chars.slice(0, MAX_CELL).join("")}...` : s;
  const body = Array.from(clipped, (c) => {
    if (c === "\\") return "\\\\";
    if (c === " " || !/[\p{Cc}\p{Cf}\p{Cs}\p{Co}\p{Cn}\p{Zl}\p{Zp}\p{Zs}\p{M}\u115f\u1160\u3164\uffa0]/u.test(c)) return c;
    const n = c.codePointAt(0) as number;
    return n < 0x100 ? `\\x${n.toString(16).padStart(2, "0")}` : `\\u{${n.toString(16)}}`;
  }).join("").replace(/ {2,}/g, " ");
  // A single edge space is hidden by column padding, so it is shown as \x20.
  return body.replace(/^ /, "\\x20").replace(/ $/, "\\x20");
}
