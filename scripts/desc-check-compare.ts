// Stub (tests-first commit): the U2.16 step 2 desc-check comparison. Every function throws until the build commit.
export const DESC_MAX_CHARS = 4000;
export const AFFECTED_MAX_CHARS = 128;

export type VersionTokens = Array<number | string>;
export interface Span {
  lo: VersionTokens | null;
  hi: VersionTokens | null;
  hiInclusive: boolean;
}
export interface DataRange extends Span {
  status: "affected" | "unaffected" | "unknown";
  exact?: boolean;
}
export interface DescItem extends Span {
  kind: string;
}
export interface ParsedDescription {
  items: DescItem[];
  truncated: boolean;
}
export interface CnaItem {
  product: string;
  defAffected: boolean;
  ranges: Array<DataRange | null>;
}
export interface Occurrence {
  key: string;
  s: number;
  e: number;
}
export type FixedCtx = "qnap" | "fix" | null;

export function readVersionItem(_item: unknown): DataRange | null {
  throw new Error("not implemented");
}
export function cleanDescription(_raw: string): { desc: string; truncated: boolean } {
  throw new Error("not implemented");
}
export function fixedContext(_desc: string, _vendor: string): FixedCtx {
  throw new Error("not implemented");
}
export function parseDescription(_raw: string, _vendor: string): ParsedDescription {
  throw new Error("not implemented");
}
export function typeAPoints(
  _g: { items: CnaItem[]; names: Set<string> },
  _occ: readonly Occurrence[],
  _desc: string,
  _fixedCtx: FixedCtx,
  _groupCount: number,
): string[] | "no_items" | "data_unparsed" {
  throw new Error("not implemented");
}
