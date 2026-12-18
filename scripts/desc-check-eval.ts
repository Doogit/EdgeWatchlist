// U2.16 step 2 desc-check, record layer: stub for the tests commit (the build replaces it).
import type { CnaItem } from "./desc-check-compare.ts";

export const ACK_REASONS = ["description typo", "wider wording", "parser noise"] as const;
export type AckReason = (typeof ACK_REASONS)[number];
export interface DescAck {
  cve: string;
  product: string;
  reason: AckReason;
  cna_date: string;
  note: string;
}

export type Result = "flag" | "override" | "acked" | "clean" | "not_covered";
export type NotCoveredReason = "no_parser" | "no_version_in_description" | "mapping" | "data_unparsed" | "fetch" | "truncated";
export interface CatalogProduct {
  slug: string;
  version_pattern?: string | null;
  aliases?: Array<{ source: string; vendor?: string; product?: string }>;
}
export interface CatalogVendor {
  vendor: { slug: string };
  products: CatalogProduct[];
  unverified_overrides?: Array<{ cve_id: string; products: string[]; [k: string]: unknown }>;
}
export interface PublishedCve {
  id: string;
  state: string;
  updated_at: string | null;
  entries: Array<{ product: string; [k: string]: unknown }>;
  [k: string]: unknown;
}
export interface PairResult {
  cve: string;
  vendor: string;
  product: string;
  result: Result;
  reason?: NotCoveredReason;
  points: string[];
  truncated: boolean;
  ack?: "used" | "void";
  cnaDate: string | null;
  publishedUpdatedAt: string | null;
}
export interface EvaluateInput {
  vendor: string;
  text: string | null;
  catalog: CatalogVendor;
  published: PublishedCve;
  acks: readonly DescAck[];
}
export interface ReadRecord {
  id: string;
  cnaDate: string | null;
  description: string;
  affected: CnaItem[];
  overCapName: boolean;
}

export function findNames(_desc: string, _names: readonly string[]): Array<{ name: string; start: number; end: number }> {
  throw new Error("not implemented");
}
export function readRecordText(_text: string): ReadRecord | null {
  throw new Error("not implemented");
}
export function evaluateRecord(_input: EvaluateInput): PairResult[] {
  throw new Error("not implemented");
}
