// Tests-first gate: a tests commit must fail for the right reason before the build. Stub (U0.2b).
import { realpathSync } from "node:fs";
import { fileURLToPath } from "node:url";

export type Trailer = { kind: "n/a" | "manual"; reason: string } | { kind: "invalid"; raw: string };
export type TapTest = { file?: string; name: string; ok: boolean; inconclusive: boolean };
export type AddedTest = { name: string; ok: boolean; inconclusive: boolean };
export type DecideInput = {
  paths: string[];
  commits: { sha: string; subject: string; trailers: string[] }[];
  red: AddedTest[];
  laterEditSubjects: string[];
};

export function isTestsFirstScope(_paths: string[]): boolean {
  throw new Error("not implemented");
}

export function parseTrailer(_value: string): Trailer {
  throw new Error("not implemented");
}

export function findTestsCommits(_commits: { sha: string; subject: string }[]): string[] {
  throw new Error("not implemented");
}

export function isProtectedTestFile(_path: string): boolean {
  throw new Error("not implemented");
}

export function checkFixCommits(_subjects: string[]): string[] {
  throw new Error("not implemented");
}

export function parseTap(_tap: string): TapTest[] {
  throw new Error("not implemented");
}

export function evaluateRed(_added: AddedTest[]): string[] {
  throw new Error("not implemented");
}

export function decide(_input: DecideInput): { ok: boolean; messages: string[] } {
  throw new Error("not implemented");
}

function main(): void {
  throw new Error("not implemented");
}

if (process.argv[1] && realpathSync(process.argv[1]) === realpathSync(fileURLToPath(import.meta.url))) {
  main();
}
