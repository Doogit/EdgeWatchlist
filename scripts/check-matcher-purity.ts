import { realpathSync } from "node:fs";
import { fileURLToPath } from "node:url";

export type Rule = "import" | "token" | "dependencies" | "parse";
export interface Violation {
  file: string;
  line: number;
  rule: Rule;
  detail: string;
}

export function checkSource(_path: string, _text: string): Violation[] {
  throw new Error("not implemented");
}

export function checkManifest(_path: string, _text: string): Violation[] {
  throw new Error("not implemented");
}

export function checkMatcher(_root: string): Violation[] {
  throw new Error("not implemented");
}

const self = fileURLToPath(import.meta.url);
if (process.argv[1] && realpathSync(process.argv[1]) === realpathSync(self)) {
  checkMatcher(process.argv[2] ?? fileURLToPath(new URL("..", import.meta.url)));
}
