// Classifies changed paths as docs-only or code. Stub: tests first (U0.2b).
import { realpathSync } from "node:fs";
import { fileURLToPath } from "node:url";

export function isDocsPath(_path: string): boolean {
  throw new Error("not implemented");
}

export function classify(_paths: string[]): { code: boolean } {
  throw new Error("not implemented");
}

function main(): void {
  throw new Error("not implemented");
}

if (process.argv[1] && realpathSync(process.argv[1]) === realpathSync(fileURLToPath(import.meta.url))) {
  main();
}
