// Checks that applied migrations are never edited, deleted or misnamed. Stub: tests first (U0.2b).
import { realpathSync } from "node:fs";
import { fileURLToPath } from "node:url";

export function checkMigrations(_base: Record<string, string> | null, _head: Record<string, string>): string[] {
  throw new Error("not implemented");
}

function main(): void {
  throw new Error("not implemented");
}

if (process.argv[1] && realpathSync(process.argv[1]) === realpathSync(fileURLToPath(import.meta.url))) {
  main();
}
