import { realpathSync } from "node:fs";
import { fileURLToPath } from "node:url";

export interface Issue {
  file: string;
  message: string;
}

export interface CatalogFile {
  path: string;
  text: string;
}

export function checkCatalog(_files: CatalogFile[]): Issue[] {
  throw new Error("not implemented");
}

export function checkCatalogDir(_dir: string): Issue[] {
  throw new Error("not implemented");
}

const self = fileURLToPath(import.meta.url);
if (process.argv[1] && realpathSync(process.argv[1]) === realpathSync(self)) {
  checkCatalogDir(process.argv[2] ?? fileURLToPath(new URL("../catalog/vendors", import.meta.url)));
}
