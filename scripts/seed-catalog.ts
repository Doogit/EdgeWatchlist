// Stub: the implementation lands in the next commit (tests-first, CI plan section 4a).
export class SeedValidationError extends Error {}

export interface Catalog {
  files: unknown[];
}

export interface SeedStats {
  vendors_written: number;
  products_written: number;
  products_retired: number;
  aliases_written: number;
}

export function loadCatalog(_dir: string): Catalog {
  throw new Error("not implemented");
}

export async function seedCatalog(_opts: { url: string; key: string; dir: string }): Promise<SeedStats> {
  throw new Error("not implemented");
}
