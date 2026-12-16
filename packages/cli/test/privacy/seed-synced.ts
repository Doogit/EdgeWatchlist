// U4.11b: writes a finished sync's files (the published samples, last ingest an hour ago) into a data
// folder, for canary.test.ts and for no-network-run.sh, which runs `check` CSV in, results out, with
// no network.
// Usage: deno run --cached-only --allow-read=<dir> --allow-write=<dir> seed-synced.ts <data dir>
import { diskStore } from "../../src/sync.ts";
import { checkStore } from "../check-fixtures.ts";
import { HOUR } from "../sync-fixtures.ts";

export async function seedSynced(dir: string): Promise<number> {
  const store = await checkStore({ index: (i) => (i.status.last_ingest_at = new Date(Date.now() - HOUR).toISOString()) });
  const disk = diskStore(dir);
  for (const [name, bytes] of store.files) disk.write(name, bytes);
  return store.files.size;
}

if (import.meta.main) {
  if (Deno.args.length !== 1 || !Deno.args[0]) throw new Error("usage: seed-synced.ts <data dir>");
  console.log(`seeded ${await seedSynced(Deno.args[0])} files`);
}
