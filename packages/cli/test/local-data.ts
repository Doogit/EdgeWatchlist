// Test helper for U4.8: a store holding the published sample set as a finished sync leaves it
// (every data file under its published path, plus the local index), built from the fixtures in
// schemas/v1/fixtures, which the CLI did not write.
import { LOCAL_INDEX, memoryStore } from "../src/sync.ts";
import { baseIndex, encode, fixtureFiles, type Json } from "./sync-fixtures.ts";

export async function syncedStore(change?: (index: Json) => void) {
  const store = memoryStore();
  for (const [path, bytes] of await fixtureFiles()) store.write(path, bytes);
  const index = baseIndex();
  index.out_of_sync = [];
  change?.(index);
  store.write(LOCAL_INDEX, encode(index));
  return store;
}
