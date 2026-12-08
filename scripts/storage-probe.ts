// U3.1 hosted storage probe: stub for the tests-first commit. The implementation replaces it.
// biome-ignore lint/suspicious/noExplicitAny: stub
type Any = any;
export type ProbeOptions = Any;
export type ProbeReport = Any;

export async function cleanupOnly(_o: Any): Promise<void> {
  throw new Error("storage-probe: not implemented");
}

export async function runProbe(_o: Any): Promise<ProbeReport> {
  throw new Error("storage-probe: not implemented");
}
