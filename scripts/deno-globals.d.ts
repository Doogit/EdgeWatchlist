// desc-check imports the CLI's sync() (packages/cli/src/sync.ts), whose module graph names the Deno global in code
// that only diskStore() runs. Node never runs that code here (memoryStore() only); this declaration lets tsc check it.
// biome-ignore lint/suspicious/noExplicitAny: typecheck-only stand-in for the Deno namespace
declare const Deno: any;
