export function run(_args: string[]): Promise<number> {
  throw new Error("not implemented");
}

if (import.meta.main) {
  Deno.exit(await run(Deno.args));
}
