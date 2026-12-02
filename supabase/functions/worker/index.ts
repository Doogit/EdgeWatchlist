// U1.5 worker Edge Function. STUB from the test stage: the build stage wires
// handle() and runWorker() to supabase-js (service role from the function's env)
// and removes matcher-stub. Needs `[functions.worker] verify_jwt = false` in config.toml.
Deno.serve(() => {
  throw new Error("not implemented");
});
