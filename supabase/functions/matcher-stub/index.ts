// U0.9: proves the matcher runs inside an Edge Function. Ignores the request. Removed by U1.5.
import { run } from "./case.ts";

Deno.serve(() => new Response(JSON.stringify(run()), { headers: { "content-type": "application/json" } }));
