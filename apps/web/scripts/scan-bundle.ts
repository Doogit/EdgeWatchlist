// C24: find a service role key, a Supabase secret key or any SERVICE_ROLE name in bundle text.
// The build gate that applies it to dist/ is scan-bundle-cli.ts.
const JWT = /eyJ[A-Za-z0-9_-]{10,}\.(eyJ[A-Za-z0-9_-]{10,})\.[A-Za-z0-9_-]+/g;

export function scanText(text: string): string[] {
  const found = new Set<string>();
  for (const m of text.matchAll(JWT)) {
    try {
      const payload = JSON.parse(Buffer.from(m[1], "base64url").toString("utf8"));
      if (payload?.role === "service_role") found.add("service_role JWT");
    } catch {
      // Not a JWT payload; ignore.
    }
  }
  if (/sb_secret_[A-Za-z0-9_-]{8,}/.test(text)) found.add("sb_secret_ key");
  if (/service_role/i.test(text)) found.add("SERVICE_ROLE name");
  return [...found];
}
