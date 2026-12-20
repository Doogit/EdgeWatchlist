// The published data base path on this origin (D-50, 2026-12-19): Netlify rewrites /data/* to the
// public bucket (netlify.toml). CSP connect-src in public/_headers is 'self' only (test/headers.test.ts).
export const DATA_BASE = "/data/";
