// The published data base path on this origin (D-50, 2026-12-19): Netlify rewrites /data/* to the
// public bucket (netlify.toml). CSP connect-src in public/_headers is 'self' only (test/headers.test.ts).
export const DATA_BASE = "/data/";
// The same path on the live site, for the build step that prerenders /coverage (U6.12).
export const PUBLISHED_DATA_URL = new URL(DATA_BASE, "https://edgewatchlist.com").href;
