# Phase 3 verification: Supabase Storage CORS, cacheControl and egress (U3.1, docs pass)

Date read: 2026-12-04. Sections 1 to 4 are from public docs or source code and were not checked against the hosted project when written. Section 5 holds the hosted probe's results (2026-12-08); where they differ from sections 1 to 4, section 5 wins.

Egress measurement waits for the backfill (BG-FULLFILL).

## 1. CORS on public bucket object URLs

Question: what `Access-Control-Allow-Origin` does a public object URL return; can it be set per bucket or per project; does a preflight work for a GET with no custom headers?

- Docs: the Storage docs pages read (buckets fundamentals, CDN fundamentals, standard uploads) say nothing about CORS. I found no bucket-level or project-level CORS setting in the official docs.
- Unofficial: a Supabase GitHub discussion answer says "There are no CORS settings for hosted storage or general REST API" and that it "does 'origin':'*' by default". This is a community answer, not an official doc. It is about hosted Storage and the REST API in general, not about public object URLs, and the discussion was asking a different question (how to configure CORS for a bucket). It is the only evidence for `*`.
- Source code: `src/config.ts` in `github.com/supabase/storage` has no CORS setting. Self-hosted CORS is handled outside Storage (Kong, per third-party guides).
- Preflight: a plain GET with no custom headers is a "simple" request and needs no preflight. Whether OPTIONS works is not documented; the probe will record it.
- Answer so far: unconfirmed. One community answer suggests `*` and no per-bucket setting on hosted. Nothing official confirms it for object URLs.

Sources: https://supabase.com/docs/guides/storage/buckets/fundamentals ; https://github.com/orgs/supabase/discussions/35343 ; https://github.com/supabase/storage (`src/config.ts`).
Date read: 2026-12-04. Status: docs only when read; the hosted probe ran on 2026-12-08 (section 5 wins).

## 2. cacheControl, Cache-Control header, CDN and Smart CDN

Question: the upload option, its default, how it maps to the response header, whether the CDN honours it on Free, Smart CDN by plan, and how it interacts with replacing an object (`index.json`, short max-age) and with `upsert=false` write-once objects.

- Option: `cacheControl` is an optional upload file option. The JS reference lists it among the options and its example uses `cacheControl: '3600'`. The reference page does not state a default.
- Default in source: for multipart uploads, "cacheControl = cacheTime ? `max-age=${cacheTime}` : 'no-cache'". So a number N becomes `Cache-Control: max-age=N`; missing or empty becomes `no-cache`. For raw binary uploads the request `Cache-Control` header is passed through, default `no-cache`. (Source: `src/storage/uploader.ts`.) The client library may add its own default before the request; the probe must upload with the option set and unset, using the same client we will use in production.
- Risk for D-50's data-file string: on the multipart path the value is wrapped as `max-age=${cacheTime}`. A field value of `public, max-age=31536000, immutable` would likely become `max-age=public, max-age=31536000, immutable`, which is malformed. The publisher may need the raw-body path (the `Cache-Control` request header is passed through) or a bare number like `31536000`, which loses `public` and `immutable`. The probe must try both paths.
- Smart CDN doc: "The default TTL is typically set to 1 hour, which is generally a reasonable default value." The page does not say whether this is a browser or CDN TTL. It does not match the source default above, so the real default must be probed.
- Smart CDN plans: "automatically enabled for Pro Plan and above". Free does not get it automatically.
- Overwrite and CDN: with Smart CDN, the cache is "automatically invalidated" when an object is overwritten or deleted, with a delay of "up to 60 seconds". Browser caches are not invalidated; the page says browsers "may not refresh their cache for that asset". The docs say to shorten `cacheControl` for assets that change often.
- Free plan: the docs I read do not say whether the CDN honours `cacheControl` or invalidates on overwrite on Free. The uploads doc says the CDN "will take sometime to propagate the changes to all the edge nodes leading to stale content" and recommends uploading to a new path.
- CDN eviction: "A CDN can still evict your object from its cache if no one in a region has requested it for a while."
- Fit with D-50/D-53 (for the reader, not a decision): content-addressed files are write-once, so a long max-age is safe. `index.json` is replaced, so it needs a short max-age and is the file at risk of staleness on Free. The probe must measure how long a replaced object stays stale.

Sources: https://supabase.com/docs/reference/javascript/storage-from-upload ; https://supabase.com/docs/guides/storage/cdn/smart-cdn ; https://supabase.com/docs/guides/storage/cdn/fundamentals ; https://supabase.com/docs/guides/storage/uploads/standard-uploads ; https://github.com/supabase/storage (`src/storage/uploader.ts`).
Date read: 2026-12-04. Status: docs only when read; the hosted probe ran on 2026-12-08 (section 5 wins).

## 3. Egress

Question: Free plan egress quota; does cached CDN egress count separately; what happens at the limit?

- Quota: Free has 5 GB egress and 5 GB cached egress a month (pricing page and egress doc).
- Separate: "Cached and uncached egress have independent quotas and independent pricing."
- At the limit: the egress doc says you get a notification and are put in a "grace period"; restrictions clear at the start of the next billing cycle or on upgrade. The egress doc does not say how long the grace period lasts or what is restricted. It links to the Fair Use Policy (https://supabase.com/docs/guides/platform/billing-faq#fair-use-policy), read 2026-12-04. That page also gives no length: it says only "you receive a grace period before fair use policy applies." After the grace period, restrictions can include "Pausing projects", "Switching databases to read-only mode" and "Responding with a 402 status code for all API requests". Reader's note, not a decision: a 402 on API requests would stop the published files, so egress is worth watching; D-50 plans the measurement after the backfill (BG-FULLFILL). The pricing page does not say more.
- Other Free limits seen on the pricing page: 1 GB file storage, 50 MB max upload (pricing page, https://supabase.com/pricing, read 2026-12-04; one source only).
- Measurement: real egress per fetch is measured after the backfill (BG-FULLFILL), not in this pass.

Sources: https://supabase.com/docs/guides/platform/manage-your-usage/egress ; https://supabase.com/docs/guides/platform/billing-faq#fair-use-policy ; https://supabase.com/pricing .
Date read: 2026-12-04. Status: docs only when read; the hosted probe ran on 2026-12-08 (section 5 wins).

## 4. Overwrite with upsert=false

Question: what do the docs say about overwriting an object when `upsert` is false?

- Standard uploads doc: "the default behavior is to return a `400 Asset Already Exists` error." Setting `upsert: true` (or the `x-upsert: true` header) overwrites instead. The doc advises against overwriting where possible and suggests a new path.
- The JS reference does not state the `upsert` default or the error shape.
- Fit (reviewer's note, not a docs finding): write-once content-addressed files with `upsert=false` get a 400 on a repeat upload. A worker that retries must treat that as "already there" only after checking the content is the same. The probe should record the exact status and body.

Source: https://supabase.com/docs/guides/storage/uploads/standard-uploads ; https://supabase.com/docs/reference/javascript/storage-from-upload .
Date read: 2026-12-04. Status: docs only when read; the hosted probe ran on 2026-12-08 (section 5 wins).

## 5. Hosted probe results (2026-12-08, Free plan)

Run: `storage-probe.yml` run 48126089647 on `main`, 2026-12-08 18:46 to 18:48 UTC, against the hosted project (`<PROJECT_URL>` below), bucket `probe-cors-cache-20261208`. Script: `scripts/storage-probe.ts`, raw HTTP calls shaped like supabase-js. Every step's full headers are in the run's "Probe" step log and in its final `storage-probe: REPORT {...}` line. Object reads were anonymous, with `Origin: https://example.invalid`. Every object held `{}` except the replaced `with-cc.json`.

Headers seen on every response: `server: cloudflare`, `cf-ray`, and `cf-cache-status` on all but OPTIONS. **Responses from `<PROJECT_URL>` are served through Cloudflare, part of Supabase's own Storage CDN.** This is a fact about the host. The owner accepted it on 2026-12-09 and removed the hard "No Cloudflare" rule (dated lines on D-41 and D-50).

| Step | Request | Result |
|---|---|---|
| 1 | Create public bucket; read back | 200; read-back `public: true` |
| 2 | Upload 4 objects, `x-upsert: false`: `with-cc.json` (multipart `cacheControl` `60`), `data-cc.json` (multipart `cacheControl` `public, max-age=31536000, immutable`), `data-cc-raw.json` (raw body, `Cache-Control: public, max-age=31536000, immutable` request header), `no-cc.json` (no option) | 200 for all four |
| 3 | Upload `with-cc.json` again, `x-upsert: false` | HTTP 400; body `{"statusCode":"409","error":"Duplicate","message":"The resource already exists","code":"KeyAlreadyExists"}` |
| 4 | HEAD each object on `/storage/v1/object/public/...` | 200 for all four; `access-control-allow-origin: *`; `cache-control: private, no-cache` for **all four**, whatever was sent at upload; `cf-cache-status: DYNAMIC`; `etag` set; no `Age` |
| 5 | OPTIONS on `with-cc.json` with `Access-Control-Request-Method: GET` | 200; `access-control-allow-origin: *`; `access-control-allow-methods: GET,HEAD,PUT,PATCH,POST,DELETE,OPTIONS,TRACE,CONNECT`; `access-control-max-age: 3600` |
| 6 | HEAD `with-cc.json` again | Same as step 4 (`private, no-cache`, `DYNAMIC`) |
| 7 | Replace `with-cc.json` (multipart `cacheControl` `60`, `x-upsert: true`, new content), then GET every 10 s for 120 s | Replace 200. Every GET returned the new content (`changed: true` from second 0). Second 0: `cf-cache-status: MISS`; seconds 10 to 120: `HIT`. Every GET: `cache-control: public, max-age=60`, `x-smart-cdn: true`, `access-control-allow-origin: *`, same `etag`; no `Age` |
| 8 | Delete the 4 objects and the bucket; read back | Deletes 200. Object GET right after the delete: still 200, `HIT`; 10 s later: 400. Bucket lookup: 400. The workflow's cleanup step found no leftover marker |

What this settles:
- **CORS for a plain GET (section 1):** public object URLs return `Access-Control-Allow-Origin: *` on GET, HEAD and OPTIONS, and a preflight that asks only for method GET succeeds. A browser page can fetch a published file with a plain GET and no custom request headers.
- **Short cache for an index-like object (section 2):** a multipart upload with `cacheControl` `60` is served on GET as `cache-control: public, max-age=60`. The server adds `public`; the source reading in section 2 (`max-age=N`) missed that. This meets D-50's "index `max-age` 60 or less".
- **`upsert=false` repeat (section 4):** HTTP 400 with `"code":"KeyAlreadyExists"` (body `statusCode` "409"). The docs' "400 Asset Already Exists" has the right status but not the body. A retrying publisher should key on `KeyAlreadyExists`, then compare content.

What this does not settle (still open):
- **Conditional requests and reading `ETag` from a page script.** The preflight response had no `access-control-allow-headers`, and the GETs had no `access-control-expose-headers`. So a script cannot read `ETag`, and a script-set `If-None-Match` needs a preflight with `Access-Control-Request-Headers`, which the probe did not send. D-53 says the CLI fetches `index.json` with `ETag` and the browser page does the same. CORS does not touch the CLI. For the page, check this before U6 code sends conditional requests or reads `ETag` from script (the browser's own HTTP cache may still revalidate without script access).
- **Smart CDN on Free.** GETs carry `x-smart-cdn: true` on this Free project, while section 2's docs say Smart CDN is automatic only on Pro and above. Whether invalidation on overwrite works on Free is not shown.
- **The long-cache data-file string.** Step 4 used HEAD, and every HEAD returned `private, no-cache`, even for `with-cc.json`, whose GET later returned `public, max-age=60`. So HEAD does not show the stored `cacheControl`, and the probe never sent a GET to `data-cc.json` or `data-cc-raw.json`. Whether `public, max-age=31536000, immutable` survives (multipart or raw-body path) or gets mangled as section 2 feared is unknown. A follow-up probe must GET both data-file objects before the publisher (U3.5) picks an upload path.
- **Staleness after replacing a cached object.** The object was never served from the CDN cache before step 7 (only HEADs, all `DYNAMIC`), so the first GET was a cold MISS. Step 7 shows a fresh path read, not how long a cached `index.json` stays stale after a replace. `HIT` also continued at seconds 70 to 120, past `max-age=60`, with no `Age` header, so how the CDN revalidates is not visible. Step 8 hints that a deleted object leaves the cache within about 10 seconds, from one sample.
- **Egress** (section 3): waits for BG-FULLFILL, as planned.

## 6. Planned GET probe (U3.2, 2026-12-09)

Ran 2026-12-10 (section 7). U3.2 extends `scripts/storage-probe.ts`: after the step 4 HEADs it sends an anonymous GET to each of the four objects and logs the full headers (`4-get-<object>`), and the report's `dataGet` field gives the `Cache-Control` a GET returns for `data-cc.json` and `data-cc-raw.json` and whether it equals `public, max-age=31536000, immutable`. It still uses a throwaway `probe-*` bucket, not `published`. It runs on hosted only after U3.2 merges, through `gh workflow run storage-probe.yml` with the owner's approval on `supabase-prod`. Results go in a new dated section here; until then the long-cache data-file header stays open (section 5). Ran 2026-12-10: see section 7.

## 7. Hosted GET probe results (2026-12-10, Free plan)

Run: `storage-probe.yml` run 48353909556 on `main` at `0350677` (after U3.2), 2026-12-10 05:02 to 05:05 UTC, bucket `probe-cors-cache-20261210`, same uploads as section 5 step 2. New in this run: an anonymous GET of each object right after the step 4 HEADs (`4-get-<object>`). Full headers are in the run's "Probe" step log and its `storage-probe: REPORT {...}` line. The bucket and objects were deleted and read back as gone (`objectGone: true`, `bucketGone: true`).

| Object, upload path | `cache-control` on GET | `cf-cache-status` |
|---|---|---|
| `data-cc-raw.json`, raw body with `Cache-Control: public, max-age=31536000, immutable` request header | `public, max-age=31536000, immutable` | MISS |
| `data-cc.json`, multipart `cacheControl` `public, max-age=31536000, immutable` | `public, max-age=public, max-age=31536000, immutable` (mangled) | MISS |
| `with-cc.json`, multipart `cacheControl` `60` | `public, max-age=60` | MISS |
| `no-cc.json`, no option | `no-cache` | MISS |

Every GET also carried `x-smart-cdn: true`; every HEAD again returned `private, no-cache` and `DYNAMIC`, as in section 5.

Step 7 (replace `with-cc.json`, then GET every 10 s), now with the object already cached by the step 4 GET: seconds 0 to 50 returned the **old** content (`HIT`, old `last-modified`); second 60 returned the new content (`MISS`), then `HIT` with the new content to second 120.

What this settles:
- **The long-cache data-file header.** Uploading with a raw `Cache-Control` request header (a direct POST, as the probe sends it) stores and serves `public, max-age=31536000, immutable` exactly, as D-50 requires. The multipart `cacheControl` field is not usable for it: the server prefixes `public, max-age=` to whatever is sent, so it only works for a bare number of seconds (as `60` does). The publisher (U3.5) must upload data files with the raw-header path, or send a bare number and accept losing `immutable`. If U3.5 uses a client library's upload call, check what header that call actually sends, since it may build `Cache-Control` itself. A GET of each written data file is a cheap check that the header is right.
- **Staleness after replacing a cached `index.json`** (`with-cc.json` stands in for it). One sample: the object was cached about 2 seconds before the replace, served the old content until second 50 of the poll and the new content from second 60, so the CDN copy stayed stale for about 58 seconds, consistent with its remaining TTL. With `max-age=60`, this run cannot tell "no purge on overwrite" from "a purge that takes up to about a minute" despite `x-smart-cdn: true`; that stays open. HIT responses carry no `Age` header, so a browser that receives a HIT late in the CDN's TTL caches it for a further `max-age`: plan for up to about twice `max-age` of stale `index.json` in the browser page after a publish. The CLI's `fetch` keeps no HTTP cache, so for it the bound is provisionally the CDN's `max-age` (one sample; it depends on the open purge question).
- **HEAD is not evidence about GET.** Confirmed: HEAD returned `private, no-cache` for all four objects while GET returned what was stored.

Still open: whether an overwrite purges the CDN copy (above); whether the CDN honours the one-year TTL for data files (no data file was seen as a HIT; correctness does not depend on it, because data files are content-addressed and never replaced); conditional requests and reading `ETag` from a page script (section 5); and egress (section 3).

## Hosted probe plan for Lane B (done 2026-12-08)

A Lane B HQ step runs this. It needs K-GO for the two steps that create and delete a bucket. Use a placeholder for the project URL. Put no keys in any log or doc; the service key comes from the environment in the step and is never echoed.

Placeholders: `<PROJECT_URL>` (the project's `https://<ref>.supabase.co`), `<PROBE_BUCKET>` (for example `probe-cors-cache-YYYYMMDD`).

1. (K-GO) Create a public bucket `<PROBE_BUCKET>`. Read back that it exists and is public.
2. Upload these objects with `upsert=false`: `with-cc.json` with `cacheControl` set to `60` (the index-like case; D-50 says index `max-age` 60 or less); `data-cc.json` with `cacheControl` set to `public, max-age=31536000, immutable` (the exact D-50 string) through the multipart path; `data-cc-raw.json` with the same string sent as the `Cache-Control` request header on a raw-body upload; and `no-cc.json` with the option unset. Record, for both data-file objects, whether `public` and `immutable` come back unchanged or mangled in the `Cache-Control` response header. Use the same client and call shape the publisher will use. Content is a dummy `{}`.
3. Upload `with-cc.json` again with `upsert=false`. Record the status and body (expect a 400 "already exists" per the docs).
4. Fresh-object headers. For each of `with-cc.json`, `data-cc.json`, `data-cc-raw.json` and `no-cc.json`, run `curl -sI -H "Origin: https://example.invalid" "<PROJECT_URL>/storage/v1/object/public/<PROBE_BUCKET>/<OBJECT>"` once. Record the full response headers: `Access-Control-Allow-Origin`, `Cache-Control`, `Age`, `ETag`, and any cache status header that appears (such as `cf-cache-status`, if present).
5. `curl -si -X OPTIONS -H "Origin: https://example.invalid" -H "Access-Control-Request-Method: GET" "<PROJECT_URL>/storage/v1/object/public/<PROBE_BUCKET>/with-cc.json"`. Record status and headers.
6. Repeat the step 4 curl on `with-cc.json` once more and record `Age` and any cache status header (to be observed).
7. Replace and poll, last. Upload `with-cc.json` with `upsert=true` and different content. Then GET it every 10 seconds for 2 minutes and record when the new content appears, plus `Cache-Control`, `Age` and any cache status header (such as `cf-cache-status`, if present) each time.
8. (K-GO) Delete all four objects and the bucket. Read back the deletion: a GET on the public object URL must return not found, and a bucket lookup (`GET <PROJECT_URL>/storage/v1/bucket/<PROBE_BUCKET>`, which is not anonymous) must return not found. The service key for that call comes from the environment and is never echoed. Log the action with its read-back.
9. Write the recorded headers, with the date and the plan (Free), into this file under a new dated section. Then, and only then, D-50's verify markers can be reviewed by the owner.

Not done in the probe: egress measurement (waits for BG-FULLFILL).

## Local probe (optional, Lane B stack slot)

The local Supabase stack can run steps 2, 3, 4 and 5 against `http://127.0.0.1:54321`. This shows only what the Storage service itself returns for origin and cache headers. The hosted CDN is not in the path, so it proves nothing about CDN cache status headers, Smart CDN, invalidation delay or egress. Record any result as "local only" and never as a hosted result.
