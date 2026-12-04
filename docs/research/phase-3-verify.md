# Phase 3 verification: Supabase Storage CORS, cacheControl and egress (U3.1, docs pass)

Date read: 2026-12-04. Every result below is from public docs or source code. **Nothing here was checked against the hosted Supabase project.** Each result has status "docs only; hosted probe pending (Lane B, K-GO)".

**D-50's verify markers stay until the hosted probe has run. This doc does not remove them.** DECISIONS is not edited here. Egress measurement waits for the backfill (BG-FULLFILL).

## 1. CORS on public bucket object URLs

Question: what `Access-Control-Allow-Origin` does a public object URL return; can it be set per bucket or per project; does a preflight work for a GET with no custom headers?

- Docs: the Storage docs pages read (buckets fundamentals, CDN fundamentals, standard uploads) say nothing about CORS. I found no bucket-level or project-level CORS setting in the official docs.
- Unofficial: a Supabase GitHub discussion answer says "There are no CORS settings for hosted storage or general REST API" and that it "does 'origin':'*' by default". This is a community answer, not an official doc. It is about hosted Storage and the REST API in general, not about public object URLs, and the discussion was asking a different question (how to configure CORS for a bucket). It is the only evidence for `*`.
- Source code: `src/config.ts` in `github.com/supabase/storage` has no CORS setting. Self-hosted CORS is handled outside Storage (Kong, per third-party guides).
- Preflight: a plain GET with no custom headers is a "simple" request and needs no preflight. Whether OPTIONS works is not documented; the probe will record it.
- Answer so far: unconfirmed. One community answer suggests `*` and no per-bucket setting on hosted. Nothing official confirms it for object URLs.

Sources: https://supabase.com/docs/guides/storage/buckets/fundamentals ; https://github.com/orgs/supabase/discussions/35343 ; https://github.com/supabase/storage (`src/config.ts`).
Date read: 2026-12-04. Status: docs only; hosted probe pending (Lane B, K-GO).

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
Date read: 2026-12-04. Status: docs only; hosted probe pending (Lane B, K-GO).

## 3. Egress

Question: Free plan egress quota; does cached CDN egress count separately; what happens at the limit?

- Quota: Free has 5 GB egress and 5 GB cached egress a month (pricing page and egress doc).
- Separate: "Cached and uncached egress have independent quotas and independent pricing."
- At the limit: the egress doc says you get a notification and are put in a "grace period"; restrictions clear at the start of the next billing cycle or on upgrade. The egress doc does not say how long the grace period lasts or what is restricted. It links to the Fair Use Policy (https://supabase.com/docs/guides/platform/billing-faq#fair-use-policy), read 2026-12-04. That page also gives no length: it says only "you receive a grace period before fair use policy applies." After the grace period, restrictions can include "Pausing projects", "Switching databases to read-only mode" and "Responding with a 402 status code for all API requests". Reader's note, not a decision: a 402 on API requests would stop the published files, so egress is worth watching; D-50 plans the measurement after the backfill (BG-FULLFILL). The pricing page does not say more.
- Other Free limits seen on the pricing page: 1 GB file storage, 50 MB max upload (pricing page, https://supabase.com/pricing, read 2026-12-04; one source only).
- Measurement: real egress per fetch is measured after the backfill (BG-FULLFILL), not in this pass.

Sources: https://supabase.com/docs/guides/platform/manage-your-usage/egress ; https://supabase.com/docs/guides/platform/billing-faq#fair-use-policy ; https://supabase.com/pricing .
Date read: 2026-12-04. Status: docs only; hosted probe pending (Lane B, K-GO).

## 4. Overwrite with upsert=false

Question: what do the docs say about overwriting an object when `upsert` is false?

- Standard uploads doc: "the default behavior is to return a `400 Asset Already Exists` error." Setting `upsert: true` (or the `x-upsert: true` header) overwrites instead. The doc advises against overwriting where possible and suggests a new path.
- The JS reference does not state the `upsert` default or the error shape.
- Fit (reviewer's note, not a docs finding): write-once content-addressed files with `upsert=false` get a 400 on a repeat upload. A worker that retries must treat that as "already there" only after checking the content is the same. The probe should record the exact status and body.

Source: https://supabase.com/docs/guides/storage/uploads/standard-uploads ; https://supabase.com/docs/reference/javascript/storage-from-upload .
Date read: 2026-12-04. Status: docs only; hosted probe pending (Lane B, K-GO).

## Hosted probe plan for Lane B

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
