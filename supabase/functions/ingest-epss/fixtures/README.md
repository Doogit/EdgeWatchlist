# ingest-epss fixtures

- `epss-response.json`: a real answer of FIRST's EPSS API, recorded 2026-12-04 06:23 UTC:
  `GET https://api.first.org/data/v1/epss?cve=<10 ids>&limit=50`. Nine of the ten ids are scored;
  CVE-2026-87887 has no score and is absent. Rows are not in request order. Numbers are strings
  with 9 decimals. Re-serialised with 2-space indent; values are unmodified.
