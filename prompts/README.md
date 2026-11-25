# Phase prompts

Not written yet, on purpose. Each prompt names tables, endpoints and feed fields, so they are written after the review of `docs/ARCHITECTURE.md` and the Proposed entries in `docs/DECISIONS.md`.

Planned, one per roadmap phase:

| File | Phase |
|---|---|
| `phase-0-repository.md` | Repository, CI, catalog seed |
| `phase-1-ingestion.md` | CVE List, KEV, EPSS into Postgres |
| `phase-2-catalog-identity.md` | Alias resolution and catalog review |
| `phase-3-watchlists-matching.md` | Guest watchlists API and the worker |
| `phase-4-priority-feeds.md` | Priority rules, JSON and RSS feeds |
| `phase-5-web-app.md` | Web app |
| `phase-6-kit.md` | User-side scripts |
| `phase-7-hardening-launch.md` | Limits, monitoring, accuracy harness, launch |

Each will follow the implementation template (context, scope, constraints, steps, verification, exit criteria from `docs/ROADMAP.md`), with a separate verification prompt where a phase has evidence to gather.
