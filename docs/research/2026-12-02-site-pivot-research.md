# Site pivot research: page design, delivery, MSP workflow, priority, positioning, EOL and workaround data

Gathered 2026-12-02. Public pages and web search only. No accounts were created.

## What this covers and how it was gathered

Seven web research agents wrote notes on 2026-12-02. Each covers one question behind the site pivot: how comparable sites are built, how to deliver data to AI tools and MSP tools, how MSP techs triage edge CVEs, how to rank priority, how to position the home page, where end-of-life data comes from, and where workaround and upgrade-target data comes from.

Read this with care. Many claims rest on search-result summaries, not full page reads. Several fetches went through a tool that summarises each page with a small model, so quotes are as that tool returned them. Reddit was read only through a third-party archive. Where an agent could not confirm something, the marker "not confirmed" is kept. Nothing here has been checked against a primary source by the author of this document. Section 8 lists what needs that check before a decision depends on it.

Where this document and `docs/DECISIONS.md` disagree, DECISIONS wins.

## 1. Site teardown: tldrcve and OpenCVE (r1)

Fetched 2026-12-02. Word counts for tldrcve sections are the fetch tool's estimates (not confirmed exact).

### 1.1 tldrcve.com

Home page, top to bottom (https://tldrcve.com/):

- Nav: All CVEs, Incidents, Safe versions, Weekly, How we rate.
- H1 "CVEs in plain English". Subhead: "The vulnerabilities and attacks everyone's panicking about." Then the question: are you affected, what to do?
- Search box ("Search all CVEs") and "Browse all CVEs".
- "Latest": 6 cards with product name, date, plain summary and a short action tag ("Patch now if...", "Next cycle").
- "Coming up": dated events (CISA deadlines, Patch Tuesday, browser, Oracle and PHP releases), with links to the weekly review (/week/2026-w48/).
- "The scare-o-meter": 4 levels: Shrug, Keep an eye on it, Check today, Drop everything.
- Footer: RSS feeds (/feed.xml, /incidents/feed.xml, /all/feed.xml), X @tldrcve, "every claim is sourced", GitHub link for corrections, maker credit (@s_streichsbier on X, no organisation).

Other facts:

- Funding: not stated.
- LLM use: NOT stated anywhere fetched (home, /how-we-rate/, CVE pages).
- No API, newsletter or MCP mentioned. No About page.
- Cadence: no fixed schedule. Each page has a changelog. "Facts move fast in the first days." Pages show "updated 2 Dec".
- /cves/ lists 67 entries (the header says 58, which is inconsistent). Slugs sit at the root, for example /citrix-netscaler/.
- Edge-ish entries: /citrix-netscaler/, /cisco-expressway/, /php2shell/ (PAN-OS mention), /checkpoint-gt13/, /juniper-ssr-conductor/, /synology-dsm/.
- No Fortinet, SonicWall, Ivanti or WatchGuard entries on the list. Entries are curated "stories", not every CVE.
- /versions/ "Latest safe versions": 54 products. Filter "All (54)" and "No fix yet (23)". Each product lists release lines with the newest fixed build in bold or "No fix", plus a "checked" date. Subtitle: "...every bug we cover fixed... As far as we know."

How they rate (https://tldrcve.com/how-we-rate/):

- CVE scare-o-meter levels: Shrug, Keep an eye on it, Check today, Drop everything.
- Verdict labels: Patch now, Patch now if..., Next cycle, Watching.
- Scored mainly on attacks seen in the wild, CISA KEV listing, public exploit code, works without login, and how common the setup is. "A scary CVSS score on its own doesn't move it."
- Incidents have a separate 4-level scale (Minor to Severe) and a yes/partly/no checklist with sources.
- Disclaimers: "We show you how to check. We never tell you you're safe." "We get things wrong sometimes."

CVE page section headings (the same on citrix-netscaler, cisco-expressway and usb2shell):

| # | Section | Notes |
|---|---|---|
| 1 | Title, verdict badge ("Patch now" or "Next cycle"), one-line status ("Exploited since September") | |
| 2 | TL;DR | about 40 to 50 words |
| 3 | More details | about 35 to 150 words; timeline |
| 4 | How scary is it? | about 30 to 45 words; 4 yes/no checks including KEV with date added, plus the scare-o-meter |
| 5 | Are you affected? Only if all are true | about 170 to 300 words; 3 to 5 numbered conditions, sometimes a command to check |
| 6 | What to do | about 260 to 400 words; 3 to 5 numbered bold-headed steps: update; "Can't update yet? Limit X"; check for break-in with IOCs or grep; "Why it isn't Patch now" on low-urgency pages |
| 7 | "Latest safe versions checked <date>" box | per release line, bold newest build, link to /versions/ |
| 8 | Sources (10 to 15, dated) and changelog | |
| 9 | Footer | follow on X or RSS, "every claim is sourced", corrections |

- No CVSS in the body (only in the sources list; Red Hat and Ubuntu ratings are mentioned in text). KEV is shown as a yes/no check with a date. EPSS is never shown.
- Example pages: https://tldrcve.com/usb2shell/ , https://tldrcve.com/citrix-netscaler/ , https://tldrcve.com/cisco-expressway/

Verbatim examples:

- "Anyone who can reach a Citrix NetScaler ADC or Gateway can run commands on it, no login, and default setups are affected." (https://tldrcve.com/citrix-netscaler/)
- "A secret built into Cisco Expressway lets anyone who can reach a cluster run commands as root, no login." (https://tldrcve.com/cisco-expressway/)
- From usb2shell: "A Linux kernel bug lets a rigged USB device, once plugged in, get commands run as root; no login or click needed."

Reading level: short declarative sentences, with no jargon beyond "root" and no "RCE". This is the agent's judgement from 3 quotes. It was not measured.

### 1.2 opencve.io

Home page, https://www.opencve.io/ (via a fetch summary; hero text is partly paraphrased by the tool, so wording is marked verbatim only where quoted):

- Nav: Product (CVE Explorer, AI Enrichment, Remediation Tracking, Automations), Use Cases, For Whom, Resources, Pricing, Sign in. Button "Start for free".
- Hero H1: "Turn CVE noise into actionable vulnerability intelligence customized for your business." Subhead begins "OpenCVE helps security teams explore, enrich, and track vulnerabilities from NVD, MITRE, CISA, Redhat" ... "and other trusted sources in one place." Four bullets (customised prioritisation, remediation plan, free trial, setup in 60 seconds). CTA "Start for free" and "No credit card required". A dashboard screenshot sits beside it.
- Social proof: "4000+ organizations use OpenCVE". Stat line: 400k+ CVEs, 46k+ vendors, 245k+ products.
- Challenge section "More vulnerabilities. Less time to decide": 3 pains (noise, no context, fragmented follow-up).
- Benefits (3 points, including "reducing MTTD by up to 6 hours") and a second CTA.
- 4 feature cards (Explore 350k+ CVEs, Understand impact with AI enrichment, Track remediation, Automate), then one block each with a screenshot:
  - CVE Explorer.
  - AI Enrichment (Impact, Affected Systems, Risk and Exploitability (CVSS, EPSS, KEV), Recommended Actions).
  - Remediation Tracking (statuses In analysis, Mitigation planned, Remediating, Risk accepted).
  - Automation (email, webhooks, Slack, Jira).
- Audience cards: Enterprise, MSSP, Product Security. Closing CTA. FAQ (free plan, billing via Paddle, quotas, on-prem).
- "Live Database" block: vendor shortcuts, quick searches (Recently added, CVEs in KEV, Log4Shell), "Browse all vulnerabilities".
- Footer: logo, GitHub and LinkedIn, Product, Resources and Company columns, Amber Security SAS, Privacy, Terms, About, Cookies.
- The hero is sales-led for security teams. The browse-without-login database is pushed to the very bottom.

Logged-out CVE page, https://app.opencve.io/cve/CVE-2024-21762 :

- Header: API Docs, What's New, Sign in, Register. Menu: CVEs, Insights, Vendors & Products, Weaknesses, Statistics.
- Title line with publish date, CVSS 9.6 Critical, EPSS 85.7%, KEV Listed.
- Anchors: Overview, Analysis, Affected products, Remediation, Tracking, Advisories, Metrics, References, History.
- Overview is the full description. Analysis says "No analysis available yet." (AI analysis was not shown on this CVE).
- Affected products has source panels (CVE record, NVD configs, Red Hat, OpenCVE enrichment) plus a vendor and product table with version ranges.
- Remediation shows vendor solution upgrade targets. Tracking is gated behind sign-in.
- Also: Metrics (CVSS, KEV, EPSS, SSVC), References, History, Subscribe buttons, Weaknesses, Sources with JSON viewers.
- Noted discrepancy: the page shows 9.6, the embedded NVD data shows 9.8.

Vendor and product list, https://app.opencve.io/cve/?vendor=fortinet&product=fortios :

- Left "Quick searches" panel: Prioritization (KEV, EPSS, critical and high CVSS), Recent activity, Vendors & products, Vulnerability types, User tags.
- Result count 296, Query Builder, Export CSV.
- Rows show CVE ID, title or description, CVSS, EPSS %, KEV, products, Updated date.
- List and search are visible logged out.

AI Enrichment (https://www.opencve.io/product/ai-enrichment ; https://blog.opencve.io/posts/opencve-ai-cve-analysis/):

- Claims it "automatically analyzes every incoming CVE using a trained AI model".
- Sections: Impact, Affected Systems, Risk and Exploitability, Recommended Actions (generated when the vendor gives none).
- Example: a Firefox CVE with a WebRTC workaround.
- The model is not named. No accuracy metrics, no human-review statement, no disclaimer on that blog post.
- Earlier enrichment (https://blog.opencve.io/posts/introducing-opencve-enrichment/) infers vendor and product pairs with confidence scores via "an internal LLM". About 30% of 2025 CVEs were reported enriched (search snippet, not independently checked). Cloud-only.

MCP and llms.txt:

- https://www.opencve.io/llms.txt returned 404.
- No MCP found on the home page or in search (not confirmed absent).
- API docs exist (/developers/api, docs.opencve.io; "API Docs" in the app nav).

### 1.3 Peers (only those the agent could read)

- CVE Details, https://www.cvedetails.com/cve/CVE-2024-21762/ : the title carries an "[Actively Exploited]" tag. Metadata table. CVSS and "remotely exploitable". A dedicated KEV section (date added, due date, ransomware use, required action). Affected products list. "Solution" with per-line upgrade targets. No AI text, no EPSS shown. Teaches: exploited tag in the title, KEV block with due date.
- CISA KEV, https://www.cisa.gov/known-exploited-vulnerabilities-catalog : filters (date added, vendor or project, CVE), sort by due date. Each entry has a vendor and product heading, name, description, CWEs, ransomware flag, date added, due date, required action, and notes with vendor advisory links. CSV, JSON, JSON Schema and email subscription. Teaches: vendor and product first heading, downloadable full files.
- ManageEngine advisories (MSP products) use sentence form "fixed in version X" and "affects versions N and below" (search snippets only). A good plain-language affected range.
- Vulners: fetch blocked (403). Its AI-enhanced text on withdrawn CVEs is criticised (see 1.5).
- Not confirmed or could not read: cvefeed.io (403), cve.icu (DNS fail), cvecrowd, vulmon, SecAlerts (no results), Feedly, runZero (404), GreyNoise, VulnCheck.

### 1.4 Pattern ranking

Observed on the pages read. Small sample.

| Rank | Pattern | Seen on |
|---|---|---|
| 1 | Fixed-in or safe version up front or in a dedicated box | tldrcve (all 3), CVE Details, OpenCVE Remediation, ManageEngine |
| 2 | KEV or exploited-in-the-wild signal near the top | tldrcve, CVE Details (title tag), OpenCVE header, CISA |
| 3 | Link to vendor advisory or sources | all sites; tldrcve numbers and dates them |
| 4 | One-line verdict or urgency label | tldrcve (Patch now, Next cycle); no equivalent on OpenCVE or CVE Details |
| 5 | Version ranges as a structured table versus words | table: OpenCVE, CVE Details; words: tldrcve ("older than the fixed build"), ManageEngine |
| 6 | Numbered "Are you affected? Only if all are true" conditions with a check command | tldrcve only |
| 7 | Workaround or "can't patch yet" step, and "check for break-in" step | tldrcve; OpenCVE only in AI text |
| 8 | Due date or required action | CISA, CVE Details |
| 9 | Own "checked on <date>" freshness stamp | tldrcve only |

Severity: tldrcve deliberately hides CVSS. The others lead with CVSS (plus EPSS on OpenCVE).

### 1.5 LLM-text accuracy

- Open WebUI docs, https://docs.openwebui.com/security/supply-chain-security/ai-summaries-of-rejected-cves : Vulners ("AI enhanced") and BaseFortify generate summaries and remediation for WITHDRAWN CVEs. The page recommends: check state first, generate nothing for rejected records, expose state as a structured field. Relevant to D-47 ("withdrawn is published as withdrawn").
- Search-result summaries (not primary-checked):
  - A study of a fine-tuned model found hallucinations mostly in affected versions, fix versions and component names (arXiv 2502.15932).
  - ChatGPT wrote plausible advisories for 97% of invented CVE IDs.
  - JFrog reported 54 of 55 SQLite advisories looked LLM-fabricated (secondary write-up https://dev.to/lucioliu/54-advisories-looked-ai-fabricated-some-still-reached-the-cve-pipeline-4664).
- Searches for Reddit, HN or Mastodon complaints about tldrcve or OpenCVE AI found nothing. Not confirmed that any exist.
- Take-away from the notes: versions are where LLMs err, which is the part our matcher decides deterministically.

## 2. AI-era delivery of vulnerability intelligence (r2)

Method: web search plus 3 page fetches (MCP spec blog, Syncro post, Arize eval). Most claims come from search-result summaries, not full page reads. Marked "not confirmed" where no primary source was seen. Source age is given in brackets.

### 2.1 Existing vulnerability-intel MCP servers

- VulnMCP (github.com/vulnerability-lookup/VulnMCP): CIRCL-linked (Vulnerability-Lookup project, AGPL-3.0). FastMCP, Python 3.10+, Poetry, runs local (stdio, via `claude mcp add ... poetry run vulnmcp`). Default backend https://vulnerability.circl.lu (env VULNMCP_LOOKUP_URL). Tools listed: search_vulnerabilities, get_vulnerability, list_kev_entries, list_gcve_references, classify_severity. Close to official for CIRCL. Date and star count not confirmed. [Glama listing and LinkedIn post, 2026, exact date not seen]
- mukul975/cve-mcp-server: hobby or community. 27 tools over 21 APIs (NVD, EPSS, CISA KEV, VulnCheck, OSV, ATT&CK, etc.). Several no-key tools. Listed on mcpservers.org and Glama. Stars not confirmed. [2026 listings]
- badchars/cve-mcp: community. 23 tools: NVD, EPSS, KEV, GitHub Advisory, OSV, optional VulnCheck and Vulners keys. [Glama, 2026]
- MrBridge "Vulnerability Intelligence MCP" (Apify): OSV and NVD, 10 read-only tools. Community.
- Docker Hub MCP catalog has "vuln-nist-mcp-server" (NVD REST wrapper). Community.
- Cyreslab-AI CIRCL CVE Search MCP (mcp.so): community.
- Tenable: official, vendor-hosted HTTP MCP for Hexa AI (Tenable API keys). Security Center ships an MCP server. Tenable One OT Exposure has one at a /mcp path. Tenable Exchange also lists non-official ones with no SLA. The Tenable SC MCP did not support the stateless flow of newer Claude Code (2.1.276+). [docs.tenable.com, 2026]
- IANS launched a cybersecurity-research MCP server on 2026-07-15 via Claude. Not CVE-specific. [businessnewsthisweek, Jul 2026]
- Not found in the searches (not confirmed either way): official MCP servers from Shodan, GreyNoise, Censys, runZero, VulnCheck, Vulners, Wiz, Snyk, Fortinet, Palo Alto, Cisco. No OpenCVE MCP found.
- Pattern: nearly all CVE MCPs are thin wrappers over live NVD, OSV, KEV and EPSS APIs. None found that match a user's own device inventory against firmware versions. The notes say that gap is what this product fills.

### 2.2 State of MCP, late 2026

- Spec 2026-07-28 was released 2026-07-28 (fifth release). Changes: stateless core (initialize handshake and Mcp-Session-Id removed), server/discover optional, Streamable HTTP needs Mcp-Method and Mcp-Name headers, legacy HTTP+SSE deprecated with a 12-month offramp, ttlMs and cacheScope caching, formal extensions (Tasks, MCP Apps, Enterprise Managed Auth), DCR deprecated in favour of Client ID Metadata Documents, Roots, Sampling and Logging deprecated. SDKs: TS, Python, Go and C# ready; Rust beta. [blog.modelcontextprotocol.io/posts/2026-07-28/, fetched, 4 months old]
- Stewardship: MCP and Agent Skills are both under the Agentic AI Foundation (Linux Foundation). [anthropic.com/news donating-agent-skills..., search summary]
- stdio local servers are a normal, supported pattern in Claude Desktop and Code, Cursor, VS Code and Gemini CLI (Gemini CLI support not directly verified this session).
- ChatGPT: custom connectors are remote HTTPS only (SSE or Streamable HTTP). Developer Mode is needed. Plus and Pro are read-only; Business, Enterprise and Edu are read-write. OAuth only, no API keys. Local stdio works only via an enterprise tunnel (Zuplo, mid-2026; verify against OpenAI help). Copilot and Gemini: not confirmed.
- Packaging: .mcpb (renamed from .dxt on 2025-09-11, now in the MCP project; a zip with manifest.json; double-click install in Claude Desktop). BUT current Claude docs say desktop-extension directory listings are deprecated and the directory no longer takes MCPB submissions. Local servers should be shipped inside a plugin, and remote servers are preferred for the directory. [claude.com/docs/connectors/building/mcpb, 2026; conflicts with a 2026-03-16 support article] Manual .mcpb install is still described as working.
- Official MCP registry: exists as a preview catalog and API per the MCP blog. Current status and any link to .mcpb not confirmed.
- One binary as CLI plus MCP server is common.
  - Go: coilysiren/cli-mcp (`app mcp serve`, stdio or Streamable HTTP), sammcj/mcp-devtools.
  - Rust: clap-mcp (`myapp --mcp`), argot-cmd, librebar.
  - Deno: phughesmcr/deno-mcp-template (stdio and HTTP, `deno compile` native binary).
  - So an `edgewatch mcp` stdio subcommand in a deno-compiled binary is feasible. The official TS MCP SDK runs in Deno (not separately verified for `deno compile`).
  - Gotcha: stdout is the JSON-RPC channel, so logs must go to stderr.

### 2.3 Privacy angle

- Consistent guidance: a local MCP server does not keep data local if the client is a hosted model. Tool results go to the provider. The Copilot Money MCP privacy policy, Metabase docs and NotePlan docs say this explicitly. The Matomo FAQ advises checking the DPA, training use and retention. Local-model setups (Qwen3 via local MCP; Splunk docs with Ollama) are documented as the way to keep data in-house. [various, 2026]
- No security-tool example found that warns about this specifically for inventory. The notes see an opportunity: ship a documented "what leaves your machine" table, a `--redact` or hostname-hashing output mode for the MCP tools, and a local-model recipe (Ollama plus stdio MCP).
- Design implication in the notes: MCP tool results should return only what the model needs (counts, CVE IDs, fix versions), with client names off by default or aliased.

### 2.4 MCP vs CLI vs skills (2026 practitioner views)

- For CLI: "MCP is dead, long live the CLI" (Eric Holmes, 2026-02-28, top of HN). Armin Ronacher reportedly moved to skills. A DEV post cites ScaleKit-style numbers (CLI about $3.20 per 10k calls and 100% reliability, versus MCP about $55 and 72%) [secondary, unverified].
- Against: a Smithery benchmark reported raw MCP at 506,970 tokens versus CLI 711,555 for 12 tasks (via Nordic APIs, unverified). Stacklok says security, credential surface, auditability and multi-user governance favour MCP.
- Arize eval (May 2026, fetched; Opus 4.6, GitHub tasks, 500 trials): correctness about equal (0.83 to 0.85) across MCP, skills and bare shell. MCP cost more than 6x and was about 5x slower on the hardest tier. Skills stayed in allowed tools more than 99% of the time. Conclusion: CLI for local developer flows with known tools and pre-configured auth; MCP for remote, proprietary, consumer-facing use with OAuth and governance. Caveat: GitHub's MCP is a thin REST wrapper. Also: unfamiliar CLIs need a skill or MCP because the model has no pretraining on them. That applies to ours.
- Layered view (several posts): skills teach, CLI and MCP execute; skills can route to either.
- Agent Skills: SKILL.md bundles, published Dec 2025, adopted by Claude, Codex, Cursor, Copilot, VS Code, Gemini CLI, JetBrains and others. Anthropic claims 70+ platforms (vendor claim; other sources say 16+ to 30+). Donated to AAIF. Security: reports of malicious skills (count unverified).
- llms.txt: an Ahrefs study (June 2026, 137K sites) found 97% of llms.txt files got zero requests in May 2026. The fetches that did occur are mostly non-AI bots. Coding agents (Claude Code, GPTBot) are the clearest real readers. Google says it ignores it. Low value, but it costs one file.
- OpenAPI, JSON Schema, RSS, Atom, JSON Feed and webhooks: no 2026-specific evidence gathered. Not confirmed.

### 2.5 MSP tooling

- Syncro: official MCP server, GA 2026-08-11, all plans. Works in Claude (Connectors), ChatGPT and Copilot. Permission-bound. Ticket create and assign, reports, queues, billing. Hosted or local not stated. [community.syncromsp.com, fetched]
- NinjaOne: Katana AI and MCP server announced 2026-10-13, role-based permissions. [helpnetsecurity, ninjaone.com/press]
- N-able: MCP server for N-central and N-sight announced 2026-04-13, with the N-zo assistant; model choice. [itbrief, financialcontent]
- Kaseya: first-party MCP servers and skills for Autotask, Datto RMM and IT Glue. Public early access page dated 2026-11-17. [kaseya.com]
- ConnectWise: only community MCPs, plus a Zapier MCP connector for Manage. zofiQ acquisition (Jan 2026, secondary). No official MCP confirmed. HaloPSA and Atera: only community MCPs found. Atera has AI Copilot in all plans (2026, secondary). Vendor status may have changed.
- N-able added Rewst and HaloPSA integrations (press release, date not seen). Rewst has CISA and Microsoft vulnerability update automations and ConnectWise PSA ticket lookups. n8n workflows combining CISA KEV with Defender exist (MS Tech Community post; no ticket step).
- Not confirmed: which input format (email parse, REST, webhook or CSV) each PSA handles most easily.
- General knowledge only: REST APIs exist for all the big PSAs. Rewst, n8n, Zapier and Power Automate sit on top of them.
- Inference, not sourced: the lowest-effort way to reach a PSA is a stable static JSON or RSS feed that n8n, Rewst or Power Automate polls, then creates tickets through the PSA's own connector. Since the PSA MCPs now exist, an agent can also hold both the edgewatch MCP and the PSA MCP and create tickets itself.

### 2.6 Standards

- CSAF 2.1: still a committee specification draft (CSD02, 2026-02-25). Adds product_version_range (Red Hat says it will plan support after the standard publishes). CSAF 2.0 is the shipping version.
- Cisco publishes CSAF 2.0 at cisco.com/.well-known/csaf/ with provider-metadata.json (2026 files seen). Fortinet, Palo Alto and Juniper: no CSAF feed found in two searches (Fortinet PSIRT is an HTML list plus CVE records). NCSC-NL republishes some Fortinet advisories as CSAF. Not confirmed absent. (See section 7.3 for later probing of these feeds.)
- VEX: an OpenSSF report (2026-01-08) says adoption is inconsistent. Cisco is moving to CSAF VEX. Grype and Trivy ingest OpenVEX (validated Trivy 0.68.2, Grype 0.109.1, Mar 2026), but these are for container and package scanning, not device firmware.
- OSV: scoped to open-source packages. Ranges use introduced and fixed events. No firmware guidance found. Grype and Trivy firmware consumption not confirmed.
- CVE JSON 5.x: the source the product already uses (CNA affected). KEV and EPSS are public feeds (CISA KEV JSON, EPSS CSV); not researched in detail in this pass. STIX and TAXII: not researched.
- Reading in the notes: no standard has consumer tooling that matches device firmware inventories to versions without custom code. CSAF (with CVRF-era Cisco) is the only one with vendor publication for network gear. Publishing a CSAF 2.0 VEX-profile or OpenVEX export is a possible later interop add. The adoption benefit is unproven.

### 2.7 Ranked delivery options (local-first, one maintainer)

| # | Option | Effort | Helps | Risk |
|---|---|---|---|---|
| 1 | Keep the CLI as the core with stable `--json` output, JSON Schema for every output, and excellent `--help` | Small (mostly in plan) | MSPs, scripts, agents, n8n and Rewst (via exec or file) | Models know `gh` but not our CLI, so alone it needs a skill |
| 2 | Ship an Agent Skill (SKILL.md) that teaches an agent the CLI commands, the verdict meanings (`unverified` is never "safe") and the privacy rules | Small | Claude Code, Codex, Cursor and Copilot users | Skill platform counts are vendor claims. A skill is read by a hosted model, so it does not protect inventory |
| 3 | Add an `mcp serve` stdio subcommand to the same deno-compiled binary, with read-only tools over local synced files (check inventory, list unpatched, explain a CVE, sync). Output redacted or aliased by default | Medium | Chat-first users in Claude Desktop, Cursor and VS Code, and MSPs who already have PSA MCPs and want the agent to chain "match, then open ticket" | Inventory goes to the hosted model provider. ChatGPT cannot use stdio. Spec churn (stateless 2026-07-28, deprecations). Distribution via .mcpb is in flux |
| 4 | Publish stable machine feeds: index.json (already planned), plus an RSS, Atom or JSON Feed of new edge-device CVEs by vendor, and a JSON Schema set | Small to medium | n8n, Rewst, Power Automate and Teams or Slack bots that poll without any local install; no inventory involved | A vendor-level feed is not per-user, so the user still needs the matcher for a verdict |
| 5 | Docs for local-model use (Ollama plus stdio MCP) and a "what leaves your machine" page | Small | Privacy-sensitive shops | Small local models may misread results. Verdicts stay deterministic, so impact is limited to the explanation |
| 6 | A `.mcpb` bundle and MCP registry listing | Small once #3 exists | Non-technical one-click install | Directory listing for MCPB is deprecated per Claude docs; check before investing |
| 7 | CSAF 2.0 or OpenVEX export of rules or verdicts | Medium to large | Enterprise tool interop | No firmware-focused consumer found. CSAF 2.1 version ranges not final. Low payoff for MSPs |
| 8 | Hosted remote MCP server | Large | n/a | Breaks the local-first rule (server would see queries). Not recommended. A remote MCP that serves only whole public files is possible but adds little over #4 |
| 9 | llms.txt and llms-full.txt | Trivial | Only coding agents reading docs | Evidence of use is weak. Optional |

### 2.8 Sources

- https://blog.modelcontextprotocol.io/posts/2026-07-28/ (fetched, Jul 2026)
- https://community.syncromsp.com/t/now-available-syncro-mcp-server/19638 (fetched, Aug 2026)
- https://arize.com/blog/mcp-vs-cli-skills/ (fetched, May 2026)
- https://glama.ai/mcp/servers/vulnerability-lookup/VulnMCP (search summary)
- https://mcpservers.org/servers/mukul975/cve-mcp-server ; https://glama.ai/mcp/servers/badchars/cve-mcp (search summaries)
- https://docs.tenable.com/vulnerability-management/Content/getting-started/hexa-AI-MCP.htm (search summary)
- https://www.ninjaone.com/press/katana-ai-and-mcp/ ; https://helpnetsecurity.com/2026/10/13/ninjaone-katana-ai-mcp
- https://www.kaseya.com/platform/mcp-servers/ ; https://itbrief.com.au/story/n-able-launches-mcp-server-and-n-zo-ai-for-uem-ops
- https://claude.com/docs/connectors/building/mcpb ; https://github.com/modelcontextprotocol/mcpb
- https://zuplo.com/learn/mcp/compatibility/clients/chatgpt-connectors
- https://coilysiren.github.io/cli-mcp/cli/dual-mode/ ; https://docs.rs/crate/clap-mcp/latest ; https://cdn.jsdelivr.net/gh/phughesmcr/deno-mcp-template@main/README.md
- https://www.anthropic.com/news/donating-agent-skills-to-the-agentic-ai-foundation
- https://ahrefs.com/blog/llmstxt-study/ (Jun 2026)
- https://openssf.org/blog/2026/01/08/signal-in-the-noise-an-industry-wide-perspective-on-the-state-of-vex/
- https://docs.oasis-open.org/csaf/csaf/v2.1/csd02/csaf-v2.1-csd02.pdf (Feb 2026)
- https://www.cisco.com/.well-known/csaf/provider-metadata.json (via search)
- https://matomo.org/faq/general/privacy-considerations-for-the-mcp-server/ ; https://help.noteplan.co/article/280-noteplan-mcp-privacy-what-runs-locally-and-what-gets-shared
- https://stacklok.com/blog/mcp-vs-cli-tools-why-security-changes-the-answer/ ; https://nordicapis.com (MCP vs CLI, via search)

## 3. How MSP techs triage edge-device CVEs (r3)

Method and limits. WebFetch and WebSearch cannot reach reddit.com directly. Reddit text below was read through the third-party archive api.pullpush.io (comments and posts as archived). Scores and dates are as shown there, so scores are a snapshot and may be stale. Each Reddit item gives a permalink on reddit.com. Verbatim quotes are kept short. Anything not directly observed is marked "not confirmed". Several quoted commenters are vendors (marked VENDOR).

### 3.1 Current workflow

Learning about a CVE:

- Chance and news: "I only noticed it by chance through general security news." (r/msp post, 2026-03-24, "Tool to receive CVE notifications specifically for products we use"; the poster's client ran Citrix NetScaler) https://www.reddit.com/r/msp/comments/1s2d0f4/
- Vendor PSIRT RSS: "We follow a few RSS feeds and automate out what doesn't affect us." (2026-07-25) https://www.reddit.com/r/msp/comments/1v4nyqk/anyone_got_a_sane_way_to_track_firmware_cves/ozxej6j/
- RSS to Slack at an integrator: "both have RSS feeds that I have linked into Slack at work to tell us when a new patch is out." (Lemmy, 2024-03-30, about Cisco and Fortinet) https://lemmy.world/comment/8959196
- Threat-intel posts on r/msp are a main channel:
  - Huntress SonicWall advisory (2025-08-04, score 157, 69 comments) https://www.reddit.com/r/msp/comments/1mhlnyx/
  - WatchGuard IKEv2 vendor alert reposted (2025-12-19) https://www.reddit.com/r/msp/comments/1pq9f5u/
  - Ubiquiti bulletin 064 (2026-05-27) https://www.reddit.com/r/msp/comments/1tpc0kl/
- Vendor email does not always arrive: "Has Riley mentioned anything about this yet? I have not received comms yet." A reply said the update was only confirmed from a blog, "I couldn't see an email notification." (Ubiquiti thread, 2026-05-28) https://www.reddit.com/r/msp/comments/1tpc0kl/ubiquiti_security_bulletin_064_and_what_to_check/oo9zobw/
- CISA KEV as the low-noise feed: "its a free feed that only lists CVEs being actively exploited in the wild." (2026-03-24) https://www.reddit.com/r/msp/comments/1s2d0f4/tool_to_receive_cve_notifications_specifically/oc8i3o4/
- An MSP's public CVE post shows the order: CISA added the CVE to KEV, then it "reviewed firmware versions across the devices we monitor", then clients were contacted or scheduled. No tool named, no timings given (not confirmed how versions were collected). System Force, 2026-11-22. https://systemforce.co.uk/blog/2026/11/22/fortinet-cve-2025-25249-actively-exploited-patch-now/

Working out which clients are affected:

- Solo or small fleet, manual monthly check. Post: "manually checking PSIRT advisories against a spreadsheet", "Missed a FortiOS SSL-VPN one by like three weeks last year" (2026-07-23). Title: "Anyone got a sane way to track firmware CVEs across a Fortinet/Cisco fleet or is it just me + a spreadsheet". The ask: "Which one's exposed, what release fixes it, is the jump safe." https://www.reddit.com/r/msp/comments/1v4nyqk/anyone_got_a_sane_way_to_track_firmware_cves/
- Standardise and use the vendor console: "instantly see what you have affected and bulk manage it" (MSP reply, score 4, 2026-07-23) https://www.reddit.com/r/msp/comments/1v4nyqk/anyone_got_a_sane_way_to_track_firmware_cves/ozcpco4/ ; "The completely automated and rolling updates we have on them are amazing" (2026-07-23, .../ozdy6kj/)
- RMM gap for firewalls: a server thread, "How do you know if your server's are affected or not?" and "my RMM tracks BIOS versions if I need to look up something" (2025-10-20 and 21). Firmware on network gear is mostly not in RMM (not confirmed for every RMM). https://www.reddit.com/r/msp/comments/1obnyp8/dellhp_server_firmware_management/
- Vendor-built views exist, each covering only its own vendor:
  - SonicWall Centralized Firewall Management shows a vulnerability icon for devices on vulnerable firmware (SonicWall docs, undated) https://www.sonicwall.com/support/technical-documentation/docs/unifiedmgt-firewall-admin/Content/DeviceInventory/vulnerable-devices.htm
  - WatchGuard Cloud lists Firebox firmware security alerts beside installed versions (WatchGuard help, undated).
- IT Glue guidance is to record firmware version on the firewall record, a manual field (IT Glue blog, undated) https://www.itglue.com/blog/how-to-document-firewalls/
- MSP case, SonicWall-sponsored: Sourcepass manages 600+ SonicWall firewalls. "Most of our upgrades are driven by end of life." One vulnerability across ten customers' devices led to emergency replacements. A forgotten legacy NSa 220 on a separate network was found in an audit. (SecurityBrief UK, 2026-03-24, sponsored by SonicWall, so treat as marketing) https://securitybrief.co.uk/story/how-sourcepass-turns-firewall-upgrades-into-a-competitive-edge

Time taken:

- Not confirmed as a measured figure from any practitioner. No commenter in the key threads gave hours or days per advisory ("No commenter reported time spent" in the 1v4nyqk thread; none in the Ubiquiti thread).
- Indirect data:
  - The poster who missed an advisory by about three weeks.
  - Verizon median full patching 43 days for 2025 (see 3.6).
  - An r/msp view that techs spend "weekends doing firmware updates" (2026-06-13) https://www.reddit.com/r/msp/comments/1u4u2wf/where_to_go/orhmmlb/
  - "Firewall firmware updates and other tasks that need to be completed after hours" (2025-09-19) https://www.reddit.com/r/msp/comments/1nkiue3/on_call_without_pay_how_to_address_how_common/nf33trz/
- A vendor-sourced claim that a daily firmware inventory matched to advisories cuts mean time to patch "by days" is a vendor claim with no data (Balanced+ or other, not confirmed; the Balanced+ page itself turned out to be about licence renewals).

### 3.2 Per-device decisions and which facts are hardest

| Decision | Evidence | Hardness |
|---|---|---|
| Is my version affected? | "Version strings don't compare as strings." (2026-08-21) .../p56ztt0/ ; per-vendor version parsing, 7.2.10 vs 7.2.9 (commenter summary in 1v4nyqk) | Hard to automate, easy to get wrong |
| Is the vulnerable feature even on or exposed? | "Check whether the vulnerable feature is enabled (e.g. FortiOS SSL-VPN)" (workflow in 1v4nyqk). Ubiquiti thread: exposure depends on remote access and WAN rules, "The big thing is finding the boxes where 'temporary remote access' became permanent." (2026-05-27) .../oo8r526/ | Hardest: lives in each device's config, not in an inventory |
| Fixed release or safe target | "Upgrade firmware, probably to v7.6.7"; "run the latest, but not x.x.0"; "Please stay on 7.6.x" (r/fortinet, mid-2026) https://www.reddit.com/r/fortinet/comments/1v4yqsd/new_to_fortinet/ozfrk8r/ | Judgment call, no single source |
| Intermediate hops or upgrade path | "Follow the upgrade path if relevant." (r/fortinet 2026-05-06) https://www.reddit.com/r/fortinet/comments/1t4yd9j/upgrading_to_766/ok61ykz/ ; Fortinet upgrade path tool advised (secondary guide, not confirmed) | Moderate |
| Can I get the firmware at all (support contract) | "No support, no updates, not even for critical vulnerabilities, you cannot even get into the portal to download them" (2026-03-18) https://www.reddit.com/r/msp/comments/1rxgp7c/thoughts_on_fortinet/ob75y0j/ ; Sophos "restricted Firmware Updates of Devices to 3 updates without Enhanced Support" (VENDOR, 2025-10-31) .../1okj9l0/nmdhh7d/ | Blocker for EOL or unlicensed clients |
| EOL train | Sourcepass above; "a Fortigate that gets no Firmware updates for years has to be considered as already breached" (2025-01-29) .../1iczh3l/m9uz2c7/ | Easy if tracked, often not |
| Patch risk (bricking, regressions) | "routinely release firmware updates for MX, MS and MR with severe issues" (2026-02-27) .../1rft6q7/o7n9m7l/ ; after update "3 out of 6 sites had some weird issues with site to site tunnels" (2026-05-27) .../oo7vou7/ ; "Lots of show stopping bugs there." (r/fortinet 2026-07-05) | Drives "wait" decisions |
| Workaround instead of patch | SonicWall advisory 2026: disable HTTP/HTTPS management and SSL-VPN until patched https://www.sonicwall.com/support/notices/security-advisory-firmware-update-required-gen-6-gen-7-and-gen-8-firewalls/kA1VN000001F03x0AC ; Huntress: disable SSL VPN pending patch (r/msp 2025-08-04) | Worked out per advisory, per device |
| Client approval or liability | "Put it in writing for them that by not updating security, that they understand the risk" (2025-10-24) .../1odazuo/.../nl1sdg6/ ; "We take all risk transfers and risk acceptances and list them in our documentation." (2025-10-23) .../nkxef4z/ ; "recording the decision, not just the finding" (2026-08-02) .../1v4nyqk/.../p1fduvp/ | Paper trail is a real need |
| Proof for insurers | "Same data doubles as your patch proof for the insurance renewals." (2026-07-23) .../ozj1l3o/ ; UK Cyber Essentials "all patches must be installed within 14 days of release" (2026-06-19) .../1uae1nd/osnozpz/ | Rising |

Hardest to find, by evidence:

1. Is the vulnerable feature enabled or exposed on this device.
2. A correct affected-versus-fixed comparison for that exact version and train.
3. The safe target, and whether hops are needed.
4. Whether the firmware is still obtainable (support state).

Not confirmed: no source ranks these. This ranking is the agent's reading of the threads.

### 3.3 Complaints about existing sources

- Version listing wrong or incomplete (SonicWall): "the PSIRT advisory on this issue does not list 7.1.3-7015 as impacted version" and "7.1.3-7015 isn't flagged as vulnerable and appears fixed per release notes." (2025-08-03) https://www.reddit.com/r/msp/comments/1mfd7hw/oh_snap_sonicwall_netextender/n6qc50d/ ; "SONICWALL really needs to put out some info on this." .../n6qq19v/ . SonicWall also said affected devices were on older firmware and many were Gen6 to Gen7 migrations where local passwords carried over (SonicWall blog; vendor source) https://www.sonicwall.com/blog/ssl-vpn-activity-what-we-know-and-whats-next
- Vendor communication: "communication was poor" about SonicWall during the July 2026 event (score 16) https://www.reddit.com/r/msp/comments/1v80i7a/i_think_sonicwall_has_a_new_cve_multiple_logins/p02a8a7/ ; Lemmy: "Fortinet is being a weasel in their security communications." (2023-06-12, old) https://sh.itjust.works/comment/78020
- Silent or late-detail patching, Fortinet:
  - Fortinet shipped patches around late Oct with full details on Nov 10 (critics: WatchTowr), cybernews https://cybernews.com/security/fortinet-critical-flaws-patches-november-disclosure/
  - Paubox on the CVE-2023-27997 silent patch https://www.paubox.com/blog/fortinets-silent-patch-leaves-customers-vulnerable-to-attacks
  - Lemmy: "Fortinet dropped an out of band patch for 7.2 today" (2025-01-22) https://lemmy.world/comment/14622876
  - The agent did not find a verified case of a FortiGate advisory being edited after publication (not confirmed).
- Advisory ambiguity: CVE-2025-24472 advisory wording caused confusion, and Fortinet later said there were no reports of exploitation despite the advisory language (TechTarget, 2025) https://www.techtarget.com/cybersecurity/news/366619314/Fortinet-discloses-second-authentication-bypass-vulnerability . "any info which firmware was impacted? is there 7.4.x are impacted too?" (r/fortinet 2026-07-05) .../1uo3ba2/ovpidy4/
- Feeds are discovery, not applicability: "rss is fine for discovery, not applicability." (2026-08-24) .../p5r8c0a/ ; "too broad ... all Citrix advisories, rather than something specifically tied to Citrix NetScaler" (2026-03-24, post body)
- Machine-readable data exists but most people do not use it: Fortinet and Cisco "publish affected and fixed version ranges in structured form" (2026-07-28) .../p07zbno/ ; FortiGuard PSIRT has RSS and GraphQL (commenter, VENDOR-affiliated, 2026-07-25) .../ozm7q5m/
- Alert fatigue: no direct "alert fatigue" quote found for vendor-level alerts. The nearest evidence is the "too broad" post above and "automate out what doesn't affect us". Not confirmed beyond that.
- NVD: primary source NIST, 2026-04-15 https://www.nist.gov/news-events/news/2026/04/nist-updates-nvd-operations-address-record-cve-growth
  - CVEs with an NVD publish date before 2026-03-01 moved to "Not Scheduled".
  - NIST prioritises KEV (aim "within one business day"), federal software and EO 14028 critical software.
  - It stopped routinely adding its own severity score when the CNA gave one.
  - It reanalyses a modified CVE only if it "materially impacts the enrichment data".
  - Submissions up 263% from 2020 to 2025. About 42,000 enriched in 2025.
  - Cloud Security Alliance notes put the reclassified count near 29,000 (secondary, labeled unofficial, AI-assisted).
  - Practitioner voice on NVD in r/msp is thin (a search found only "so the signal to noise is way better than pulling all of NVD", 2026-03-25).
  - Note for the project: only CNA data decides verdicts, which fits NIST's own shift.
- Control and scope: "the vulnerability ratings ... in the NVD/KEV/ETC all assume a lot about your network." (2025-09-17, score 7) https://www.reddit.com/r/msp/comments/1nijvq9/vulnerability_management/nejtpd7/

### 3.4 What they wish existed, and tools named

- Original "wish" statement: "Which one's exposed, what release fixes it, is the jump safe." (1v4nyqk). The poster asked whether RMM, Auvik or Domotz do this or "only log the version number".
- Answers:
  - "most RMMs log the version and leave the CVE correlation to you" (VENDOR-affiliated, VORXOC, 2026-07-24).
  - "most tools are decent at inventory and weak at connecting versions to the specific advisory" (2026-07-24) .../ozhunvr/
  - "I looked at tools for this a few months ago and they were all terrible." (2026-03-26) https://www.reddit.com/r/msp/comments/1s2d0f4/tool_to_receive_cve_notifications_specifically/ocnwwnd/
- Tools recommended:
  - OpenCVE (self-hosted) with Slack; n8n plus OpenCVE; a CISA KEV JSON script.
  - Defender Vulnerability Management (Microsoft stacks); Tenable RSS.
  - NinjaOne vulnerability add-on ("looks promising but not quite what you are looking for").
  - Action1.
  - RoboShadow and ConnectSecure ("Both have plus and minus"; ConnectSecure said to lack network and external scanning).
  - Nanitor ("search in real Time across all customers per vendor").
  - runZero, Auvik and Domotz (inventory).
  - Meraki, Aruba Central and UniFi consoles; Tenable and Qualys for scanning.
  - A commenter built a KEV script themselves and said most effort went into Slack formatting.
- What is missing, from the thread:
  - Correct per-vendor version comparison.
  - Inventory drift ("confirming nothing fell off that list").
  - Recording decisions and sign-offs.
  - External scanning to catch exposure missing from inventory.
  - Dated evidence files for insurers.
- A free tool built by one poster ("stackflag.com", vibe-coded) said "Definitely not finished, definitely no warranty" (comment later deleted).

### 3.5 Trust

Direct evidence is thin. No thread found where an MSP explicitly refuses to upload device inventory to a free third-party CVE tool (not confirmed). Indirect signals:

- A vendor with a free tier felt it had to answer "do we monetize you etc, the answer is no we do not, feel free to check out our privacy page" (Action1 rep, VENDOR, 2025-03-04) https://www.reddit.com/r/msp/comments/1j31shl/new_small_msp_solo_favorite_tools/mg0r5nl/
- Vendor vetting in r/msp: a one-pager covering "data residency, training opt-out confirmation" (2026-03-13) https://www.reddit.com/r/msp/comments/1rrgmj2/anyone_have_a_soc2_compliance_vendor_evaluation/oa5ravh/
- Disclosure matters: threads show readers calling out undisclosed vendor affiliation. The 1v4nyqk and 1s2d0f4 threads have commenters self-disclosing (Domotz, VORXOC, RoboShadow).
- Prefer self-hosted pieces: OpenCVE self-hosted, n8n on own VPS, own KEV script (1s2d0f4).
- Acquisition risk: "last time I checked it was bought by F5" (Fletch, 2026-03-24) .../ocangeg/
- Hacker News search found no relevant threads (searched, nothing).
- The notes say to treat "open source, no account, links to vendor advisory, no upload" as a hypothesis supported by these indirect signals, not confirmed demand.

### 3.6 Evidence that edge devices are a main entry point

- Verizon DBIR 2025 (data Nov 2023 to Oct 2024), via SecurityWeek 2025-04-24 (secondary; not read in the Verizon PDF): edge devices and VPNs were 22% of exploitation targets, "grew almost eight-fold from the 3% found in last year's report". "only about 54% of those were fully remediated", median 32 days. https://www.securityweek.com/verizon-dbir-flags-major-patch-delays-on-vpns-edge-appliances/
- Verizon DBIR 2026 (2025 data; incidents Nov 2024 to Oct 2025 per TechRepublic, secondary):
  - Vulnerability exploitation 31% of breaches, first time ahead of credential abuse (13%). About 22,000 confirmed breaches.
  - Median full patching 43 days, up from 32. KEV-listed flaws patched 26%, down from 38% (SecurityWeek, 2026-05-19, secondary).
  - The Verizon press page confirms 31% and "first time in 19 years" (primary) https://www.verizon.com/about/news/breach-industry-wide-dbir-finds
  - NOT confirmed: an edge or VPN-specific 2026 figure. Some secondary blogs repeat 22% for 2026. The 22% the agent could verify is the 2025 report.
- Mandiant M-Trends 2026 (2025 investigations), primary https://cloud.google.com/blog/topics/threat-intelligence/m-trends-2026 :
  - "Exploits remained the most common initial infection vector for the sixth consecutive year, accounting for 32% of intrusions".
  - Mean time to exploit "an estimated -7 days".
  - Attackers target "edge and core network devices, such as virtual private networks (VPNs) and routers, that typically lack standard endpoint detection and response (EDR) telemetry".
  - BRICKSTORM dwell "nearly 400 days".
- At-Bay 2025 InsurSec Rankings (Oct 2025; claims data), primary article https://www.at-bay.com/articles/6-key-findings-from-the-2025-insursec-rankings-report/ :
  - "80% of ransomware attacks against At-Bay insureds originated from remote access tools" (2024), 83% of those VPN appliances.
  - Cisco or Citrix VPN users 6.8x more likely to be attacked than firms with no detectable VPN. Other on-prem VPNs 3.7x.
  - Akira cases involving SonicWall up 300% in Q3 2025.
  - At-Bay 2026 report (April 2026): 73% of ransomware started with a VPN in 2025, SonicWall 27% of ransomware claims. Secondary only (page returned 403; via search summary), not confirmed.
- Coalition 2026 Cyber Claims Report (2025 claims, 100,000+ policyholders): exposed VPN login panels 3 to 4 times more likely to have an incident (Help Net Security, secondary). SonicWall most-targeted VPN vendor, then Fortinet, Cisco, Citrix, Palo Alto (Risk & Insurance, secondary). Not read in primary.
- Sophos Active Adversary Report 2026 (661 IR and MDR cases, 2024-11-01 to 2025-10-31), primary blog https://www.sophos.com/en-us/blog/2026-sophos-active-adversary-report :
  - Exploited vulnerabilities were the root cause in 16.04% of cases, credentials 42.06%.
  - CVE-2024-40766 (SonicWall) in 67.31% of CVE cases (about 35 of 52 cases with confirmed CVEs).
  - Median 322 days from advisory to exploitation (so many exploited flaws are old).
  - A search summary also said "52% of exploited vulnerabilities in security appliances": not found on the primary page, NOT confirmed.
- CISA, ASD and Five Eyes: "Mitigation strategies for edge devices" package, Feb 2025 (executive guidance, practitioner guidance, security considerations). Seven strategies include knowing the edge and applying updates. https://cisa.gov/news-events/alerts/2025/02/04/cisa-partners-asds-acsc-cccs-ncsc-uk-and-other-international-and-us-organizations-release-guidance
- FBI and IC3 advisory on end-of-support edge devices, January 2026 (only seen in a search snippet, not opened) https://www.ic3.gov/CSA/2026/260205.pdf

### 3.7 Gaps and cautions

- Reddit was read only via an archive. No live search. The 2026 threads are recent and many replies have score 1.
- No first-person account with timings for a multi-client firewall patch run. No quoted MSP refusing to upload inventory. No thread directly complaining about NVD enrichment cutbacks.
- Vendor-affiliated commenters and sponsored articles are labeled above.
- Some July to Aug 2026 "CVE" identifiers and vendor names in third-party blogs were not checked against PSIRT pages.

### 3.8 Timeline of today's workflow (slowest steps marked)

1. Vendor discloses (PSIRT page, email, portal banner). Sometimes patch first, details later (Fortinet, Nov). Email may not reach everyone. Delay: days. SLOW: learning about it by chance or in monthly checks (one poster missed one by about 3 weeks).
2. Read the advisory and decide if it applies to the products you run (broad feeds, version tables, per-train ranges). Minutes to an hour per advisory. SLOW: connecting versions to the advisory, "weak" in tools.
3. List which clients run affected versions: log in per firewall, or use vendor consoles, spreadsheets, RMM or IT Glue fields that may be stale. Hours for a dozen clients. Inventory drift. SLOW (largest unmeasured step).
4. Check exposure and feature state per device (SSL VPN on? management on WAN? support contract live? EOL?). Per-device login. SLOW.
5. Choose: workaround now, patch tonight, or wait. Check release notes, bugs in the target, upgrade path, HA pairs.
6. Client communication and approval for downtime, risk acceptance in writing for refusals. SLOW when the client delays or refuses (EOL, no contract).
7. Maintenance window, upgrade, verify VPN and site tunnels, roll back if needed. After-hours weekend work. SLOW in elapsed time (window scheduling).
8. Record evidence (ticket, dated report) for insurer and audits. Hunt for prior compromise if exploited.

### 3.9 The five facts a tech most needs on one screen

1. Is this exact firmware version affected, and is the fix in this version's own train (with the advisory link and its date)?
2. Is the vulnerable feature turned on or exposed on this device type (for example SSL VPN, WAN management), and the quick workaround if so?
3. Is it being exploited now (CISA KEV, vendor statement) and the date of the first exploitation report?
4. The recommended target version, and whether intermediate hops or a known regression sit on the way, including whether the firmware is obtainable without a support contract.
5. Is the train or hardware end of life, so no patch will come (replace or isolate)?

## 4. Prioritisation: EPSS, KEV, SSVC and a proposed table (r4)

Method: web search and fetch only. "Not confirmed" means not read in a primary source. "Secondary" means a vendor blog or news. Several fetches returned summaries made by a small model, so quotes are as returned by the fetch tool, not re-checked against raw HTML.

### 4.1 EPSS

Current version:

- The current version is v5, not v4. Empirical Security post "EPSS V5 Is Here", dated "Jun 15" (no year shown; the post cites a 2026-05-04 benchmark, so 2026-06-15): https://research.empiricalsecurity.com/research/epss-v5-is-here
  - Claims: better modelling and calibration, improved exploit-code classifier, "now scores all 318,000-plus published CVEs".
  - Claim: "23% improvement". Same-data benchmark on 2026-05-04: v4 "scored 0.514", v5 "scored 0.633". Metric not named. Vendor's own benchmark, not independent.
  - The post gives NO threshold, percentile or coverage figures for v5. It does not say whether the score distribution changed.
  - Not confirmed: that FIRST publishes v5 as its production feed from 2026-06-15 (one weak secondary, tech-insider.org, says so, build "v2026.06.15"). first.org/epss itself named no version. A press-release mirror gives 2026-05-13 as the announcement date.
- v4: released 2025-03-17 (FIRST page, per search summary; https://www.first.org/epss/). Changes (https://research.empiricalsecurity.com/research/introducing-epss-version-4): malware and endpoint detection signals, Shodan scan data, HackerOne Hacktivity, cve.org CNA and ADP data as fallback for missing NVD CPE and CVSS, REJECTED CVEs no longer scored. Empirical says v3 accuracy "slowly and just slightly degraded".

Update time and terms:

- New scores "typically within a minute or two after 13:30 UTC daily" (https://www.first.org/epss/faq).
- Free via CSV and API, no registration. "Attribution is requested". No explicit licence text found. Commercial-use terms: not confirmed. Check the first.org "Get the Data" page.

Threshold guidance from FIRST (https://www.first.org/epss/using-epss):

- Setting a threshold "is a very localized effort"; try, then adjust. Lower threshold means more coverage and more effort.
- Mean score about 2.8%, median about 0.7%. 1.5% to 3% of published CVEs show exploitation in a 30-day window.
- Equivalences to CVSS: the CVSS Critical-sized population is about the 90th percentile (>=0.04). CVSS High and above (top about 48%) is about EPSS 0.008.
- Do not multiply EPSS by an ordinal such as CVSS.
- Treat KEV as actively exploited "regardless of EPSS score". Confirmed recent exploitation should take precedence. A KEV entry added years ago, with no other evidence of ongoing exploitation, drifts back toward what its features predict.
- FIRST names no number as "the" cut. 0.10 is not a FIRST recommendation.

Numbers at 0.10 are secondary and conflict:

- Secondary summaries of an EPSS v4 comparison: effort 2.7%, coverage 63%, efficiency 65% at >=0.10. Source not located in primary form.
- A Tenable analysis is said to give "80% coverage and 50% efficiency" at 0.1. The two use different data and definitions. Neither primary source was read.
- Primary-ish: the v4 intro post gives CVSS>=7: effort 50.7%, coverage 74.6%, efficiency about 6%. EPSS at similar coverage: effort about 6%, efficiency about 47%.
- Research (v3 era): arXiv 2302.14172 (via search summary): cutoff 0.088 gave about 82% coverage at 7.3% effort.
- arXiv 2506.01220 (Kagawa Univ, 2025): KEV-or-EPSS(about 0.088) then CVSS>=7 gave 14 to 18x efficiency at about 85% coverage on 28,377 vulns (secondary summary).
- All of these are v3 or v4 figures. Not confirmed for v5. The 0.10 cut is defensible as "about 88th percentile" per FIRST's own worked example (10% is about the 88th percentile), but v5 recalibration may move it.

Score versus percentile:

- FIRST says use the probability as the single "EPSS score" and show the percentile alongside, for example "15.3% (92nd)". Percentiles depend on the sample (https://www.first.org/epss/articles/prob_percentile_bins). Rule: use probability, display percentile.

Edge devices:

- WithSecure (2024): 64% of edge-service CVEs in KEV sit above the 97.5th EPSS percentile, versus 23% of other KEV CVEs (via search summary of https://labs.withsecure.com/content/dam/labs/docs/Mass-exploitation-The-vulnerable-edge-of-enterprise-security.pdf). A second summary says "67% ... above 97.5% ... 35% non-edge". The figures differ between summaries, so not confirmed. This is after the fact and says nothing about the score at disclosure.
- The agent found NO study measuring EPSS at disclosure for edge zero-days. The "EPSS lags zero-days" claim is not confirmed. FIRST's own FAQ says only that direct evidence of exploitation supersedes EPSS.
- Median edge CVSS is 9.8 versus 8.8 for non-edge (WithSecure via SecurityWeek, secondary). So CVSS discriminates poorly inside edge gear.

NIST LEV (CSWP 41, 2025-05-19, Mell and Spring), https://csrc.nist.gov/news/2025/nist-publishes-cybersecurity-white-paper-41 :

- LEV is a lower-bound estimate that a CVE was already exploited, computed from 30-day-spaced historical EPSS values. It is a proposal in a white paper.
- The PDF could not be parsed (binary), so details are from secondary sources. No official LEV data feed found.
- The notes say it adds little over KEV plus EPSS for a deterministic, explainable table, and do not recommend it.

### 4.2 CISA KEV

Schema (https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities_schema.json, fetched 2026-12-02):

- Required: `cveID, vendorProject, product, vulnerabilityName, dateAdded, shortDescription, requiredAction, dueDate`.
- Optional: `knownRansomwareCampaignUse` (`Known` or `Unknown`), `forensicTriage` (`Yes` or `No`), `notes`, `cwes[]`.
- Catalog level: `catalogVersion, dateReleased, count, vulnerabilities`.
- `forensicTriage` is new. The catalog page shows "Forensic triage required per BOD 26-04". The catalog page says the schema was "updated 09-02-2026" (date format ambiguous: Sept 2 or Feb 9). Consumers must tolerate new fields (our D-47 rule already does).

Feeds and volume:

- Feeds: JSON `/sites/default/files/feeds/known_exploited_vulnerabilities.json`, CSV, schema, email. The licence file at /licenses/kev/license.txt returned 403 here. Licence text not confirmed (the project NOTICE should already cover it).
- Volume: 245 added in 2025, total 1,484 (the headline says 1,480). 187 in 2023, 185 in 2024. 24 of the 2025 additions used in ransomware (Cyble via https://www.securityweek.com/cisa-kev-catalog-expanded-20-in-2025-topping-1480-entries/).
- Edge share: no full-year measurement found. First half of 2025: network-edge devices had 77 KEVs, second only to CMS with 86 (CSO Online summary, secondary).
- VulnCheck (https://www.vulncheck.com/blog/network-edge-device-report-2026, 2026-03-23): "Only 23.7 percent of the vulnerabilities identified by VulnCheck appear in CISA KEV" (43 of 181 edge KEVs, per search summary). "42.5 percent of vulnerabilities exploited in 2025 affected devices that are end of life or likely end of life". 65% of botnet-exploited vulns hit EOL products.
- Caveat: VulnCheck sells KEV data, so its numbers are a competitor's view. Implication in the notes: KEV under-covers EOL edge gear, so absence from KEV is weak evidence for edge devices.
- Not confirmed: KEV removals, add-lag statistics.

BOD 26-02 (2026-02-05) "Mitigating Risk From End-of-Support Edge Devices", https://www.cisa.gov/news-events/directives/bod-26-02-mitigating-risk-end-support-edge-devices :

- Edge device = "technology devices that reside on the boundary of an agency's network and are accessible from the public internet" (load balancers, firewalls, routers, switches, wireless APs, network security appliances, IoT edge, SDN).
- Deadlines: inventory against CISA's EOS Edge Device List in 3 months. Decommission listed EOS devices in 12 months and all identified in 18 months. Continuous discovery in 24 months.
- The list is a "preliminary repository" with product name, version and EOS date. No URL or file format found, so a machine-readable feed is not confirmed.

BOD 26-04 (issued 2026-06-10; guidance page updated 2026-08-25), https://www.cisa.gov/news-events/directives/bod-26-04-implementation-guidance-prioritizing-security-updates-based-risk :

- Revokes BOD 19-02 and BOD 22-01. States "the FCEB no longer requires CVSS use for vulnerability prioritization". The guidance page does not mention EPSS.
- The KEV `dueDate` is now computed by CISA from a table using four inputs: In KEV, Publicly Exposed, Automatable, Technical Impact. Compliance on Table 1 timelines within 180 days.
- If Automatable is missing and the CVE is not in KEV, CISA treats it as "no". Technical Impact is "Total" if arbitrary code runs, full privileges are gained, or CVSS C and I are both High.
- Fallback for exposure: a public routable IP, asset type "network", or KEV software that is generally public-facing counts as public.
- Table 1 (SSVC decision table `cisa:DT_BOD2604:1.0.0`, https://certcc.github.io/SSVC/howto/cisa_response/; matches the Nucleus table at https://nucleussec.com/blog/navigating-requirements-cisa-bod-26-04/). Outcomes: FSU (fix on system upgrade), 60D, 14D, 3D, 3DF (3 days plus forensic triage):

| In KEV | Exposed | Automatable | Technical impact | Outcome |
|---|---|---|---|---|
| yes | yes | yes | total | 3DF |
| yes | yes | no | total | 3DF |
| yes | no | yes | total | 3DF |
| yes | yes | yes | partial | 3D |
| no | yes | yes | total | 3D |
| yes | yes | no | partial | 14D |
| yes | no | no | partial or total | 14D |
| no | yes | yes | partial | 14D |
| no | yes | no | total | 14D |
| no | yes | no | partial | 60D |
| no | no | yes | partial or total | 60D |
| no | no | no | any | FSU |

- Reading in the notes: in CISA's own scheme KEV alone is not the top tier. It is 14 days, or 3 days if exposed and (automatable or total impact).

### 4.3 SSVC and Vulnrichment

- README (https://github.com/cisagov/vulnrichment): three decision points per analysed CVE (Exploitation none, poc or active; Automatable yes or no; Technical Impact partial or total). CISA Coordinator tree v2.0.3. CC0-1.0. A KEV block is added for KEV CVEs. CWE and CVSS are added only for higher-risk CVEs and dropped if the CNA supplies them. CPE no longer added since 2024-12-10. 13,146 commits (page snapshot).
- Still running in late 2026: yes, with growing volume. Issue #348 (opened 2026-11-03, still open 2026-11-30; https://github.com/cisagov/vulnrichment/issues/348). CVEs assessed per month with SSVC in CVE Services:

| Month | CVEs assessed |
|---|---|
| 2026-01 | 4,477 |
| 2026-03 | 6,045 |
| 2026-06 | 7,443 |
| 2026-08 | 10,351 |
| 2026-10 | 17,127 |

- Sync problems between the repo and CVE Services: 4,802 PUBLISHED CVEs had SSVC in CVE Services but no repo file as of 2026-11-03 (mostly fixed; 17 still missing on 2026-11-26). The share missing rose to 9.1% for October 2026.
- Reverse gap: 139 CVEs in the repo without a CVE Services container.
- So the repo and cvelistV5 can disagree. The notes say to ingest from the CVE record (cvelistV5 ADP container), not only the repo.
- Other open issues: a KEV CVE shown as Exploitation "none" in feed services but "active" in the repo (#341). Inconsistent Automatable ratings (#351). A test record leaked as published (#350, CVE-2026-122014). The notes say to treat values as advisory and keep deterministic fallbacks.
- Share of new CVEs covered: no figure published. The months above suggest thousands per month. The denominator (all new CVEs) was not computed. Not confirmed. We can measure it ourselves from cvelistV5.
- NVD reduced scope on 2026-04-15: KEV prioritised, others "Lowest Priority" (CSA note, secondary; https://labs.cloudsecurityalliance.org/research/csa-research-note-nist-nvd-riskbased-enrichment-governance-2/). NVD stopped authoring CVSS where the CNA supplied it and stopped v2 on 2026-04-10. This makes CNA CVSS and CISA ADP more central, matching our ingest.
- Usage elsewhere: CISA itself now uses Automatable and Technical Impact plus exposure in BOD 26-04 (above). The CERT/CC deployer tree uses Exploitation, System Exposure, Utility and Human Impact (outcomes Defer, Scheduled, Out-of-Cycle, Immediate; via search summary, tree not re-read). Analysis (secondary): Automatable CVEs almost always are AV:N/PR:N/UI:N.
- "Automatable plus internet-facing" versus a CVSS cut: supported by CISA's own table (row: not KEV, exposed, automatable, total impact = 3 days). It is more explainable and avoids CVSS's low efficiency (about 6% at >=7 per the v4 post). Caveat: Automatable is a judgement from CISA and may be missing for many CVEs. CISA's own fallback treats missing as "no" unless KEV.

### 4.4 Other exploitation signals

| Signal | Licence or terms | Bulk | Adds over KEV, EPSS and SSVC? |
|---|---|---|---|
| ENISA EUVD exploited flag | Licence not found; not confirmed | API `/api/exploitedvulnerabilities`; a `/api/kev/dump` mentioned by a third party, unverified | VulnCheck found the EUVD exploited list is a subset of CISA KEV (https://www.vulncheck.com/blog/enisa-euvd, secondary). Little |
| Shadowserver exploited and scan data | Terms not found; reports are for network owners | Subscription reports, not an open feed | Per-IP, not per-CVE open data. Not usable for a public static pipeline |
| GreyNoise | EULA: free tier "internal business or noncommercial purposes"; community API about 50 searches per week per its docs (conflicting third-party figure 50 per day); source https://greynoise.io/terms | No bulk | Rate limited, per-IP. Not suited to a no-registration open tool. Avoid |
| inthewild.io | Official licence text not found; third-party mirror repo is Apache-2.0; site says exports hourly and "API is free" (https://inthewild.io/about) | Yes (exports, API) | Possibly adds PoC and reports before KEV. Licence unconfirmed, so do not ingest until confirmed |
| Nuclei templates | MIT (https://github.com/projectdiscovery/nuclei-templates); page lists 454 CISA-KEV templates, 1,449 VulnCheck-KEV, 1,496 unique, `cves.json` in repo | git clone | A "public scanner template exists" signal is a cheap PoC proxy. Weak; maintainer-biased. Display only if wanted |
| Metasploit | BSD-style (https://github.com/rapid7/metasploit-framework) | git clone | A "weaponised module exists" flag is strong for edge gear. Requires parsing module CVE refs (not confirmed in the page). Candidate display field |
| Exploit-DB | GPLv2-or-later (https://gitlab.com/exploit-database/exploitdb) | git clone | Copyleft; keep to CVE IDs only. PoC-exists signal; overlaps SSVC Exploitation=poc |
| NIST LEV | White paper; no feed found | none | Derived from EPSS history; no |
| CVE record references tagged "exploit" | CVE data terms of use (already in NOTICE) | In cvelistV5 | Free, already ingested. Noisy and inconsistent. Not for a verdict |
| CERT/CC | Not researched in depth; not confirmed | | Skipped |
| VulnCheck community KEV | Excluded by constraint | | n/a |

### 4.5 Published schemes

- The CISA BOD 26-04 table (above) is, per the notes, the strongest open, simple, official scheme with inputs we hold (KEV, exposure tag, SSVC Automatable, Technical Impact). Its dueDate output is a 4-input lookup, so it is already table-shaped. No outside evaluation of it found (issued 6 months ago).
- FIRST: EPSS plus KEV rule of thumb, no fixed cutoffs (above).
- Academic: arXiv 2506.01220 chains KEV, then EPSS (about 0.088), then CVSS>=7 (secondary summary).
- Not found: an independent evaluation of an exposure-gated EPSS rule on edge devices.
- CVSS v4: only 25.9% of the 43,002 CVEs published in 2025 carried a CVSS v4 score (VulnCheck via https://www.vulncheck.com/blog/cvss-severity, secondary). Another source says 39% of NVD entries Jan to Sep 2025 had a v4 vector (safeguard.sh, low quality). Vendor-level (Fortinet, Cisco, Palo Alto) adoption: not found.
- CVSS-B versus CVSS-BT: not researched. Because we do not use threat- or EPSS-adjusted CVSS and BOD 26-04 dropped CVSS, the notes treat the base score only as a tie-break and a source of vector fields. Handle v3.1 and v4.0 vectors both. v4 base scores are not comparable to v3 cut points (not confirmed by an independent source; widely stated).

### 4.6 Edge-specific factors

- AV:N and PR:N (and UI:N) from the CVSS vector: derivable, deterministic, and matches "Automatable" per the analysis above. A good display field and a replacement for the raw CVSS>=9 test.
- Management-interface-only versus data plane: no structured public field. It would need advisory text or a human flag. Not confirmed as derivable. Do not rule on it.
- Ransomware use: KEV `knownRansomwareCampaignUse` = Known. Use as display plus tie-break. 24 of 245 KEV additions in 2025 (about 10%).
- Vendor end of life: the BOD 26-02 EOS list has no confirmed machine-readable feed. VulnCheck says 42.5% of 2025-exploited vulns hit EOL or likely EOL devices, and EOL gear is under-represented in KEV (23.7% overlap). The notes call this a good display field ("no patch will come") rather than a priority input. Raise to act only when the matched CVE is KEV or Automatable.
- Time since KEV listing versus due date: KEV dueDate is now computed from BOD 26-04 inputs (not a fixed 21 days), so use dueDate as shown and show days overdue as a display field. FIRST warns old KEV entries lose predictive weight, but still treat as KEV.
- Patch lag on edge gear is long: Citrix median 461 days. 71% unpatched after a year. 2025 DBIR: only 54% of edge KEVs fully remediated (Tenable and SentinelOne 2026-08-26, https://www.tenable.com/blog/edge-infrastructure-under-siege). The notes say this supports a tight "act" tier for exposed edge gear.

### 4.7 Proposed revised table (first match wins)

This is the proposal in the notes. It is not a decision.

| # | Condition | Priority |
|---|---|---|
| 1 | In KEV and (internet-facing or Automatable=yes or Technical Impact=total) | act (urgent; show KEV dueDate, ransomware flag) |
| 2 | In KEV (all other cases) | act |
| 3 | Internet-facing and Automatable=yes and Technical Impact=total | act |
| 4 | Internet-facing and (Exploitation=active or EPSS >= 0.10) | act |
| 5 | Device criticality = high and internet-facing and (Automatable=yes or EPSS >= 0.04) | act (keep user rule; thresholds to calibrate) |
| 6 | Automatable=yes, or Exploitation=poc, or EPSS >= 0.10, or (internet-facing and AV:N, PR:N and CVSS >= 9.0) | schedule |
| 7 | CVSS >= 7.0 or EPSS >= 0.04 | schedule (lower) |
| 8 | otherwise (including missing data shown as such) | lower |

Missing SSVC: treat each missing decision point as unknown, show "not assessed", and never as "no". (CISA's fallback of "no" applies only to their dueDate, which we do not copy.) Keep rows 1 and 2 as one visible "act" level, with row 1 as a sort key, if four levels is too many.

Changes and evidence given in the notes:

1. KEV stays top. FIRST: "KEV should take precedence". BOD 26-04 treats KEV as a core input. Rows 1 and 2 are split only to sort, mirroring BOD 26-04 where KEV plus exposed or automatable or total is the 3-day tier and the rest 14 days.
2. New row 3 (exposed, automatable and total impact = act, no KEV needed): BOD 26-04 gives 3 days for exactly this combination without KEV (certcc.github.io SSVC; Nucleus table).
3. Row 4 uses SSVC Exploitation=active alongside EPSS. FIRST says confirmed exploitation outranks score. Vulnrichment Exploitation is mostly KEV-derived, so this mainly catches gaps and sync lag (issue #341 shows the repo and feeds can disagree).
4. CVSS>=9 demoted from act to schedule and narrowed to exposed AV:N and PR:N. CVSS>=7 efficiency is about 6% (EPSS v4 intro post). CISA dropped CVSS for FCEB prioritisation (BOD 26-04). Edge median CVSS is 9.8, so a 9.0 cut barely discriminates.
5. EPSS 0.10 kept for "act" only when exposed. 0.04 added as the "schedule" floor. FIRST equates 0.04 to about the 90th percentile and the size of CVSS Critical. 0.10 is about the 88th percentile per FIRST's article, not a FIRST recommendation. Both must be re-checked on v5 output before shipping (v5 released mid-2026 and calibration changed; no published v5 threshold stats found).
6. Exploitation=poc and Automatable=yes added at "schedule": SSVC definitions and CISA's table (non-KEV, not exposed, automatable = 60 days).
7. Display, not rule: ransomware flag, EOL status, AV and PR from vector, KEV dueDate and days overdue, EPSS probability with percentile (FIRST's format), SSVC source and version.

Recommended against, in the notes:

- LEV (NIST CSWP 41): derived from EPSS history, a proposal with no feed, not explainable to a technician.
- GreyNoise: terms limit free use to non-commercial or internal use and about 50 searches per week. Per-IP.
- Shadowserver data: subscription reports per network owner, no open per-CVE feed with clear terms.
- ENISA EUVD exploited flag: a subset of KEV per VulnCheck. Licence unconfirmed.
- inthewild.io until its licence text is confirmed. Exploit-DB content (GPLv2+) beyond CVE-ID presence.
- Multiplying EPSS by CVSS or any composite score (FIRST warns against it).
- A rule on "management interface only": no structured data.
- Percentile as the rule input (FIRST: use the probability).
- Relying on Vulnrichment as the only source of SSVC (sync gaps, open issues) or on the repo alone.
- Using absence from KEV as "not exploited" on EOL edge gear (23.7% overlap).

Open items for the team, from the notes:

- Compute our own coverage and efficiency at 0.04 and 0.10 on EPSS v5 against KEV-edge CVEs in our corpus (a local oracle; vendor figures are not).
- Measure Vulnrichment coverage of new CVEs from cvelistV5.
- Confirm FIRST's production version and the EPSS data terms (Get the Data page).
- Find the BOD 26-02 EOS list location and format.
- Confirm the KEV licence text and the inthewild.io licence.

## 5. Positioning: home pages, hero lines and pitch claims (r5)

Method note: pages were read through a fetch tool that summarises with a small model, so "verbatim" quotes are as returned by that tool and may miss text that loads by JavaScript. Items it could not read are marked "not confirmed". No page was viewed in a browser. Observed 2026-12-02.

### 5.1 Home pages of comparable tools

| Tool | Hero headline and subhead (verbatim) | Primary CTA | First 30 seconds, no account | Section order | Trust |
|---|---|---|---|---|---|
| endoflife.date (https://endoflife.date) | No headline. First text: "End-of-life (EOL) and support information is often hard to track, or very badly presented." Then: "endoflife.date documents EOL dates and support lifecycles for various products." | None labelled; search box | Search or browse a product, read dates, use API or iCalendar feed | Nav, intro, Popular pages by category, Last added, Contributing, Sponsors, Credits | "currently tracks 490 products", Source link (GitHub), API, Known Users page, sponsor |
| OSV (https://osv.dev) | "A distributed vulnerability database for Open Source" / "An open, precise, and distributed approach to producing and consuming vulnerability information for open source." | "Search Vulnerability Database"; secondary "Use the API" | Search; curl example against API; install scanner | Hero, quick links, ecosystems with counts, schema sample JSON, data sources, API, scanner, remediation, open source | Named upstream sources, per-ecosystem counts, public repo |
| Have I Been Pwned (https://haveibeenpwned.com) | Title tag: "Have I Been Pwned: Check if your email address has been exposed in a data breach." Subhead: "Check if your email address is in a data breach." | "Check" button | Type an email, get an answer at once | Check form, breach history, pastes, stats, sponsor | Terms link only on the home page; k-anonymity is on the Pwned Passwords page (see 5.2). The fetch did not show a privacy statement: not confirmed whether one exists in the live page |
| crt.sh (https://crt.sh) | "crt.sh | Certificate Search" / "Enter an Identity (Domain Name, Organization Name, etc), a Certificate Fingerprint (SHA-1 or SHA-256), or a crt.sh ID:" | The input box | Search immediately | One input, "Advanced..." link, footer | Sectigo and GitHub logos only; trust comes from the answer |
| SSL Labs (https://www.ssllabs.com/ssltest/) | "SSL Server Test" | Hostname field | Test a host | Header, heading and short description, privacy note, input, Recently Seen, Recent Best, Recent Worst, footer | Verbatim: "Please note that the information you submit here is used only to provide you the service." and "We don't use the domain names or the test results, and we never will." Checkbox: "Do not show the results on the boards" |
| OpenCVE (https://www.opencve.io) | "Turn CVE noise into actionable vulnerability intelligence customized for your business" / "OpenCVE helps security teams explore, enrich, and track vulnerabilities from NVD, MITRE, CISA..." | "Start for free" with "No credit card required" | Sign up (free plan), or use the live CVE search further down the page | Hero, stats bar, challenge, benefits, feature cards, explorer, AI enrichment, remediation, automation, teams, CTA, FAQ, live search | "4000+ organizations", 400k+ CVEs, 245k+ products, source links, GitHub link. Note: a vendor-style page with paid tiers |
| Trivy (https://trivy.dev) | "The All-in-One Security Scanner" / "Use Trivy to find vulnerabilities (CVE) & misconfigurations (IaC) across code repositories," "binary artifacts, container images, and Kubernetes clusters." | "Get started", "Read the Docs" | No install command on the page; one click to docs | Hero with Go and Apache-2.0 tags, partners, community, testimonials (GitLab, Mastercard, Deutsche Bahn and others), footer | Licence tag, named user quotes |
| Shodan (https://www.shodan.io) | "Search Engine for the Internet of Everything" / "Shodan is the world's first search engine for Internet-connected devices." | "Sign Up Now" | Not confirmed (page does not say) | Hero, platform, monitor, intelligence, trust stats, developers, enrichment, integrations, FAQ, repeat CTA | "More than 3 million registered users across the world", "89% of the Fortune 100" |
| CISA KEV (https://www.cisa.gov/known-exploited-vulnerabilities-catalog) | "Known Exploited Vulnerabilities Catalog" / "CISA maintains the authoritative source of vulnerabilities that have been exploited in the wild." and "Organizations should use the KEV catalog as an input to their vulnerability management prioritization framework." | Search box and filters | Filter, download CSV or JSON, subscribe | Intro, filters, download formats, subscribe, table (1810 results shown) | Authority of the publisher |
| Fortinet Upgrade Path Tool (https://docs.fortinet.com/upgrade-tool) | Intro: "The upgrade path tool provides recommended upgrade paths based on tested, valid point-to-point upgrades." | Four inputs: product, model, current version, target version | Fill four fields, get an ordered path, export CSV, TSV or JSON | Single form then result | Vendor authority. States it shows only the shortest validated path |
| runZero (https://www.runzero.com) | "Every asset. Every attack path. Every exposure." / "Defenders should win by default. Even against AI." | "Try runZero" (free trial). Community Edition free "for home use and environments with fewer than 100 assets" | Trial signup | Hero, logos, acquisition news, three benefit blocks, case studies, CTA | Logos, case studies with numbers (for example "20+ hours saved weekly" at one customer), "no agents, no credentials, and no appliances required" |
| CIPP (https://cyberdrain.com/products/cipp/) | "Transform Your MSP Operations with CIPP" / "comprehensive management platform designed specifically for Managed Service Providers" | "Get CIPP"; secondary GitHub, "Join Our Discord" | Not confirmed | Hero, why it exists, four pillars (Community-Driven, Open Source, Built by MSPs for MSPs, Real Solutions), stats, features, testimonials from five named MSP leaders, CTA, footer | Named testimonials. Stats "9000+ active MSPs" versus "8,000+ CIPP users" in the hero (inconsistent on the page). "50000+ hours saved monthly" unsourced. The page never says "free" |

Not read: urlscan.io gave only "urlscan.io / A sandbox for the web" with no hero CTA (account needs not confirmed). deps.dev, securityheaders.com, cvedetails.com, the greynoise Visualizer, secalerts.co and the shodan search box all failed (403 or empty). Not confirmed.

Lessons in the notes:

- Tools that answer at once (HIBP, crt.sh, SSL Labs, Fortinet upgrade tool) put one input first and almost no marketing. The page is the product.
- endoflife.date is the closest shape to a no-input table: a plain intro, then a browsable list grouped by category, with API, iCal feed, GitHub link, product count and "last added" as proof of life. No CTA.
- OSV and KEV pair a search with a machine-readable download (API, CSV, JSON) in the first screen.
- Vendor pages (OpenCVE, Shodan, runZero) lead with sign-up or trial and put proof in logos and user counts. A free, no-account tool cannot and need not copy that.
- CIPP's own page leans on named testimonials and stats. The numbers are self-reported and inconsistent.

### 5.2 Local-first and privacy-first copy

- CyberChef (https://gchq.github.io/CyberChef/ and https://github.com/gchq/CyberChef, 2026-12-02): "CyberChef runs entirely within your browser with no server-side component". "your Input data and Recipe configuration are not sent anywhere". README: "none of your recipe configuration or input (either text or files) is ever sent to the CyberChef web server." and "all processing is carried out within your browser, on your own computer." Offline route: download a full copy and run it "in a segregated network or where there is limited or no Internet connectivity". It also lists its exceptions: "There are three operations that make calls to external services". Best model found: claim, mechanism, offline download, honest exceptions.
- SSL Labs (above): a short purpose-limitation promise, "we never will".
- Troy Hunt, Pwned Passwords v2, 2018-02-21 (https://www.troyhunt.com/ive-just-launched-pwned-passwords-version-2/): explains k-anonymity concretely, "take just the first 5 characters", "the partial hash I was sent could be any one of 475 different possible values." Admits a limit: "you need to trust the operator of the service", and offers self-hosting for those who do not. Pattern: show the mechanism with a number, then state what still needs trust.
- Small browser-only tools (for example dev.to posts and https://github.com/FumingPower3925/libreutils, AGPL, PWA for offline): "runs entirely in your browser", "no uploads", "no accounts". A search summary noted the claim is only checkable by watching the browser Network tab, and that closed-source tools cannot be audited. Common but weak alone. Open source plus a network-tab invitation plus an offline download is stronger. The "network-tab challenge" as a named pattern: not confirmed as a recognised convention, only inferred.

Implication in the notes: the credible stack is (1) one plain sentence of what is not sent, (2) the mechanism, (3) a way to verify (source, network tab, offline file), (4) stated exceptions (the tool still downloads the public rules file).

### 5.3 MSP adoption channels

- CIPP:
  - Created by Kelvin Tegelaar. Started 2021 per a Nerdio guide (https://getnerdio.com/?p=7966). Described as born of "necessity and, dare I say, a touch of spite" (https://www.techpartner.news/video/cyberdrains-kelvin-tegelaar-on-how-spite-driven-development-helped-create-a-msp-tool-622341).
  - Podcast 2024-12-19 (https://businessof.tech/podcast/open-source-msp-solutions-community-growth-ai-integration-in-saas-management-w-kelvin-tegelaar/): "open-source, multi-tenant management solution", about 7,000 active MSPs (self-reported), free and open source with optional paid support. Contributors are mostly sysadmins. Kept apart from his MSP to avoid conflict of interest.
  - Community page (https://cyberdrain.com/products/community/, 2026-12-02): "8200+" Discord members, "1500+" daily active users. Channels: Discord (primary), r/msp, LinkedIn, GitHub, CTF events. "Every feature comes from real MSP feedback".
  - Sponsors: GitHub Sponsors covers Azure costs. NinjaOne an early backer (ChannelE2E: https://channele2e.com/news/microsoft-365-management-software-for-msps-cyberdrain-cipp-gains-early-adopters, read only in the search summary). Joined Microsoft's #IntuneForMSPs.
  - Not confirmed: the Discord founding date, the early growth path, or what first post launched it. All adoption numbers are the vendor's own.
- r/msp: official rules not read. Mirrors show a "Weekly Promo and Webinar Thread". Vendors are asked to put self-promotion there and "Threads that are posted elsewhere will be removed". URL shorteners are auto-removed. Only direct links to your own site (https://axebps-redlib.hf.space/r/msp/comments/1jnupta/weekly_promo_and_webinar_thread). Not confirmed against the live sidebar.
- MSPGeek: a summary says it has "very strict moderation rules about vendor participation". Vendors can answer questions, not sell (search summary of the ChannelE2E piece, https://www.channele2e.com/perspective/from-outsider-to-trusted-voice-participating-in-msp-communities-the-right-way; the page itself returned 403). Not confirmed first-hand.
- What MSPs respond to, from trade articles only (search summaries, not first-hand): peer experience over vendor pitches. Business value over "speeds-and-feeds". They spot sellers quickly. Bad-mouthing competitors backfires. Top r/msp complaints are switching, pricing and the vendor relationship (https://bigideasdb.com/msp-software-pain-points-2026). Not confirmed: any r/msp thread about a free or open-source tool launch.
- Not researched: newsletters, conference talks, MSP Slacks.

### 5.4 "Why not do it yourself": figures found

- CVE volume: 48,196 CVEs in 2025, about 132 per day (Cisco Talos, 2026-03-05, https://blog.talosintelligence.com/patch-track-repeat-the-2025-cve-retrospective/). The same piece: 54 KEVs targeted firewalls, VPNs and other network appliances. Other tallies: 48,185 versus 39,962 in 2024, +20.6% (Jerry Gamblin, via search summary, https://www.thestack.technology/cves-in-2025-analysis/). Sources disagree by a few thousand.
- Edge exploitation: of 181 network-edge vulnerabilities added to VulnCheck KEV in 2025, 42.5% tied to end-of-life or unsupported devices (VulnCheck State of Exploitation 2026, PDF dated about 2026-03-20). The figure was read only from a search summary because the PDF could not be parsed: not confirmed first-hand.
- KEV counts since 2024 in network edge: Ivanti 16, Palo Alto 10, Cisco 8, Fortinet 6 (CyberScoop, via search summary; page not opened; date not confirmed).
- Verizon DBIR 2025 via summary: only 54% of exploited edge vulnerabilities were patched before exploitation (https://securityboulevard.com/2025/07/the-2025-verizon-data-breach-report-a-wake-up-call-for-msps/; secondary).
- MSP practice: 63% of US MSPs use support ticket volume to gauge patching (Infrascale 2025 poll, https://www.infrascale.com/?p=21628; via summary).
- Cisco is changing disclosure: from July 2026 a risk-based model, with advisories on the first and third Wednesday, quarterly security updates per OS platform, low-risk findings no longer getting individual advisories, and "umbrella CVEs" that group several weaknesses under one CVE ID with the highest score (https://sec.cloudapps.cisco.com/security/center/resources/risk-based-disclosure). Cisco says AI-accelerated discovery drove it. The notes say this supports the point that advisory text is getting coarser and harder to read by hand.
- Fortinet PSIRT list page showed "Total: 290" with no year or filter visible (https://www.fortiguard.com/psirt). Not confirmed as a 2025 figure.
- NOT FOUND:
  - Per-year advisory counts for Fortinet, Cisco, SonicWall, Ivanti, Palo Alto.
  - Hours per week an MSP spends reading advisories.
  - A measured share of alerts that do not apply to the installed version.
  - Closest: Red Hat says version-only scanners produce false positives and false negatives (https://www.redhat.com/it/blog/assessing-red-hat-ansible-automation-platform-vulnerabilities). A TuxCare survey figure "42%" of respondents say false positives interfere with threat hunting (survey scope unknown, not usable). A CAPE paper's 43.3% is about reachability, a different problem. Do not use.
- The only hard number for "alerts that do not apply" is the owner's own pilot: FortiOS 7.6.8, 10 CVEs name the product, 1 applies. WatchGuard Fireware 2026.4, 17 name it, 0 apply. The notes say to publish it with the method, as it is the only evidence.
- Fix for the gap in the notes: count per-vendor CVEs from the CVE record data the project already ingests, and publish it with the date.

### 5.5 One-line descriptions (verbatim) and formula

1. endoflife.date: "endoflife.date documents EOL dates and support lifecycles for various products." (what it holds, neutral)
2. OSV: "An open, precise, and distributed approach to producing and consuming vulnerability information for open source." (mechanism and values)
3. OSV-Scanner: "Use OSV-Scanner to find existing vulnerabilities affecting your project's dependencies." (outcome)
4. Grype: "A vulnerability scanner for container images and filesystems." (category and object)
5. Trivy: "The All-in-One Security Scanner" (category; "all-in-one" is a weak claim)
6. Nuclei: "Nuclei is a fast, customizable vulnerability scanner powered by the global security community" (mechanism and community)
7. HIBP: "Check if your email address is in a data breach." (outcome as a command)
8. CyberChef: "The Cyber Swiss Army Knife." (metaphor)
9. CISA KEV: "CISA maintains the authoritative source of vulnerabilities that have been exploited in the wild." (authority)
10. Shodan: "Shodan is the world's first search engine for Internet-connected devices." (category and first)
11. OpenCVE: "Turn CVE noise into actionable vulnerability intelligence customized for your business" (contrast: noise to action)
12. endoflife.date, first line: "End-of-life (EOL) and support information is often hard to track, or very badly presented." (problem statement, contrast with the status quo)
13. Fortinet Upgrade Path Tool: "The upgrade path tool provides recommended upgrade paths based on tested, valid point-to-point upgrades." (mechanism)

Formulas seen: outcome (HIBP, OSV-Scanner), category plus object (Grype, Shodan), mechanism (OSV, Fortinet), contrast with a pain (endoflife.date, OpenCVE), audience ("designed specifically for Managed Service Providers", CIPP). The endoflife.date problem line is the cheapest "why bother" argument in the set. Nuclei's "zero false positives" is the kind of claim practitioners distrust.

### 5.6 Claims practitioners distrust

- "AI-powered": "mean[s] everything and nothing at the same time" (Cyderes, https://www.cyderes.com/resources/ai-powered-soc-vendor-claims). An RSA recap says vendors renamed legacy features with AI labels (https://www.sumologic.com/blog/rsa-conference-ai-washed-ai-cybersecurity.md).
- "Single pane of glass": TechTarget, "what sounds too good to be true often is" (https://www.techtarget.com/cybersecurity/feature/CISO-checklist-Cybersecurity-platform-or-marketing-ploy).
- "Military-grade": Cyderes says it just describes standard AES-256.
- Buzzy slogans make practitioners "roll their eyes, take you less seriously" (SecurityWeek, https://www.securityweek.com/know-your-audience-when-speaking-to-security-practitioners/). Prove claims with data.
- Also: "zero false positives" (Nuclei README) and unsourced stats (CIPP's "50000+ hours saved monthly") are the same class. Fear statistics without a source: no first-hand page measured; inferred.
- For this product the equivalents are "safe", "secure", "complete coverage", "real-time" and "zero false positives".

### 5.7 Three home-page outlines

**A. Primary action: the lookup table, no input (endoflife.date shape)**

1. One-line statement and a two-line "what this table is" (plain text, no hero image).
2. Search box above the table, filter by vendor.
3. Table: product, release train, lowest clear version, date, link to the evidence. Per-row "unverified" markers with the reason.
4. "Check your own version" strip: a link to the browser checker.
5. Coverage and miss rate per vendor.
6. "Nothing is uploaded" block: what is fetched (whole public files), how to check (network tab, source, offline file).
7. Data and licence: JSON files, API-like URLs, last-updated time, GitHub.
8. CLI download for MSPs.

Evidence: endoflife.date (no CTA, grouped list, "currently tracks 490 products", API, iCal, last added, source link). KEV (filters plus CSV and JSON in the first screen). OSV (counts per ecosystem). Best for search traffic and for being cited and linked. Weak at showing the "10 named, 1 applies" difference on its own.

**B. Primary action: paste a version, get a verdict (HIBP, crt.sh, SSL Labs, Fortinet tool shape)**

1. Headline plus one input pair: product and version (or a pasted list of a few devices).
2. Result block: affected, not affected, unverified with the reason, and the fix version. Always show "N CVEs name this product; M apply".
3. Privacy line under the box (SSL Labs style) with the verification route.
4. Worked example (FortiOS 7.6.8: 10 named, 1 applies) as a clickable sample.
5. The table of lowest clear versions.
6. Limits and miss rate per vendor; never "safe".
7. CLI for fleets and CSV.
8. Open data and licence.

Evidence: HIBP, crt.sh, SSL Labs and Fortinet's tool all win in the first 30 seconds with one input and almost no copy. CyberChef shows how to make the "stays in your browser" claim. Best for first use and for showing the contrast. Risk: a version alone is not enough input for some vendors (model, train). The Fortinet tool needs four inputs, so test how many inputs are tolerable.

**C. Primary action: download the CLI (Grype, OSV-Scanner, Trivy, CIPP shape)**

1. Headline, subhead, install command block per OS, and a "Get the CLI" button.
2. Sample output pane (per-client report with verdicts and priority).
3. How it works in four steps: CSV or console read-only key, match locally, rank with KEV, EPSS and CVSS, write per-client files.
4. Local-first block, with a network-capture invitation.
5. The lowest-clear-version table and the browser checker as "try without installing".
6. Limits, miss rate, licence, GitHub.
7. Community: where to ask (GitHub, one MSP forum thread).

Evidence: Grype's README leads with a one-line install and `grype alpine:latest`. CIPP's pitch stacks open source, built by MSPs for MSPs, and community. Trivy's own page has no install command and relies on docs, which is a weaker first 30 seconds. Best for the MSP who already has a CSV. Worst for the first visit of a small shop.

Recommendation from the evidence, as written in the notes: outline B on the home page with A's table directly beneath and C as the secondary button. Not confirmed by any test with users.

### 5.8 Five candidate hero lines

1. "Which of these CVEs actually apply to the firmware you run?" with subhead "Version-level answers for firewalls, VPNs, switches and NAS from the vendor's own CVE data. Nothing you type leaves your machine."
2. "10 CVEs name your FortiOS. 1 applies." (uses pilot numbers; needs the method published next to it)
3. "Patched, or just mentioned? Check your edge devices by exact version."
4. "The lowest safe-to-run firmware per product and release train, with the reason for each row." (the notes say to avoid the word "safe" per project rule and use "lowest clear version")
5. "Free, open vulnerability matching for the gear you manage. Runs on your machine. Shows what it cannot verify."

### 5.9 Three strongest "what you get that you could not get alone" claims the facts support

1. Version-level verdicts, not mentions: a patched version stops appearing as a problem.
   - Support: the pilot (FortiOS 7.6.8: 10 name the product, 1 applies; WatchGuard 2026.4: 17 name it, 0 apply).
   - Outside support: Red Hat says version-only scanning gives false positives and negatives. Cisco is moving to grouped "umbrella" CVEs and fewer low-risk advisories, which makes hand-reading harder.
   - Caveat: no published rate for how often this happens. The pilot is two products.
2. One ranked list across vendors, built from KEV, EPSS and CVSS, with an "unverified, and why" bucket instead of silence.
   - Support: about 132 CVEs a day in 2025 (Talos), 54 KEVs against network appliances in 2025, and no single vendor feed ranks across vendors (inferred, not tested).
3. Nothing about your clients leaves your machine, and the data and rules are open to inspect, with a published miss rate per vendor.
   - Support: CyberChef and Pwned Passwords show this is a credible, citable pitch. The claim is checkable (source, offline binary).
   - Caveat: miss rate figures must exist before the claim is made.

### 5.10 Could not confirm

- Per-year advisory counts for Fortinet, Cisco, SonicWall, Ivanti, Palo Alto.
- Hours per week spent on manual tracking. A measured share of non-applicable alerts.
- r/msp current rules, MSPGeek rules, any thread on a free-tool launch, how CIPP first spread.
- Hero text and first-use for deps.dev, cvedetails, the greynoise Visualizer, secalerts, securityheaders and urlscan (blocked or empty).
- VulnCheck and CyberScoop figures were not read first-hand.

## 6. End-of-life data sources (r6)

Researched 2026-12-02. Web-only. "(search, not confirmed)" marks anything taken from a search summary. WebFetch returns a model summary of each page, so quotes are as returned by it. Verify any licence text before relying on it.

### 6.1 endoflife.date

Fetched: https://endoflife.date/api/v1/products (generated_at 2026-12-02T03:10:49Z, schema_version 1.2.1, 490 products), tag and product endpoints, the GitHub repo, README, LICENSE and CONTRIBUTING.md.

Coverage of our pilot and candidate products (checked by fetching /api/v1/products/<slug> or /api/v1/tags/<tag>):

| Product | On endoflife.date? | Detail |
|---|---|---|
| FortiOS | YES (`fortios`) | 8 cycles, 6.0 to 8.0. Has "End of Engineering Support" and "End of Support" per train (8.0 EoS 2030-10-21; 7.2 EoS 2026-09-30). Product lastModified 2026-05-01. Last data commit "Update fortios.md with new version 8.0" 2026-04-22 |
| FortiManager | no (tag `fortinet` has only fortios) | |
| SonicWall (SonicOS, SMA) | no (404 on `sonicwall`) | |
| Cisco FTD, Meraki MX, NX-OS | no | Only `cisco-ios-xe` (21 cycles, modified 2026-11-22) and `splunk` carry tag `cisco` |
| Ubiquiti UniFi, airMAX | no (404 on `unifi`) | |
| WatchGuard | no | no tag |
| QNAP, QTS | no (404 on `qts`) | |
| Netgate pfSense | no (404 on `pfsense`) | |
| Sophos | no (404) | |
| Synology DSM | no (404 on `synology-dsm`) | |
| Palo Alto PAN-OS | YES (`panos`) | 26 cycles, 1.3 to 12.2. Modified 2026-11-26. Also `pangp`, `cortex-xdr` |
| MikroTik RouterOS | YES (`routeros`) | 93 cycles, modified 2026-11-25 |
| Ivanti, Zyxel, DrayTek, TP-Link, Aruba | no (no tag or product match) | `hpe` tag = Zerto only |
| Also present | `big-ip`, `sns-hardware` (Stormshield firewall hardware, in category "device"), `citrix-vad` | |

Note: the first all-products query was filtered by a summariser. Absence for ivanti, zyxel and the rest rests on the tag list (87 tags, none for them) plus that query. Not individually 404-checked for every slug.

- Software trains only for the vendors above (category "os"). No per-hardware-model data except Stormshield (`sns-hardware`).
- Licence: the repo LICENSE is "Copyright 2020 endoflife.date contributors" plus standard MIT text covering "software and associated documentation files". It does not mention data. README: "Licensed under the MIT License." Product descriptions are adapted from English Wikipedia "under CC BY-SA 3.0 license" (descriptions, not dates). CONTRIBUTING.md has no data licence statement. The API docs pages (https://endoflife.date/docs/api/, /docs/api/v1/) returned only a Swagger UI title, so no API terms were captured: NOT CONFIRMED. README: "The API is currently in Beta, and breaking changes can happen." Verdict in the notes: the data licence is implied MIT at best, not explicit. Ask the maintainers to confirm in writing (open an issue) before redistributing. Dates are facts, so legal risk is low, but we cannot quote an explicit data licence.
- Bulk: no bulk JSON file documented. The API endpoint /api/v1/products lists all, and per-product /api/v1/products/<slug>. The git repo (products/*.md, Markdown with YAML frontmatter) is the bulk source. A CI job can pull about 5 to 10 product endpoints and publish our own file.
- Contribution: a Markdown file in `products/`, JSON schema, `bin/lint-product.sh`, Netlify deploy preview. Closed PRs sampled 2026-12-01 and 02: 4 of 6 merged in 17 to 18 hours, 2 closed unmerged. The repo shows 11,604 commits and daily activity. Healthy community.

### 6.2 Vendor machine-readable lifecycle sources

| Vendor | Source | Format | Auth | Redistribution terms | Status |
|---|---|---|---|---|---|
| Fortinet | support.fortinet.com Product Life Cycle page (Hardware, VM and Software, Services tabs) | HTML plus per-tab RSS feed plus file export (per Fortinet community tip, https://community.fortinet.com/t5/Customer-Service/Technical-Tip-Product-Life-Cycle-Information-on-Fortinet/ta-p/194438) | None ("Access the Product life Cycle without login to support portal") | Not found. Direct fetch of the page returned only "Ticketing"; RSS URL not captured. Not confirmed | Best vendor source. Dates: End of Order, Last Service Extension, End of Engineering Support, End of Support |
| Cisco | EoX API, https://developer.cisco.com/docs/support-apis/eox/ | REST JSON or XML. Query by date range, PID, serial, or SW release string with OS types IOS, IOS XR, NX-OS, ASA | Required: error text "Access denied. You are not authenticated to the End-of-Life web service." Overview says "customers and partners". Eligibility and terms not found | No terms on page. Not confirmed; assume not redistributable | Needs a Cisco account. Unlikely to allow republishing |
| SonicWall | https://www.sonicwall.com/support/product-lifecycle-tables | HTML tables (hardware: TZ models with Last Order Day, ARM and LRM begin, End of Support); PDFs linked | Public tables; MySonicWall login for others | No terms found | HTML only. Software policy: "supports the latest General Release and the two latest Feature Releases/Maintenance Releases"; no train table |
| WatchGuard | https://www.watchguard.com/wgrd-trust-center/end-of-life-policy | HTML tables (Firebox hardware EOS and EOL, APs, services) | None | None found | HTML only. Hardware, no Fireware train list. Policy: EOS up to 5 years before EOL. Downloads stay "for an additional 90 days after the product reaches its End-of-Life date". Example EOL: T15 March 2027 (search, not confirmed) |
| Ubiquiti | https://help.ui.com/hc/articles/1500001268521 (Vintage and Legacy) | HTML article (Zendesk help centre, also `/api/v2/help_center/.../1500001268521.json`) | Direct fetch returned HTTP 403 | Unknown | NOT CONFIRMED. Trackers say Ubiquiti often publishes no exact EOL date (search) |
| QNAP | https://www.qnap.com/go/product/status | HTML, likely JS rendered (fetch returned no table) | None | None found | Per-model "Technical Support and Security Updates" date (search, not confirmed). QTS 5.2 long-term support to Aug 2029 (search, not confirmed) |
| Netgate | https://docs.netgate.com/pfsense/en/latest/releases/versions.html | HTML tables with icons: supported, unsupported, future. No dates | None | None | HTML only, no EOL dates. "Current supported release" flag only (CE 2.9.x, Plus 26.07.x as of fetch) |
| Palo Alto | https://www.paloaltonetworks.com/services/support/end-of-life-announcements/end-of-life-summary | HTML. PAN-OS and Panorama table with release date, Standard and Extended Support end dates, 12.2 down to 1.3. Hardware is a separate "Hardware End-of-Life Summary" page | None | None found | Already on endoflife.date for PAN-OS |
| Sophos | https://www.sophos.com/en-us/support/lifecycle-policy | HTTP 404 | | | NOT CONFIRMED |

Net, from the notes: no pilot vendor publishes a documented machine-readable (JSON, CSV, CSAF or OpenEoX) lifecycle feed that could be confirmed. Fortinet has RSS and export (unverified here). Cisco has an authenticated API. The rest are HTML or PDF.

### 6.3 CVE record signals (measured)

Method: downloaded the CISA KEV JSON (catalogVersion 2026.11.30, 1810 entries). Took the 4 newest KEV CVEs per vendor (Cisco, Synology, SonicWall, Ivanti, Fortinet, Palo Alto, MikroTik, Zyxel, Ubiquiti, WatchGuard, TP-Link, DrayTek, Sophos, QNAP). Fetched each from https://cveawg.mitre.org/api/cve/<id>. 53 records fetched, 0 errors. Biased sample (KEV, newest per vendor; older CVEs included for vendors with few recent). Script: scratchpad/scripts/measure.py.

- `tags: ["unsupported-when-assigned"]`: 3 of 53. Zyxel CVE-2024-40891 and CVE-2024-40890 (published 2025-02), TP-Link CVE-2025-9377. Zero for Fortinet, SonicWall, Cisco, Ubiquiti, WatchGuard, QNAP, Palo Alto, Ivanti, MikroTik, Sophos, DrayTek and Synology (and none for Netgate: no KEV entries).
- Those 3 also use the text "UNSUPPORTED WHEN ASSIGNED" or similar in the description. Zyxel example: the description begins "UNSUPPORTED WHEN ASSIGNED", "legacy DSL CPE Zyxel VMG4325-B10A firmware version 1.00(AAFR.4)C0_20170615", defaultStatus "unaffected", one version `<= ...` status "affected".
- No "end of life" or "no longer supported" phrases in any other description (regex: end of life, end of support, end of service, no longer supported, no longer maintained, unsupported, EoL, EoS).
- defaultStatus seen: "unaffected" (Fortinet, Palo Alto, Zyxel, MikroTik, Ubiquiti, WatchGuard), "unknown" (Cisco, SonicWall), "affected" (Ivanti, Synology). Version status values: affected, unaffected, unknown. Nothing in version status marks EOL trains.
- Conclusion in the notes: the tag is used by only some CNAs (Zyxel, TP-Link) for legacy hardware. For our pilot vendors it is absent. It can be a bonus "unsupported at assignment" flag on a CVE, but it cannot be the EOL source. The sample is small (not a census).
- The schema doc fetch (CVE_Record_Format_5.2.0.md) returned 404, so the tag's formal definition was not quoted.

### 6.4 CISA BOD 26-02

Fetched https://www.cisa.gov/news-events/directives/bod-26-02-mitigating-risk-end-support-edge-devices. Title "BOD 26-02: Mitigating Risk From End-of-Support Edge Devices", issued February 05, 2026.

- Requirements: immediately update vendor-supported edge devices running EOS software. At 3 months, inventory devices on the "CISA EOS Edge Device List" and report using a CISA template. At 12 months, decommission listed devices with an EOS date on or before the deadline. At 18 months, decommission all identified EOS edge devices. At 24 months, a continuous discovery process.
- Definitions: EOS = "Hardware devices, firmware, and software versions that no longer receive timely, supported updates". Edge = devices "on the boundary of an agency's network and ... accessible from the public internet".
- The list: "CISA developed an EOS Edge Device List". "This preliminary repository provides information on devices that are already EOS or soon-to-be EOS". "This list will include the IT product name, version number, and end of support date." The page links no file, gives no format and no licence. One search result calls it internal (not confirmed). Conclusion: no public machine-readable CISA EOS list found.
- KEV: JSON schema fields are cveID, vendorProject, product, vulnerabilityName, dateAdded, shortDescription, requiredAction, dueDate, knownRansomwareCampaignUse, forensicTriage, notes, cwes. No EOL field. Only free text in shortDescription for some entries ("could be end-of-life (EoL) and/or end-of-service (EoS)", for example Apache Axis, Idunno AntiCsrf; first 100k chars read only).
- KEV licence (https://github.com/cisagov/kev-data): "This data repository is licensed under the CC0 license, which allows for universal public domain use of the information here."

### 6.5 Community and standards

- OpenEoX (OASIS TC): purpose "standardizes how End-of-Life (EoL) and End-of-Support (EoS) information is exchanged". Co-chairs from Cisco and DHS CISA. The latest item on the committee page is an invitation to comment on Core Schema v1.0 CSD01, dated 2026-07-14 by URL. Public review closed 2026-08-13 per an endoflife.ai article (2026-08-03; secondary). Not a finished OASIS Standard as far as found. No vendor identified as publishing OpenEoX data (secondary source: "most don't"). The original repo github.com/OpenEoX/openeox is archived and moved to github.com/oasis-tcs/openeox (MIT on the old repo; the new repo falls under OASIS policies).
- CLE: published as ECMA-428, 1st edition, December 2025 (search, not confirmed by fetch), under Ecma TC54-TG3. OWASP hosts the project. An OWASP blog (2026-04-15) says OpenEoX and CLE are coordinating. No publisher data found.
- xeol (xeol-io/xeol): Apache-2.0 scanner that uses endoflife.date as a source. No dataset of its own.
- endoflife.ai: re-publishes endoflife.date data (says MIT) plus claims per-model data for QNAP and Ubiquiti. Its own licence and terms are not stated on the page read. Third-party. The notes say do not depend on it. eol.network also lists QNAP (search, not fetched).
- No open dataset of hardware model EoS or EoL for pilot vendors found.

### 6.6 Why it matters (VulnCheck)

- Primary: https://www.vulncheck.com/blog/network-edge-device-report-2026, dated March 23, 2026. Wording: "42.5 percent of vulnerabilities exploited in 2025 affected devices that are end of life or likely end of life" (the bullet continues about products at end of sale). Scope per page: "network edge devices with evidence of exploitation in VulnCheck KEV". Also "65 percent of vulnerabilities exploited by botnets affect end of life or likely end of life products."
- The blog does not state the denominator or how "likely end of life" was decided. It links the full PDF (https://wwv.vulncheck.com/hubfs/Research/Exploring-Network-Edge-Devices-VulnCheck-State-of-Exploitation-2026.pdf, not fetched). A search summary said 181 edge vulns in 2025 (not confirmed; absent from the blog).
- So: 42.5% is of edge-device vulnerabilities in VulnCheck KEV, not of all exploited vulnerabilities, and includes "likely" EOL. The notes say to cite it as "VulnCheck, 2026".

### 6.7 Recommendation in the notes (v1)

1. Add a small `lifecycle` display object per catalog product train or hardware family, with `status` in {supported, end_of_engineering_support, end_of_support, unknown}, `eos_date`, `source_url`, `as_of`. Default and fallback is `unknown`, never "supported".
2. Software trains: a weekly CI job reads the endoflife.date API for `fortios`, `panos`, `routeros` (and `cisco-ios-xe` if relevant) and writes them into our published file with the source URL and fetched date. Before shipping, open an issue on the endoflife.date repo asking for explicit confirmation that product data may be redistributed (licence is MIT at repo level, unclear for data). Contribute missing pilot trains upstream by PR (merge in about a day), for example SonicOS, Fireware OS, QTS, pfSense, UniFi. That gets community upkeep and shared data.
3. Everything else: hand-curate a small catalog table in `catalog/vendors/*.json` from vendor pages (read by a human, not scraped) for the trains and hardware families that matter to the pilot. Roughly 10 to 15 rows per vendor, 7 pilot vendors, about 70 to 100 rows. Record `source_url` and `as_of` per row. Fortinet's RSS and export (once confirmed) and the PAN-OS page cut work for those vendors.
4. Add the CVE `unsupported-when-assigned` tag as a separate per-CVE display flag (rare; Zyxel and TP-Link mainly).
5. Do not wait for OpenEoX or the CISA list. Revisit at v1.x.

Yearly upkeep: automated for 3 to 4 trains. For hand-curated rows, about 4 quarterly check-ups at about 2 hours each, which is about 1 day per year plus ad hoc EOL announcements (for example vendor emails).

Next best alternative: hand-curate everything in our own catalog with no dependency (about 1 to 2 days per year, no licence ambiguity, no upstream feed), adding endoflife.date later.

### 6.8 Not confirmed

- endoflife.date explicit data licence and API terms (docs pages returned nothing useful).
- Fortinet lifecycle page content, RSS URL, redistribution terms (page fetch returned "Ticketing"). Terms for Cisco EoX access and redistribution. Ubiquiti and Sophos pages (403, 404). QNAP status page content (not rendered). The full VulnCheck PDF method and the 181 denominator.
- ECMA-428 and OpenEoX final status (secondary sources only). CISA EOS list public availability (none found, not proven absent).
- Absence of ivanti, zyxel, draytek, tp-link and aruba from endoflife.date rests on the tag list plus a filtered product list, not 404 checks per slug.

## 7. Workaround, condition and upgrade-target sources (r7)

Method note: sample IDs came from the NVD 2.0 API (filter by CNA source id, publish date 2026, evenly spaced). Each record was then fetched from https://cveawg.mitre.org/api/cve/<ID> on 2026-12-02 and counted with jq. "Condition in words" is a REGEX HEURISTIC on description plus configurations (only, when, if ... enabled, configured, exposed), not a human read. Treat it as a rough lower bound. The environment's 2026 data contains some unusual ID numbers (for example CVE-2026-126144). The agent used the data as served. It did not reach the 8 vendors marked "not measured" (time: about 5 minutes per vendor against cveawg).

### 7.1 CVE JSON 5.x fields

Schema: https://raw.githubusercontent.com/CVEProject/cve-schema/main/schema/CVE_Record_Format.json, fetched 2026-12-02. dataVersion 5.x, default 5.2.0.

cnaPublishedContainer:

- `workarounds[]`: array of {lang, value, supportingMedia}. Schema text: "Workarounds and mitigations for this vulnerability." Free text. Need (b).
- `solutions[]`: same shape. "Information about solutions or remediations available". Free text. Need (c) fixed release.
- `configurations[]`: same shape. "Configurations required for exploiting this vulnerability." This is the field meant for need (a), free text.
- `exploits[]`: same shape, "Information about exploits of the vulnerability". Not a condition.
- `timeline[]`: {time, lang, value}. Dates of events (disclosure, fix). Not remediation.
- `references[].tags`: either an `x_` extension or a value from the reference-tags list (vendor-advisory, patch, mitigation, release-notes...). The enum list file (tags/reference-tags.json) was NOT visible in what was fetched, so the exact tag list is not confirmed here.
- `affected[]`:
  - `versions[]` {version, status affected, unaffected or unknown, versionType, lessThan (exclusive) or lessThanOrEqual, `changes[]` {at, status}}. `changes[]` are status flips inside a range, for example "affected up to 7.4.2, unaffected from 7.4.3 on". The client must sort.
  - `defaultStatus`.
  - `modules[]`: strings naming affected components, features or APIs (a candidate for "which feature"), optional.
  - `programRoutines[]`: function names.
  - `platforms[]`: "if the vulnerability is only relevant in the context of these platforms" (OS or arch; for devices this is hardware model at best).
  - `cpes`, `collectionURL` and `packageName` (packages).
- ADP container (not CNA): CISA-ADP adds metrics with SSVC (see 7.5).

### 7.2 Measurement: how often edge-vendor CNAs fill the fields (2026 records)

Counts are of n sampled published (non-rejected) records. wkSubst means a workaround present and not just "no workarounds". vadvTag means any reference tagged `vendor-advisory`.

| Vendor (assigner) | n | workarounds (any / substantive) | solutions | configurations | ref tag vendor-advisory | cond-in-words (heuristic) |
|---|---|---|---|---|---|---|
| Fortinet (fortinet) | 25 | 0 / 0 | 25 | 0 | 0 | 1 |
| SonicWall (sonicwall) | 25 | 0 / 0 | 0 | 0 | 25 | 0 |
| Cisco (cisco; filtered to records citing a CiscoSecurityAdvisory URL) | 25 | 0 / 0 | 0 | 0 | 0 | 1 |
| Palo Alto (palo_alto; 30 records, every 3rd of the 2026 CSAF list) | 30 | 29 / 12 | 30 | 30 | 29 | not run (configurations is filled instead) |
| Netgate or pfSense (assigned by VulnCheck, not Netgate) | 25 | 0 / 0 | 0 | 0 | 20 | 2 |
| Zyxel (first run, rejected not filtered) | 25 | 0 | 0 | 0 | 21 | 0 |
| QNAP (first run, rejected not filtered) | 25 | 0 | 25 | 0 | 0 | 0 |
| Ubiquiti, WatchGuard, Sophos, Ivanti, Synology | not measured | | | | | |

Caveats:

- Zyxel and QNAP came from the first run, which did not drop rejected records and used a weaker filter. Treat as indicative.
- Netgate total in the 2026 NVD window was only 30 records, all third-party assigned.
- Sophos showed only 2 records in NVD for its source id in 2026 (probed totals: 0, 1, 1 per window), so Sophos CVE volume is tiny.
- Ubiquiti: its CVEs are assigned through HackerOne's source id (support@hackerone.com), mixed with other vendors. Not measured.
- The Cisco first run (unfiltered) also picked up Splunk records (same assigner). Those fill workarounds (5/25) and solutions (11/25), so do not generalise Splunk numbers to network gear.
- Ivanti CNA UUID 3c1d8aa1-5a33-4ea4-8992-aadd6440af75 had 52 NVD records in 2026 (keyword probe). WatchGuard 5d1c2695-1a31-4499-88ae-e847036fd7e3 had 6 (Jan to Apr). The mapping of those UUIDs to the vendors is from the keyword match, not confirmed.

Real text examples (truncated):

- Fortinet `solutions` (CVE-2025-54820): "Upgrade to FortiManager version 7.6.0 or above / Upgrade to FortiManager version 7.4.3 or above / Upgrade to FortiManager version 7.2.11 or above / Upgrade to upcoming FortiManager version 6.4.16 or above". One line per train: this is the per-train fixed release. The same advisory's page also says "Workaround: If active, disable the 'fgtupdates' service." but that text is NOT in the CVE record (workarounds is null).
- Palo Alto `workarounds` (CVE-2026-0243): "Disable IPv6 on SD-WAN ION devices if not required." Many are "No known workarounds exist for this issue." (CVE-2026-0227).
- Palo Alto `configurations` (CVE-2026-0227): "This issue is applicable only to PAN-OS NGFW or Prisma Access configurations with an enabled GlobalProtect gateway or portal."
- Palo Alto `solutions` (CVE-2026-0227): a table "VERSION / MINOR VERSION / SUGGESTED SOLUTION ... PAN-OS 12.1 12.1.2 through 12.1.3 Upgrade to 12.1.4 or l[ater]".
- Cisco Splunk record (not network gear) `workarounds` (CVE-2026-131234): "The vulnerability affects instances with Splunk Web turned on. Turning Splunk Web off is a possible workaround."
- QNAP `solutions` (CVE-2024-14024): "We have already fixed the vulnerability in the following version: Video Station 5.8.2 and later".
- Cisco description with condition (CVE-2026-20120, ASA and FTD ACL OGS): description only. No workaround, solution or configurations fields on the 25 sampled Cisco network-gear records.
- Fortinet description with condition (CVE-2026-22153): "...FortiOS 7.6.0 through 7.6.4 may allow an unauthenticated attacker to bypass LDAP authentication of Agentl[ess VPN]..." (the enabling feature sits in prose).

Reading in the notes: only Palo Alto fills `workarounds` and `configurations` in the CVE record. Fortinet fills `solutions` (per-train fix lines) on 25/25 but nothing else. SonicWall and Cisco network-gear records are almost bare. They point to the advisory (SonicWall tags it, Cisco does not tag references). For the rest, the data lives only in the vendor advisory or its CSAF.

### 7.3 Machine-readable vendor advisories (probed 2026-12-02)

| Vendor | Machine-readable source found | Public without auth | Terms for reuse | Remediation content |
|---|---|---|---|---|
| Palo Alto | CSAF 2.0 provider: https://security.paloaltonetworks.com/.well-known/csaf/provider-metadata.json (role csaf_publisher, publisher category vendor, list_on_CSAF_aggregators true, mirror false, last_updated 2026-12-02). index.txt lists 557 files, 112 in 2026/. Per-CVE: /csaf/CVE-YYYY-NNNN and /json/CVE-YYYY-NNNN | yes | distribution.text "Copyright (c) 2024 Palo Alto Networks. All rights reserved."; TLP label CLEAR. No licence field | VEX style: `remediations` EMPTY in the two docs read (CVE-2026-0227, PAN-SA-2026-0013). product_status has `fixed` (18 ids), `known_affected` (7), `known_not_affected` (1). Description note only. Workaround and configuration text is in the CVE record, not the CSAF |
| Cisco | CSAF 2.0: https://www.cisco.com/.well-known/csaf/provider-metadata.json (publisher Cisco PSIRT; directory https://www.cisco.com/.well-known/csaf/<year>/<id>.json plus .sha512 and .asc). Fetched via WebFetch; curl from this machine got 403. openVuln API: https://apix.cisco.com/security/advisories/v2/OSType/{asa,iosxe,nxos,...}?version=X returns a `firstFixed` list | CSAF: yes. API: NO, needs a registered app plus OAuth token (token lifetime 3600 s). Registration says "Agree to the terms of service". Rate limits not stated on the pages read | CSAF doc has no licence or TLP fields. Legal Disclaimer note starts "CISCO DOES NOT MAKE ANY EXPRESS OR IMPLIED GUARANTEES OR WARRANTIES OF ANY KIND" (as-is). No explicit redistribution licence found. API ToS text not read (behind registration) | One doc read (cisco-sa-xe-webui-dos-ptaodaww, 2026): `remediations` = 1 item, category `vendor_fix`, "Cisco has released software updates that address this vulnerability."; product_status only `known_affected` (145 ids), no first_fixed. Document-level notes include "Workarounds" ("There are no workarounds that address this vulnerability.") and "Fixed Software" (points to Software Checker). So a workaround is free text in a note, and fixed releases are not structured in the CSAF |
| Fortinet | CSAF 2.0 per advisory: https://filestore.fortinet.com/fortiguard/psirt/csaf_<slug>_<fg-ir-id>.json (link on each advisory page; CVRF also at /psirt/cvrf/<id>). RSS: https://www.fortiguard.com/rss/ir.xml (302 to https://filestore.fortinet.com/fortiguard/rss/ir.xml, 50,949 bytes, 50 CSAF links, has csaf: and cvrf: namespaces). No provider-metadata.json at fortiguard.com/.well-known (404) | yes | Policy page: "Copyright (c) 2026 Fortinet, Inc. All Rights Reserved."; "Fortinet adheres to the FIRST Traffic Light Protocol (TLP) v.2.0 labeling scheme for sharing of sensitive data". CSAF doc has no distribution or licence block. No reuse licence found | FG-IR-26-098 CSAF: `remediations` vendor_fix with text per train ("FortiManager 7.4: Upgrade to 7.4.3 or above ... 6.4: Migrate to a fixed release"). product_status known_affected and known_not_affected. A note "Additional info" holds "Workaround: If active, disable the 'fgtupdates' service." plus a CLI snippet. Sample of the latest 40 RSS CSAF docs: 40/40 have vendor_fix. 0/40 use `workaround` or `mitigation` remediation categories. Only 1/40 mention "Workaround" in notes |
| SonicWall | none found. psirt.global.sonicwall.com is a JS page; WebFetch returned no content. The .well-known/csaf path returned HTML. CVE records tag the advisory URL (25/25) | n/a | not found | not confirmed |
| Sophos | RSS icon at https://www.sophos.com/en-us/security-advisories/feed (not fetched). The listing has a "Workaround" Yes/No field per advisory. curl could not connect to www.sophos.com | yes | Site Terms link only; text not read | not confirmed beyond Yes/No |
| QNAP | RSS https://www.qnap.com/en/security-advisory/feed: valid, but descriptions are truncated ("Summary ... More") so it is NOT full text. The advisory page has Summary, table, Recommendation. QSA-26-21 had no Workaround section | yes | "Copyright (c)2026 QNAP, Inc. All Rights Reserved." Terms of Use text not read | Recommendation text only |
| WatchGuard | RSS https://psirt.watchguard.com/feeds/rss.xml (link seen on page, feed not fetched; curl got 403 on a guessed /rss path). The listing shows affected and not-affected version ranges. No workaround section on the listing | yes | "Copyright (c) 1996-2026 WatchGuard Technologies, Inc. All Rights Reserved." | version ranges only |
| Ivanti | The well-known CSAF URL on forums.ivanti.com redirected to a login page (hub.ivanti.com/ServiceProviderLogin). Search found only a blog RSS. No CSAF confirmed | no or unconfirmed | n/a | n/a |
| Zyxel | https://www.zyxel.com/.well-known/csaf/ returned 403 or 302. Not confirmed | | | |
| Synology | RSS exists (per search summary, not confirmed). /.well-known/csaf redirected to a 404 | | | |
| Ubiquiti, Netgate | no CSAF at .well-known. ui.com and docs.netgate.com advisory pages returned 404 for the URLs tried. Not confirmed | | | |

Aggregators: https://wid.cert-bund.de/.well-known/csaf-aggregator/aggregator.json did not return JSON. cisagov/CSAF (https://github.com/cisagov/CSAF) holds CISA's own republished ICS and IT advisories and names none of our vendors; no licence file read. The csaf.io lister was not reached. No complete public provider directory confirmed.

Net, from the notes: only Palo Alto and Cisco publish CSAF at the standard well-known path. Fortinet publishes CSAF per advisory plus an RSS index but not at a discoverable provider-metadata. None states a licence permitting redistribution. All say "all rights reserved" or "as is" at best. Open question for the owner: write to each vendor for permission, or republish only derived facts (version numbers, yes/no flags) plus a link rather than their text.

### 7.4 Upgrade paths (hops)

- Fortinet: Upgrade Path Tool at https://docs.fortinet.com/upgrade-tool (fetched). Says it "provides recommended upgrade paths based on tested, valid point-to-point upgrades". Covers FortiGate and FortiOS, FortiManager, FortiAnalyzer. Results can be exported as CSV, TSV or JSON "For automation / scripts", but that is a UI export of one query. The page states "We don't store your selection". No API or bulk table documented. No terms found. Whether login is needed is not stated on the page. The support portal has the same under Support > Firmware download > Upgrade Paths (needs login, per search summary, not confirmed). FortiManager CLI has `test-upgrade-path`. No open-source scraper or table found.
- Cisco: the openVuln API with Software Checker supports ASA, FMC, FTD, FXOS, IOS, IOS XE, NX-OS (and NX-OS ACI mode) by version, and returns a `firstFixed` list (example: ["17.3.1w","17.3.2a","17.3.6","17.3.4b","17.3.5a"]). Needs credentials and OAuth. A "recommended release" or intermediate-hop field was not confirmed. FTD and FMC upgrade-path rules are prose in docs (cisco.com FMC "direct upgrade path" doc; the FDM path page gives the example 6.4.0 to 7.0.0 to 7.1.0).
- Palo Alto: PAN-OS docs say you cannot skip feature releases, install the latest maintenance release of each feature release along the path, with per-hardware exceptions. HTML only (docs.paloaltonetworks.com "Determine the Upgrade Path"). No API found.
- SonicWall, WatchGuard: nothing found in this pass.
- Netgate: "Version-Specific Notes" HTML at docs.netgate.com (found by search, not read).
- Third-party tools: none found that expose upgrade paths as data. (Not exhaustive.)
- Conclusion in the notes: hops are HTML, login-gated or a credentialed API everywhere. No redistributable machine-readable source.

### 7.5 What we already hold (CVSS, CWE, SSVC) toward need (a)

- In the same 25-record samples: CVSS present 25/25 for Fortinet, SonicWall and Cisco.
  - Attack vector NETWORK: Fortinet 22/25, SonicWall 20/25, Cisco 22/25, Netgate 25/25 (VulnCheck).
  - Privileges NONE: Fortinet 8, SonicWall 11, Cisco 13, Netgate 1.
  - User interaction NONE: Fortinet 25, SonicWall 19, Cisco 21, Netgate 19.
- CISA-ADP SSVC "Automatable = yes": Fortinet 5/25, SonicWall 4/25, Cisco 9/25, Netgate 0/25. Vulnrichment (https://github.com/cisagov/vulnrichment, CC0-1.0 per page) adds SSVC Exploitation, Automatable and Technical Impact to analysed CVEs only (not every CVE). CWE and CVSS only for higher-risk ones. Stopped adding CPE 10 Dec 2024. Writes only to its ADP container.
- What this says, per the notes: AV:N plus PR:N is "reachable over the network without login". It does NOT say whether the vulnerable feature (SSL VPN, GlobalProtect, web UI on WAN) is on or which interface is exposed. It can be shown as "Remote, no login needed" but must not be used to say "only if X is on". CWE helps little for conditions.

### 7.6 Prior art and accuracy

- OpenCVE AI enrichment (https://blog.opencve.io/posts/opencve-ai-cve-analysis/, 2026-04-29; product page https://www.opencve.io/product/ai-enrichment): runs on every CVE. "When no explicit remediation is provided, our AI generates recommended actions tailored to the vulnerability" (Firefox example: the advisory listed fixed versions only, the AI added a WebRTC about:config workaround). The pages state no AI label, no source citation for remediation and no accuracy figure. Validation is described only for vendor and product matching. Cloud-only. The notes call this the pattern to avoid (invents a workaround when the source has none).
- Feedly: per search summary (not fetched) shows an AI icon on extracted vendors and products and a CVE Insights Card summarising mitigation. Not confirmed.
- Vulners, VulnCheck, runZero, tldrcve: nothing relevant confirmed on LLM remediation text.
- Measurements found:
  - arXiv 2506.13161 (submitted 2025-06-16): ChatGPT, 100 real and 100 fake CVE IDs. It produced plausible advisories for 96% of real and 97% of fake IDs, so it invents when ungrounded.
  - arXiv 2410.17406 (ProveRAG, IEEE Access 2025, revised 2026-01-23): retrieval plus self-critique. The abstract claims "over 99% and 97% accuracy in exploitation and mitigation strategies". Sample size and hallucination rate are not stated in the abstract read.
  - No published measurement found of how often LLM-written remediation text from a given advisory is wrong for network gear.
- Guardrails seen in practice or implied by the above: ground the model only in the supplied advisory text (retrieval, not memory). Attach the quoted source text and advisory link beside the summary. Label model text. Return nothing when the source field is empty. Withdrawn CVEs must not be summarised as live (a docs.openwebui.com note describes this failure; not fetched in full).

### 7.7 Recommendations in the notes

**(a) Condition ("only if feature X is on or exposed")**

- Best v1 source: the CVE `configurations` field plus description text, passed to the model, shown beside a quote. Palo Alto fills `configurations` 30/30 in the sample. Fortinet, Cisco and SonicWall do not (0/75), so the condition is in description prose for them. The regex found a condition phrase in only 1/25 for each of Fortinet and Cisco and 0/25 for SonicWall, which is low because the heuristic is crude.
- Expected coverage for pilot vendors: roughly high for Palo Alto (a later vendor), low (under about 10 to 20%, unmeasured by human read) for Fortinet, Cisco, SonicWall and Netgate.
- When empty: show "Vendor has not stated a condition. Remote and no login needed: yes/no" using CVSS AV and PR (and Automatable if present) as a clearly separate, deterministic line. Never infer "feature off".
- Out of scope: model-guessed conditions, scraping advisory HTML, "is the feature enabled on this device" from console data.

**(b) Workaround**

- Best v1 source: Palo Alto CVE `workarounds` (29/30 present, 12/30 substantive). Also the Fortinet CSAF note "Workaround:" (1 of 40 latest advisories mention it) via the Fortinet RSS and CSAF files, and the Cisco CSAF document-level "Workarounds" note. CVE-record `workarounds` is empty for Fortinet, SonicWall, Cisco network gear and Netgate (0/100).
- Expected coverage: low everywhere except Palo Alto. Substantive workarounds are rare in advisories (about 40% of Palo Alto records, about 2% of the latest Fortinet CSAF set).
- When empty: "No workaround listed by the vendor. Patch or restrict exposure per advisory" with a link. If the source says "no workaround", say that.
- Out of scope: model-invented workarounds (the OpenCVE pattern), generic hardening advice, firewall-rule suggestions.
- Legal gate: no vendor licence found for CSAF or RSS text. Get the owner's decision on quoting versus paraphrasing from vendor feeds. CVE record text is covered by CVE Terms of Use (NOTICE already holds it).

**(c) Upgrade target and hops**

- Target in own train: CVE `solutions` (Fortinet 25/25 with one line per train; QNAP 25/25 indicative; Palo Alto 30/30 table) and the `affected.versions.changes` and lessThan data we already hold. Fortinet CSAF vendor_fix text matches the `solutions` lines, so no extra fetch is needed. SonicWall, Cisco and Netgate records: 0/75 `solutions`. For Cisco the Software Checker API needs credentials, so skip in v1 or ask the owner whether to register an app.
- Hops and regressions: no redistributable machine-readable source (Fortinet tool = per-query UI export, Cisco = credentialed API without confirmed hop data, PAN-OS = prose). Expected coverage 0%.
- When empty: show fixed version(s) and a link to the vendor's upgrade-path tool or release notes with the line "Check the vendor upgrade path before upgrading". Say "known regressions: not tracked".
- Out of scope: computing hops ourselves, regressions from release notes, scraping the Fortinet tool.

### 7.8 Not confirmed or left

- 8 vendors not sampled (Ubiquiti, WatchGuard, Sophos, Ivanti, Synology fully; Zyxel and QNAP only on the weaker first run).
- Cisco API terms text. Cisco and Fortinet reuse licences.
- The csaf.io lister. SonicWall PSIRT format.
- A human-read check of the "condition in words" heuristic.

## 8. Claims that need a primary-source check before any decision depends on them

Each row is a claim from the notes that rests on a search summary, a secondary source, a fetch-tool summary, or a vendor's own benchmark. None is confirmed here.

| # | Claim | Why it is not confirmed | Notes file |
|---|---|---|---|
| 1 | EPSS v5 is FIRST's production feed from 2026-06-15, and v5 is 23% better (0.514 to 0.633) | One weak secondary for the date; first.org named no version. The benchmark is the vendor's own and the metric is not named | r4 |
| 2 | EPSS thresholds 0.10 and 0.04 (coverage, effort, efficiency figures) | All figures are v3 or v4, from secondary summaries that conflict. No v5 threshold stats found. FIRST names no cut | r4 |
| 3 | EPSS data terms and commercial use | No explicit licence text found. "Attribution is requested" only | r4 |
| 4 | Vulnrichment coverage of new CVEs, and the sync gaps between the repo and CVE Services | No published coverage figure. Gap counts are from one open GitHub issue (#348) | r4 |
| 5 | The BOD 26-04 Table 1 outcomes | Read through a fetch summary and one vendor blog. No outside evaluation found | r4 |
| 6 | BOD 26-04 and BOD 26-02 dates and wording | Read through a fetch summary. The KEV schema "updated 09-02-2026" date format is ambiguous | r4, r6 |
| 7 | A CISA EOS Edge Device List exists in public machine-readable form | None found; not proven absent. One search result calls it internal | r4, r6 |
| 8 | The CISA KEV licence text | /licenses/kev/license.txt returned 403. The CC0 statement was read at github.com/cisagov/kev-data via a fetch summary | r4, r6 |
| 9 | VulnCheck: 42.5% of 2025-exploited edge vulns hit EOL or likely EOL devices; 23.7% KEV overlap; 181 denominator; 65% botnet figure | VulnCheck sells KEV data. The denominator and the "likely EOL" method are not stated on the blog. The PDF was not parsed. 181 and 43-of-181 come from search summaries | r4, r5, r6 |
| 10 | WithSecure edge KEV and EPSS percentile figures (64% versus 23%; or 67% versus 35%) | The two summaries differ | r4 |
| 11 | ENISA EUVD exploited list is a subset of KEV; its licence | One competitor blog; licence not found | r4 |
| 12 | inthewild.io licence | Official licence text not found; only a third-party mirror (Apache-2.0) | r4 |
| 13 | GreyNoise free-tier limit (about 50 searches per week versus 50 per day) | Conflicting sources | r4 |
| 14 | Verizon DBIR 2025 edge figures (22%, 8x, 54% remediated, median 32 days) and DBIR 2026 patching figures (43 days, KEV patched 26% versus 38%) | Read through SecurityWeek and other secondaries, not the Verizon PDF. Only the 31% and "first time in 19 years" figures are confirmed on a primary page. No edge-specific 2026 figure confirmed | r3, r5 |
| 15 | At-Bay 2026 report (73% VPN, SonicWall 27%), Coalition 2026 report, Sophos "52% of exploited vulnerabilities in security appliances" | Secondary only, or not on the primary page | r3 |
| 16 | FBI and IC3 end-of-support edge device advisory (January 2026) | Seen only in a search snippet, not opened | r3 |
| 17 | MSP time per advisory; MSP refusal to upload inventory; share of non-applicable alerts; per-year advisory counts per vendor | Not found in any source. The only number for non-applicable alerts is the owner's pilot (FortiOS 7.6.8: 10 name it, 1 applies; WatchGuard 2026.4: 17 name it, 0 apply) | r3, r5 |
| 18 | Reddit quotes, scores and dates in r3 | Read through the pullpush.io archive; scores may be stale; several commenters are vendors | r3 |
| 19 | Cisco risk-based disclosure model from July 2026 (umbrella CVEs, fewer advisories) | Read through a fetch summary | r5 |
| 20 | CIPP adoption numbers (7,000 to 9,000 MSPs; Discord 8,200+) and growth path | Self-reported and inconsistent on the page. Founding and growth path not confirmed | r5 |
| 21 | r/msp and MSPGeek promotion rules | Rules read through a mirror and a search summary of a page that returned 403 | r5 |
| 22 | The MCP spec 2026-07-28 details, ChatGPT connector limits, Gemini CLI and Copilot MCP support | The spec blog was fetched. ChatGPT limits come from Zuplo (verify against OpenAI help). Gemini CLI, Copilot and Gemini not confirmed | r2 |
| 23 | MCPB packaging status (directory listings deprecated versus a 2026-03-16 support article) | Current Claude docs conflict with an older article. Official MCP registry status not confirmed | r2 |
| 24 | That the official TS MCP SDK works under `deno compile` | Not separately verified | r2 |
| 25 | MCP vs CLI cost and reliability figures (ScaleKit-style $3.20 versus $55; Smithery 506,970 versus 711,555 tokens) | Secondary and unverified. Only the Arize eval was fetched | r2 |
| 26 | Agent Skills platform counts (70+ versus 16+ to 30+) | Vendor claim; sources disagree | r2 |
| 27 | llms.txt usefulness | One study (Ahrefs, June 2026); no check against other data | r2 |
| 28 | Which vendors have official MCP servers (Syncro, NinjaOne, N-able, Kaseya yes; ConnectWise no) | Press releases and search summaries. Vendor status may have changed | r2 |
| 29 | CSAF feeds: Fortinet, Palo Alto and Juniper "no CSAF feed found" in r2 versus Palo Alto and Fortinet CSAF found later in r7 | The two notes disagree. r7 probed the feeds directly; r2 relied on two searches | r2, r7 |
| 30 | endoflife.date data licence and API terms | The repo licence is MIT but does not mention data. API docs pages returned nothing useful | r6 |
| 31 | Absence of Ivanti, Zyxel, DrayTek, TP-Link and Aruba from endoflife.date | Rests on the tag list plus a filtered product query, not per-slug 404 checks | r6 |
| 32 | Fortinet lifecycle page, RSS and export; Cisco EoX terms; Ubiquiti, Sophos and QNAP lifecycle pages | Page fetches returned "Ticketing", 403, 404 or no table | r6 |
| 33 | OpenEoX and ECMA-428 (CLE) final status | Secondary and search sources only | r6 |
| 34 | Frequency of the `unsupported-when-assigned` tag | 3 of 53 records in a biased KEV sample, not a census | r6 |
| 35 | Field-fill rates for `workarounds`, `solutions` and `configurations` | Samples of 25 to 30 records per vendor, 2026 only. Zyxel and QNAP came from a weaker first run. Eight vendors not measured. The "condition in words" regex is crude and was not checked by a human read | r7 |
| 36 | Vendor reuse terms for CSAF, RSS and advisory text (Palo Alto, Cisco, Fortinet, QNAP, WatchGuard) | None found states a licence permitting redistribution. Cisco API terms and QNAP terms not read | r7 |
| 37 | LLM-accuracy claims: arXiv 2502.15932 (hallucinations in affected and fix versions), 97% invented-ID advisories (arXiv 2506.13161 gives 96% real and 97% fake), JFrog 54 of 55, ProveRAG "over 99% and 97%" | Search summaries or abstracts only. ProveRAG sample size and hallucination rate not stated. No measurement for network-gear remediation text | r1, r7 |
| 38 | OpenCVE enrichment figures (about 30% of 2025 CVEs enriched; "4000+ organizations"; "MTTD by up to 6 hours") | Search snippet and the vendor's own marketing | r1 |
| 39 | tldrcve section word counts, /cves/ entry count (67 versus 58), reading level | Fetch-tool estimates and the agent's own judgement from 3 quotes | r1 |
| 40 | Vendors' own pages used as evidence for the five facts a tech needs (SonicWall and WatchGuard console views, IT Glue field guidance, Sourcepass case) | Undated vendor pages, or a SonicWall-sponsored article | r3 |
