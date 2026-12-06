# Pilot recruitment note (draft for the owner to send)

On hold until a complete build meets the v1 goals (the owner, 2026-12-05). Pilot decisions 1 to 5 are applied when outreach is near.

Status: draft, 2026-12-04. The owner sends it. Nothing here is sent or decided.

Sources (read 2026-12-04): repo files `docs/DECISIONS.md` D-38 (local-first), D-49 (3 to 5 sessions), D-51 (unsigned binary); `docs/ROADMAP.md` Phase 4 (pilot, "2 or 3 MSPs"); `catalog/vendors/*.json` (the seven vendors). The SmartScreen and Gatekeeper claim is not verified against a primary source: no Microsoft or Apple page was read for this draft, and D-51 still marks it **verify**. The note therefore says only "may warn". The owner: check it on a real build before sending, and add the Microsoft and Apple doc URLs here with the date you read them.

Before sending, the owner:
- The first-run steps and checksums are a Phase 4 deliverable and do not exist yet. Send this note only when they will be ready before sessions.
- The minutes are placeholders for you to confirm.
- Choose the form tool, then fix the privacy line at the end of the note to name it. Do not send with "[form tool]" left in.
- "is meant to be marked unverified" describes a CLI that is not built yet. Keep the word "meant" until it is.

---

**Subject:** Pilot testers wanted: which CVEs apply to the exact firmware you run

Hi [recipient or group],

I am building Edge Watchlist. It is a non-commercial, open tool. It tells MSPs which published CVEs apply to the exact versions of the edge and network gear they run. It covers Fortinet, Cisco (including Meraki), SonicWall, WatchGuard, Ubiquiti, QNAP and pfSense.

Matching runs on your own machine, in a small command-line program. Your inventory never leaves it. The server only publishes public CVE data.

I am looking for 2 or 3 MSPs to try it.

What I ask:
- About [30 minutes] to run the program on a CSV you keep locally. I never see the CSV.
- A short call (about [20 minutes]) on what was clear, wrong or missing.

What you get: a list of CVEs that may apply to your gear.

It is early. I make no promise of accuracy. Anything it cannot check is meant to be marked "unverified", not "safe".

The program is not code-signed. Windows SmartScreen or macOS Gatekeeper may warn you. I will send first-run steps and checksums before your session.

Interested? Please fill in this short form: [intake form link]. It does not ask for device lists, client names or exact versions. Answers are stored in [form tool]. I am the only person who reads them.

Thanks,
[the owner's name]
[contact details]
