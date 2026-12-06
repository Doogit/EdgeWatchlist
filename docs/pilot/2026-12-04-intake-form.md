# Pilot intake form (draft for the owner to build and send)

On hold until a complete build meets the v1 goals (the owner, 2026-12-05). Pilot decisions 1 to 5 are applied when outreach is near.

**Please do not send device lists, client names or exact versions.**

Status: draft, 2026-12-04. Nothing is pre-ticked or pre-decided.

Sources (read 2026-12-04): repo files `catalog/vendors/*.json` (the seven vendors); `docs/research/console-apis.md` (consoles per vendor, dated 2026-11-24); `docs/DECISIONS.md` D-39 and D-49; `docs/ROADMAP.md` Phase 4 (Windows first-run check). Console vendor pages behind Q3, as cited in `console-apis.md`. Re-read 2026-12-04 by the round 3 review, and the claims in the owner's note below held: Meraki, WatchGuard, Netgate, QNAP and SonicWall. Not re-read 2026-12-04 (dated 2026-11-24 only): UniFi and the two Fortinet pages.
- Meraki: https://developer.cisco.com/meraki/api-v1/authorization/
- UniFi Site Manager: https://developer.ui.com/site-manager/v1.0.0/openapi.json
- FortiCloud and FortiGate Cloud: https://community.fortinet.com/t5/FortiCloud-Products/Technical-Tip-API-how-to-retrieve-list-of-registered-units-for/ta-p/194760 and https://docs.fortinet.com/document/fortigate-cloud/25.4.0/administration-guide/557024
- WatchGuard Cloud: https://www.watchguard.com/help/docs/API/Content/en-US/firebox/management/v1/device_details.html
- SonicWall NSM: https://www.sonicwall.com/support/technical-documentation/docs/msw-api_guide/Content/API_Overview/generating-nsm-token-using-msw-api-key.htm
- Netgate Nexus: https://docs.netgate.com/pfsense/en/latest/nexus/
- QNAP (no public API found): https://docs.qnap.com/operating-system/qne-network/1.0.x/en-us/managing-devices-0245075E.html

1. **Vendors you manage.** Checkboxes, any number:
   [ ] Fortinet  [ ] Cisco (including Meraki)  [ ] SonicWall  [ ] WatchGuard  [ ] Ubiquiti  [ ] QNAP  [ ] Netgate (pfSense)  [ ] Other (free text: vendor name only)

2. **Product families and major trains, for each vendor you ticked.** Free text. Family and train only, for example "FortiOS 7.2" or "Fireware 12.x". No exact versions.

3. **Management consoles you use.** Checkboxes, any number:
   [ ] FortiCloud (asset management)  [ ] FortiGate Cloud  [ ] FortiManager  [ ] Meraki Dashboard  [ ] UniFi Site Manager  [ ] WatchGuard Cloud  [ ] SonicWall NSM / MySonicWall  [ ] Netgate Nexus  [ ] None, I list devices by hand  [ ] Other (free text)

4. **Would you test a console connector** that reads devices with an API key you create and keep? Prefer a read-only key; some vendors do not offer one. One choice: Yes / No / Not sure. If yes, free text: which console.

5. **Operating system you would run the program on.** Checkboxes: [ ] Windows  [ ] macOS (Apple silicon)  [ ] macOS (Intel)  [ ] Linux (x64 only)

6. **Rough number of client organisations you manage.** One choice: 1 to 5 / 6 to 20 / 21 to 50 / 51 to 100 / more than 100.

7. **Availability.** Free text: best weeks and times for a [30-minute] run and a [20-minute] call, with your time zone.

8. **How to reach you.** Free text: email or other contact. Answers are stored in [form tool]. [the owner's name] is the only person who reads them.

---

## Note for the owner (not part of the form)

Where each answer goes (plan `docs/plans/2026-11-25-v1-dynamic-workflows-plan.md` section 5a):
- Q3 and Q4: CP-2, the console answer (G-CONSOLE-ANSWER). You write the dated line. It picks the first connector for U5.1 (D-39: WatchGuard if there is no signal, Meraki second).
- Q1 and Q2: U3.10 and K-EOL, the pilot MSPs' trains for the catalog-only end-of-life PR after recruitment.
- Q5: the Windows first-run check in the Phase 4 exit (one pilot MSP on Windows). Your own-gear session does not count for it.
- Q6 and Q7: scheduling, and spreading the 3 to 5 sessions (D-49) across sizes.
- Q8: contact only. The form collects no inventory, by design (D-38).
- Q4 "Not sure" counts as no signal (D-39 fallback). This is my suggestion; please confirm it. The minutes in Q7 are placeholders and must match the recruitment note.
- Q4 wording: D-57 makes the connector refuse a key that can write, unless an override flag is passed. Meraki has no read-only key, so a Meraki "yes" may not match what U5.1 can do.
- Before sending: choose the form tool and fill in "[form tool]" in Q8 and in the recruitment note. Answers sit with that tool.
- Sources: repo files plus the vendor URLs listed at the top (taken from `console-apis.md`, read 2026-11-24; five re-read 2026-12-04, see the Sources line). `console-apis.md` marks some consoles partial or unconfirmed: FortiCloud Asset gives model only (no firmware), SonicWall needs a paid NSM licence, Netgate Nexus needs a controller, and Meraki has no read-only key. A "yes" on those is a signal, not proof a connector works. Linux is x64 only per D-51.
- QNAP is left out of Q3 because `console-apis.md` found no public QNAP API. Re-read that file (dated 2026-11-24) before sending.
