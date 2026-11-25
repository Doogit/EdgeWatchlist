# Vendor console APIs: can an MSP list all customer devices with model and firmware?

Date: 2026-11-24. Method: official vendor docs only. Anything not read on a vendor page is marked "unconfirmed". Some doc pages are rendered by script and could only be read through search summaries or the OpenAPI file; those cases are noted.

## Short verdicts

| Vendor | Verdict | Cost gate |
|---|---|---|
| Meraki | Yes. Best fit. | Needs a Meraki org with devices; no extra API fee found (unconfirmed) |
| UniFi Site Manager | Yes, but only consoles the key owner owns or is super admin on | Free; no fee found. Rate limit numbers conflict |
| Fortinet | Partial. FortiGate Cloud API gives firmware; FortiCloud Asset API gives model only | FortiGate Cloud tier needed (unconfirmed); FortiManager is a paid product you run |
| WatchGuard Cloud | Yes. Has a real read-only credential and MSP scope | No separate API fee found; account must be WatchGuard Cloud managed |
| SonicWall NSM | Partial. Works, but token is per tenant and the endpoint field names were not confirmed | NSM SaaS licence (Essentials) needed; MySonicWall API key must be switched on |
| QNAP | No documented public API found | n/a |
| Netgate Nexus | Partial. REST API exists, but docs are thin and it is for the user's own controller | Paid per-device yearly entitlement; every instance must run pfSense Plus 25.11+ |

## 1. Cisco Meraki Dashboard API

- API exists: yes.
- Read-only key: partial. There is no read-only switch on a key. A key has the same rights as the admin who made it, so create it from a read-only admin account. A key can be read-only at org level yet have write on one network, so check per network (Meraki community answer, not official docs).
- Multi-tenant (MSP) scope: yes. `GET https://api.meraki.com/api/v1/organizations` returns every org the admin can access, then call devices per org.
- Device list: `GET /organizations/{organizationId}/devices` (docs example shows MR34).
- Model field: `model`. Firmware field: `firmware` (example value `wireless-25-14`). Also `serial`, `networkId`, `productType`, `mac`, `lanIp`.
- Paging: `perPage` 3 to 5000, default 1000. Use the HTTP `Link` header for next pages.
- Auth: `X-Cisco-Meraki-API-Key` header, or Bearer token. OAuth scope for this call is `dashboard:general:config:read`.
- Rate limit: 10 requests per second per organization (burst +10 in the first second, 30 in two seconds); 100 requests per second per source IP.
- Cost: org admin must have API access enabled (one source says on by default, another says tick a box under Organization > Settings). No licence rule for this endpoint found. Unconfirmed.
- Note: `firmware` is a Meraki build label, not a plain semver. Mapping it to CVE versions needs a lookup table.
- Sources:
  - https://developer.cisco.com/meraki/api-v1/get-organization-devices/
  - https://developer.cisco.com/meraki/api-v1/rate-limit/
  - https://developer.cisco.com/meraki/api-v1/authorization/ (surfaced in search, not read in full)
  - https://documentation.meraki.com/General_Administration/Other_Topics/Cisco_Meraki_Dashboard_API (surfaced in search, not read in full)

## 2. Ubiquiti UniFi Site Manager API

- API exists: yes. Base `https://api.ui.com`. Endpoints: `GET /v1/hosts`, `GET /v1/sites`, `GET /v1/devices`, plus a console connector proxy `/v1/connector/consoles/{id}/*path` that forwards to a console's local Network API.
- Read-only key: the developer page says keys are currently read-only (from search summary of the getting-started page; could not read the page body directly). Treat as likely, verify when creating a key.
- Multi-tenant scope: partial. `/v1/devices` lists devices on hosts where the key's account is owner or super admin. It is not a customer-tenant model. A customer's consoles must be owned by, or shared as super admin with, the MSP account. Connector: non-organization keys reach only the owner's consoles; organization keys reach any console in the organization. Console firmware 5.0.3 or later needed for the connector.
- Model field: `model` (also `shortname`). Firmware field: `version`. Also `firmwareStatus`, `updateAvailable`, `isManaged`, `productLine`, `status`. Grouped as `data[].hostId`, `hostName`, `devices[]`. Paging via `nextToken`. Docs warn some fields vary by UniFi OS / Network version.
- Auth: `X-API-Key` header. Key made at unifi.ui.com under API keys; shown once.
- Rate limit: conflicting. Official OpenAPI says connector is 100 requests per minute per console, 25 second timeout, 10 MB cap; `/v1/devices` states no number. A third-party mirror says 10,000 per minute stable and 100 per minute for `/ea/` early-access paths. Treat as unconfirmed; honour `Retry-After` on 429.
- Local controller API: not researched from a primary source here. Unconfirmed.
- Cost: no fee found.
- Sources:
  - https://developer.ui.com/site-manager/v1.0.0/openapi.json (read first 100k of 247k characters)
  - https://developer.ui.com/site-manager-api/listdevices (page body did not render; via search summary)
  - https://developer.ui.com/site-manager/v1.0.0/gettingstarted (did not render; via search summary)

## 3. Fortinet

Three different things; none is one clean MSP inventory call.

### 3a. FortiCloud Asset Management (FortiCare Registration API v3)
- API exists: yes. `POST https://support.fortinet.com/ES/api/registration/v3/products/list`. Body needs `serialNumber` or `expireBefore` (far-future date lists everything); `accountId` in body for organization scope.
- Model field: `productModel`. Firmware field: none. Returns serial, entitlements, contracts, EoR/EoS dates. So it gives model, not firmware.
- Read-only key: IAM API user with the "FortiCare Registration API" permission profile; whether it is read-only is unconfirmed.
- Multi-tenant: partial (`accountId`, asset groups). Exact MSP rules unconfirmed.
- Auth: OAuth password grant with IAM API user; token lasts 14400 seconds. Client id is "assetmanagement" in one place and shown differently in the example (Fortinet KB is inconsistent).
- Rate limit: 100 calls per minute, 1,000 per hour, 10 errors per hour.
- Cost: unconfirmed. Full reference lives on the Fortinet Developer Network (FNDN), which was not reachable.
- Source: https://community.fortinet.com/t5/FortiCloud-Products/Technical-Tip-API-how-to-retrieve-list-of-registered-units-for/ta-p/194760 (Fortinet-run KB, not the formal API reference)

### 3b. FortiGate Cloud API
- API exists: yes. Hosts: `api.fortigate.forticloud.com` (also us/eu/jp). `GET /forticloudapi/v1/devices` lists devices; the sample shows serial, name, model, `firmwareVersion`, `tunnelAlive`, `management`, and a `subAccountOid`.
- Firmware field: `firmwareVersion`. Model: `model`.
- Auth: IAM API user (FortiGate portal permission, Admin access type), client id `fortigatecloud`, OAuth password grant, 4 hour token. Read-only: not stated; the page says Admin access type, so likely not read-only. Unconfirmed.
- Multi-tenant: unconfirmed (sub-account field exists but is not explained).
- Rate limit and licence tier: not stated.
- Source: https://docs.fortinet.com/document/fortigate-cloud/25.4.0/administration-guide/557024

### 3c. FortiManager JSON-RPC
- API exists: yes, self-hosted (you or the customer run FortiManager). `get /dvmdb/device` (or per ADOM `/dvmdb/adom/{adom}/device`). Firmware fields: `os_ver` (plus `mr`, `patch`, `build` per the device table; only `os_ver` and `platform_str` were confirmed) and model in `platform_str`.
- Read-only admin and ADOM-based multi-tenancy: not confirmed from a primary source.
- Cost: FortiManager licence; not a cloud console an MSP can read without owning one. Unconfirmed.
- Sources: https://docs.ansible.com/ansible/latest/collections/fortinet/fortimanager/fmgr_dvmdb_device_module.html (Fortinet-maintained module docs); official FNDN reference not read.

## 4. WatchGuard Cloud API

- API exists: yes. Device Details: `GET https://api.usa.cloud.watchguard.com/rest/firebox/management/v1/info/{accountid}/devices` (regional hosts differ). Filter `device_type` or `device`, not both.
- Fields: `short_model_name` (model, example M300), `version` (current firmware), `serial_number`, `name`, `state`, `cloud_managed`, `id` (prefixes FB-, FBCL-, AP-). Covers Fireboxes, FireClusters and access points.
- Read-only key: yes. Enabling API access creates separate readwrite and readonly credentials; the readonly one yields a read-only token. Only Owner or Administrator can enable it.
- Multi-tenant (MSP): yes. Service providers request the token with an `audience` value set to the managed account ID; the Accounts API children endpoint lists managed accounts; the Authorization API returns the audience. So one provider credential can loop over customers.
- Auth: OAuth token (base64 Access ID and password, 3600 second token) plus API key in the `X-API-Key` header (the docs also show it as `WatchGuard-API-Key`; use as the current docs say).
- Rate limit: not found. Unconfirmed.
- Cost: only the WatchGuard APIs licence agreement is mentioned; no fee found. The device must be cloud-managed or visible in WatchGuard Cloud (`cloud_managed` yes/no field suggests unmanaged ones may appear differently). Unconfirmed.
- Sources:
  - https://www.watchguard.com/help/docs/API/Content/en-US/firebox/management/v1/device_details.html
  - https://www.watchguard.com/help/docs/help-center/en-US/Content/en-US/WG-Cloud/mngd-access_enable-API-access.html
  - https://www.watchguard.com/help/docs/API/Content/en-US/watchguard-cloud/watchguard-cloud.html
  - https://www.watchguard.com/help/docs/API/Content/en-US/api_get_started/authentication.html (surfaced in search, not read in full)

## 5. SonicWall NSM (Network Security Manager) / MySonicWall

- API exists: yes (NSM SaaS REST API; MySonicWall API at https://api.mysonicwall.com/mssp.html for the Swagger reference). I could not read the NSM device inventory response schema, so the exact firmware field name is unconfirmed. NSM release notes name `/devices/inventory/tenant` replaced by a v2 inventory API with more fields, sunset date 2026-03-31, so any older client must use v2.
- Read-only key: unconfirmed. The MySonicWall API key is account-wide; NSM token takes the rights of the user. Not documented as a read-only key.
- Multi-tenant: partial. The NSM token is per tenant (tenant ID and tenant serial); an MSSP repeats the flow per tenant. The docs also say NSM can act at "All Tenants / Multi-tenant" level in the UI; whether the API does the same is unconfirmed.
- Auth: three steps. (1) MySonicWall API key (`X-API-KEY`) calls `get-cloud-tenants`; (2) `generate-cscaccesscode`; (3) POST to `https://nsm-uswest.sonicwall.com/api/manager/auth/sso` (EU: `nsm-eucentral`). Token lasts 8 hours, 15 minute idle timeout.
- Rate limit: not found.
- Cost: a KB article says NSM Essentials licence for the firewall is needed, the firewall must be managed by NSM, and MySonicWall API access is NOT on by default. The UI shows firmware version per firewall in Inventory.
- Sources:
  - https://www.sonicwall.com/support/technical-documentation/docs/msw-api_guide/Content/API_Overview/generating-nsm-token-using-msw-api-key.htm
  - https://www.sonicwall.com/support/technical-documentation/docs/nsm-saas_release_notes/Content/Versions/version-370.htm (surfaced in search; endpoint deprecation note)
  - https://www.sonicwall.com/support/knowledge-base/nsm-cloud-getting-token-for-msw-and-nsm-apis/231018225425867 (surfaced in search; prerequisites)

## 6. QNAP (AMIZ Cloud / myQNAPcloud)

- API exists: no public documented API found. AMIZ Cloud is a web portal (Nodes > Devices) that shows firmware version and can push updates. QNAP lists backend hostnames but says they are for device-to-cloud traffic, with no paths, methods or auth documented.
- Read-only key, multi-tenant, field names, rate limits: none (unconfirmed / not applicable).
- Sources:
  - https://docs.qnap.com/operating-system/qne-network/1.0.x/en-us/managing-devices-0245075E.html
  - https://www.qnap.com/go/how-to/faq/con_show.php?cid=2851
  - Absence of an API is "not found", not proof none exists.

## 7. Netgate pfSense (Netgate Nexus)

- API exists: partial. Nexus (pfSense Plus 25.07+ per docs; FAQ says 25.11+ on every managed instance) has a GUI and REST API for multi-instance management. Schema at https://netgate.github.io/pfsense-api/ (too large to load). The FAQ says an API toolkit on GitHub has examples for instance enrollment, "instance information retrieval" and triggering updates. Exact version/model field names: unconfirmed. A forum post says docs are thin.
- Read-only key: unconfirmed.
- Multi-tenant (MSP): unconfirmed. Docs describe one controller managing many instances; they do not describe customer tenants. Netgate has an MSP marketing page (https://www.netgate.com/netgate-nexus-for-msps), not read.
- Auth: unconfirmed (a "Nexus Authentication and Authorization" page exists, not read).
- Cost: controller can manage its own host free of extra entitlement; each additional managed instance needs a per-device entitlement, 1 year, auto-renewing. Instances must be Netgate appliances (not SG-3100), AWS or Azure on pfSense Plus 25.11 or later. Plain pfSense CE and older Plus installs are out of scope.
- Practical note: this is only useful if the customer runs a Nexus controller. There is no Netgate-hosted central console that lists every pfSense box.
- Sources:
  - https://docs.netgate.com/pfsense/en/latest/nexus/
  - https://www.netgate.com/support/frequently-asked-questions-nexus
  - https://netgate.github.io/pfsense-api/

## Open items to check before relying on this

1. UniFi: read-only key claim and real rate limit (page body did not render).
2. Fortinet: FNDN reference for FortiCare v3 response, read-only IAM profile, and FortiGate Cloud tier gate.
3. SonicWall: NSM device inventory v2 field names and whether a multi-tenant call exists.
4. Netgate: Nexus REST schema, auth, and read-only role.
5. Meraki: whether any licence or "API enabled" setting blocks an MSP key per org.
