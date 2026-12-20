# Meraki: GET /organizations/{organizationId}/devices to inventory.csv

Source: https://developer.cisco.com/meraki/api-v1/get-organization-devices.md (retrieved 2026-12-18; verified field names `name`, `serial`, `model`, `firmware`, `productType`, `networkId`, `tags`, `mac`, `lanIp`). The API gives one array per organization; raw.json wraps each array with the organization's name (added by the tech when saving). `status` is not a field of that endpoint (it comes from the separate device-statuses call); it is shown only so offline devices appear. verify: the firmware strings `wired-18-211-2` and `wireless-30-6`; the page documents only the `<product>-<major>-<minor>` shape (example `wireless-25-14`). Shapes with a third number are not on that page.

1. `client`: the organization name.
2. `device`: `name`. HA: a warm-spare pair is two devices with two names; each is its own row. Nothing is renamed.
3. `vendor`: `Cisco`.
4. `product`: by the first two letters of `model`: `MX` gives `Cisco Meraki MX Firmware`, `MR` gives `Cisco Meraki MR Wireless Access Points Software`, `MV` gives `Cisco Meraki MV Firmware` (all catalog names). `MS` has no catalog product; the row uses `Cisco Meraki MS Firmware` and is expected to resolve as out of catalog.
5. `version`: `firmware` with the first dash-separated word removed and the remaining dashes turned into dots: `wired-18-211-2` gives `18.211.2`, `wireless-30-6` gives `30.6`. Applied literally: a two-part firmware gives a two-part version even though the device may run a longer one. A blank `firmware` gives a blank version.
6. `model`: `model`.
7. `internet_facing`: `yes` for `MX`, `no` for the rest. `criticality`: `high` if `tags` contains `critical`, else blank.
8. `x_raw_id`: `serial`.

What the recipe cannot fill: the third and later firmware parts when the API reports only two; the version of a device with blank `firmware`.
