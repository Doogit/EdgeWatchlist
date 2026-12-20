# Auvik: GET /v1/inventory/device/info to inventory.csv

Source: https://auvikapi.us1.my.auvik.com/spec (OpenAPI, schema `deviceAttributes`, retrieved 2026-12-18). Verified attributes: `deviceName`, `deviceType`, `makeModel`, `vendorName`, `softwareVersion`, `firmwareVersion`, `serialNumber`, `ipAddresses`, `onlineStatus`, `lastModified`, `description`. The spec says v1 moves to v2 (`/v2/api/inventory/device/info`); the v2 schema was not checked. verify: the JSON:API wrapper (`type`, `id`, `relationships.tenant`) and the `included` tenant `name`, which are not in the findings. Several `softwareVersion` strings are invented to look like what a tool might report.

1. `client`: the tenant's `name` from `included`, found through `relationships.tenant.data.id`.
2. `device`: `deviceName`. Same name from two tenants stays separate by client.
3. `vendor` and `product`: the tech maps `makeModel` by its start (this table is part of the recipe): `FortiGate` gives Fortinet / FortiOS; `FortiSwitch` gives Fortinet / FortiSwitch; `FortiAP` gives Fortinet / FortiAP; `UDM` or `UCK` gives Ubiquiti Inc / `makeModel` with spaces as hyphens; `U6` gives Ubiquiti Inc / UniFi Access Points; `SonicWall TZ` gives SonicWall / SonicOS; `SMA 4` gives SonicWall / SMA 100 Series; `ASA` gives Cisco / Cisco Secure Firewall Adaptive Security Appliance (ASA) Software; `Firepower` gives Cisco / Cisco Secure Firewall Threat Defense (FTD) Software; `Meraki MX` gives Cisco / Cisco Meraki MX Firmware; `Meraki MS` gives Cisco / Cisco Meraki MS Firmware (not in the catalog); `Firebox` gives WatchGuard / Fireware OS; `Netgate` gives Netgate / pfSense CE; `PA-` gives Palo Alto Networks / PAN-OS (not in the catalog); `vendorName` QNAP gives QNAP Systems Inc. / QTS. Anything else uses `vendorName` and `makeModel` as they are.
4. `version`: `softwareVersion`, unchanged (`firmwareVersion` is not used: for Ubiquiti it holds strings like `unifi-v1.6.7.249-gb74e0282`, which are not the OS version). Blank stays blank.
5. `model`: `makeModel`.
6. `internet_facing`: `yes` for `deviceType` firewall, vpn or router; `no` otherwise. `criticality`: blank.
7. `x_raw_id`: `serialNumber`.

What the recipe cannot fill: devices with blank `softwareVersion` (some APs and switches report only `firmwareVersion`, or nothing). Offline devices keep their last-seen version. Auvik's version text is whatever the device reported, so a FortiGate gives `v7.2.5,build1517,230911 (GA)` and a Meraki gives a short train like `MX 18.2`; the recipe does not clean these.
