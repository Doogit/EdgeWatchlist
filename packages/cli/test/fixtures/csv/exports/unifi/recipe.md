# UniFi Site Manager: GET /v1/devices to inventory.csv

Field names from a third-party copy of the OpenAPI spec, verify: https://opastorello.github.io/unifi-api-docs/site-manager/v1.0.0/openapi.json (endpoint /v1/devices, retrieved 2026-12-18). The official developer.ui.com pages rendered only "Getting Started", so nothing was confirmed there. The spec copy shows `name`, `model`, `shortname`, `mac`, `ip`, `version`, `firmwareStatus`, `productLine`. verify: the wrapper (`data[]` with `hostId`, `hostName`, `devices[]`) and the per-device `id` are not in the findings; an `id` is added here because the spec copy shows no serial field.

1. `client`: the host's `hostName` (a tech would map it to the client's name).
2. `device`: `name`. Two devices with the same `name` are not renamed.
3. `vendor`: `Ubiquiti Inc`.
4. `product`: by `model`: starts with `U6`, `U7` or `UAP` gives `UniFi Access Points`; starts with `USW` gives `UniFi Switches`; `USG` gives `UniFi Security Gateway (USG)`; anything else is `model` with spaces turned into hyphens (`UDM SE` gives `UDM-SE`, `UCG Ultra` gives `UCG-Ultra`, `UCK-G2` stays). These are catalog aliases or names where the catalog has them (`UDM-SE`, `UDM-Pro`, `UDM`, `UCG-Ultra`, `UDR`, `UCK-G2`, `UniFi Express`); `UDM-Pro-Max` is an alias too; `UXG-Lite` is not (expected out of catalog).
5. `version`: `version`, unchanged. This is the device's firmware or UniFi OS version, not the Network Application version.
6. `model`: `model`.
7. `internet_facing`: `no` for APs and switches, `yes` for the rest. `criticality`: blank.
8. `x_raw_id`: the device `id`.

What the recipe cannot fill: the UniFi Network Application version (a console runs one version of UniFi OS and another of each application; only the device firmware is in this list). The export has no serial number.
