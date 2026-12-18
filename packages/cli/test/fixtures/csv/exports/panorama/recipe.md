# Panorama: `show devices all` to inventory.csv

Source: PAN-OS XML API, https://docs.paloaltonetworks.com/pan-os/11-1/pan-os-panorama-api/pan-os-xml-api-use-cases/query-a-firewall-from-panorama-api (retrieved 2026-12-18; verified tags: `<entry name="...">`, `serial`, `connected`, `hostname`, `ip-address`, `family`, `model`, `sw-version`). The page's example is PAN-OS 6.1 era. verify: the HA tag. The page does not show one; `<ha><state>` in raw.xml is invented. `family` values here are invented too.

1. `client`: the text of `hostname` before its first dash, looked up in the tech's client-code table (`acme` is Acme Dental, `birch` is Birch Veterinary, `cedar` is Cedar Legal, `dunmore` is Dunmore Cafe). The export has no client field.
2. `device`: `hostname`. HA members already have their own hostnames (`acme-fw01`, `acme-fw02`); no rename.
3. `vendor`: `Palo Alto Networks`.
4. `product`: `PAN-OS`. This is not in the catalog, so every row takes the out-of-catalog path.
5. `version`: `sw-version`, unchanged (hotfix suffix such as `-h3` stays). A blank `sw-version` stays blank.
6. `model`: `model`.
7. `internet_facing`: `yes` for every row. `criticality`: blank.
8. `x_raw_id`: the entry's `name` (the serial).

What the recipe cannot fill: devices where `connected` is `no` may show a stale `sw-version`. The export has no exposure data.
