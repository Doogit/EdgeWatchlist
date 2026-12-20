# SonicWall NSM: Inventory table export to inventory.csv

Source: the NSM Inventory table export (a .CSV of the table as shown). headers not verified against a live export. The docs (https://www.sonicwall.com/support/technical-documentation/docs/nsm-on_prem_admin-4.5/Content/DeviceInventory/exporting-inventory-table.htm, retrieved 2026-12-18) say only that the CSV holds the data shown in the table and name no columns. The column names, the firmware strings and the `HA Role` column in raw.csv are invented to look plausible. A real export needs checking before a tech relies on this recipe.

1. `client`: `Tenant`.
2. `device`: `Unit Name`. HA: both members appear as separate table rows with the same `Unit Name`; `HA Role` `Primary` adds `-a` and `Secondary` adds `-b`. A blank `HA Role` leaves the name as is.
3. `vendor`: `SonicWall`.
4. `product`: `SonicOS` for firewalls (TZ, NSa, NSv, SOHO). For `SMA 2xx` and `SMA 4xx` models: `SMA 100 Series`. For `SMA 6xxx` and `SMA 7xxx`: `SMA1000`.
5. `version`: `Firmware Version` with a leading `SonicOS Enhanced `, `SonicOS ` or `SMA ` removed. Nothing else is changed: the build suffix (`-5145`, `-41sv`, `-101n`) stays.
6. `model`: `Model`.
7. `internet_facing`: `yes` for every row (edge gear; a guess). `criticality`: blank.
8. `x_raw_id`: `Serial Number`.

What the recipe cannot fill: a row with a blank `Firmware Version` gets a blank `version`. The export has no per-client exposure or criticality.
