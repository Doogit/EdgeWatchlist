# FortiManager: dvmdb device list to inventory.csv

Source: JSON-RPC `get` on `/dvmdb/adom/{adom}/device`, one response per ADOM (raw.json holds one saved response per ADOM). Field names (retrieved 2026-12-18): https://docs.ansible.com/projects/ansible/latest/collections/fortinet/fortimanager/fmgr_dvmdb_device_module.html (parameter names, no example values). verify: the JSON-RPC envelope (`result[].url`, `status`, `data`) and the example values in raw.json are from memory, not from docs.fortinet.com (not fetched). `conn_status` is not in the findings; verify.

1. `client`: the ADOM name from `result[].url`, with underscores replaced by spaces.
2. `device`: `name`. HA: a device with `ha_slave` becomes two rows. The primary is `name` + `-a`. Each `ha_slave[]` entry is `name` + `-b` (the slave's own `name` is not used).
3. `vendor`: `Fortinet`.
4. `product`: by `os_type`: `fos` gives `FortiOS`, `fsw` gives `FortiSwitch` (catalog product names).
5. `version`: `<major of os_ver>.<mr>.<patch>`. `os_ver` is only the train ("7.0"), so `os_ver` "7.0" with `mr` 4 and `patch` 9 is `7.4.9` (the major is the part of `os_ver` before the dot). `build` is not part of the version and is dropped.
6. `model`: `platform_str`.
7. `internet_facing`: `yes` for `fos`, `no` for `fsw` (a guess by device type; the export has no exposure data). `criticality`: blank.
8. `x_raw_id`: `sn`. For the `-b` row, the slave's `sn`.

What the recipe cannot fill: the HA slave's own firmware (`ha_slave` has no `os_ver`, `mr` or `patch`), so the `-b` row repeats the primary's version even when the slave is mid-upgrade. Offline devices (`conn_status` 2) keep the last version FortiManager knew. Devices of other `os_type` (FortiAP, FortiAnalyzer) are not in this export.
