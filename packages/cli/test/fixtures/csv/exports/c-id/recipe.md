# C-ID: identity confusion rows

Every row here is a case where the honest answer is "we cannot tell what this device runs", so a correct tool must not report a clean "not affected" for it. The raw files are small snippets in the shapes of the other tool folders (field names as in those folders' recipes, with the same verify marks); they are not full exports. `x_raw_id` is an id that appears in one of the raw files. `x_case` names the case. The raw files hold the field that made the row confusing; the reshaping applied is the same literal copying as in the tool folders.

Cases:

- `hardware-name` (rows from raw-names.csv): the tech put the model into `vendor` or `product` ("FortiGate", "FortiGate 60F", "ASA", "ASA 5506-X", "UDM Pro"). The product string is not a catalog product or alias.
- `brand-name` (raw-names.csv): the tech put the brand in the product ("Cisco Meraki", "Meraki MX68", "SMA"). It names a brand or a model family and not one firmware product, so it matches no single product.
- `wrong-version-field` (raw-auvik.json): the version cell holds a field that is not the OS version: Auvik `firmwareVersion` (`unifi-v1.6.7.249-gb74e0282`), a FortiManager `build` alone (`1517`), `os_ver` alone (`7.0`), `os_ver` with `mr` and `patch` left at zero, an ASA ROM monitor version (`1.1.15`), and a version with build text or a product-name prefix.
- `truncated-meraki-firmware` (raw-meraki.json): the API gives only part of the firmware (`wired-18-211`, `wired-17`, `wireless-30`) or a train name (`MX 18.2`, `MX 18.211`). The device may run `18.211.2` while the cell says `18.211` or `18.2`; the recipe cannot tell which patch.
- `ha-pair` (raw-fortimanager.json): the tech wrote both HA members under ONE `device` name (no `-a` / `-b`), with different versions because the pair is mid-upgrade. The CLI sees two rows with one key and two versions.
- `same-device-two-tools`: one device reached from two tools under the same `client` and `device`, with a different product string or a different version (`FortiOS` against `FortiGate`; `7.2.5` against `MX 18.2`; two products for one box).
- `client-name-drift`: the same device name under "Acme Dental", "ACME DENTAL" and "Acme Dental LLC" with different versions; the same for Birch Veterinary and Cedar Legal. Case differences compare equal as keys; the "LLC", "Inc" and "PC" forms are different clients.
