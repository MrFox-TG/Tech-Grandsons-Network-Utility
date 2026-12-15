# Bundled LAN scanner vendor data

`lan-oui.tsv` contains globally administered unicast MA-L assignments and
organization names extracted from the [IEEE Registration Authority's public
OUI registry](https://standards-oui.ieee.org/oui/oui.csv). It omits street
addresses and does not cover the MA-M and MA-S registries. Multiple listed
names for the same prefix are preserved. A match identifies a registered
assignee, not necessarily the hardware manufacturer.

Source snapshot: December 15, 2026. SHA-256 of the source CSV:
`27ec01fea55efebf772db31cb513188bfcde2e52634da4fc10dc23955d9d17b7`.

To update from the repo root:

```sh
curl -fL https://standards-oui.ieee.org/oui/oui.csv -o oui.csv
python3 scripts/generate-lan-oui.py oui.csv crates/tgnu-core/data/lan-oui.tsv
```

Update the snapshot date and checksum when refreshing the data.
