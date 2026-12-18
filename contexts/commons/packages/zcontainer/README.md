# zcontainer

Interactive storage for world simulations. Drawers, cabinets, refrigerators,
lockers, trunks and crates each have an opening speed and an access threshold.
A keyed locker serves as a safe.

The caller owns the registry, the item catalog, player bags and the save image.
Initialize a registry with an item catalog, then register world objects with slot,
mass and volume limits. Use `zctr_open` or `zctr_close` to set a target and
`zctr_step` to advance the simulation in seconds. The opening actor holds
exclusive access until closing. A keyed container starts locked. Consecutive
wrong keys while locked jam it on the third strike, and the right key can
service the jam.

Deposit and withdrawal use `zinventory` to move the entire requested quantity,
with both bags unchanged on failure. A closed refrigerator moves its interior
temperature toward its setpoint. Opening shifts that target toward ambient.
Food freshness is measured from 0 to 1. Spoilage stops at or below 0 °C and
scales linearly above it, with the item's configured rate at 20 °C.

For persistence, start with a zeroed array of `ZCTR_SAVE_SLOTS` slots. Format
version 1 uses canonical little-endian records for world state, handle generations,
inventory and freshness. The header is published last and binds all records with
an FNV-1a-64 checksum. Each record uses the two banks provided by `zpersistence`.
An interrupted save can leave a mixed image, which the loader rejects if it
fails the header checksum. A failed load leaves the destination registry intact.
Initialize the destination with the same item catalog before loading. Actor
ownership resets on load, while opening progress and its target are restored.

From the repository root, run the capsule's demo build and cross-compiler tests
with `./build/bin/z23-capsule check zcontainer --root=.`. The demo stocks a
refrigerator, advances spoilage and prints the state after a save and reload.
