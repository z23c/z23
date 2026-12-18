# zagentworld

Typed, capability-gated command bus for agent world authoring. Callers stage
spawn, building, road, terrain, material, weather, and animation edits, inspect
a preview diff, then commit or undo them as one transaction.

The bus sits on `zworldedit` (entity transactions), `zscene` (hierarchy and
typed properties), and `zcontract` (digest, lifecycle, and unit-quaternion
checks). Storage is caller-owned. The implementation does not allocate.

## Capabilities

`grant_mask` is checked before every command. A missing bit returns
`ZAW_ERR_DENIED` and leaves the session unchanged.

| Bit | Commands |
| --- | --- |
| `ZAW_CAP_READ` | `world.inspect`, `world.query`, `world.compare`, `world.preview_diff` |
| `ZAW_CAP_SPAWN` | `world.spawn`, `world.place_building`, `world.create_road` |
| `ZAW_CAP_MUTATE` | `world.transform`, `world.set_material`, `world.animate` |
| `ZAW_CAP_TERRAIN` | `world.paint_terrain` |
| `ZAW_CAP_WEATHER` | `world.set_weather` |
| `ZAW_CAP_SIMULATE` | `world.simulate` |
| `ZAW_CAP_CAPTURE` | `world.capture` |
| `ZAW_CAP_COMMIT` | `world.commit`, `world.undo` |

`ZAW_FLAG_DRY` validates a command and fills the result without staging it.
`world.preview_diff` reports created, modified, and deleted counts plus
terrain and weather dirty flags for the open transaction.

`zaw_execute` accepts either `zaw_op` or the canonical name above.
`zaw_result_json` writes a compact deterministic document into a caller buffer.

## Check

```bash
./build/bin/z23-capsule check zagentworld --root=.
```
