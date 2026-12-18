# zbuild

A dependency-free C23 construction grid with caller-owned storage. Include
`zbuild/zbuild.h` and initialize a `zbuild_world` with `{0}`. Read the first
`count` entries directly and mutate through the API. Each of the 128 slots
holds one voxel with signed 16-bit coordinates. Z is up, ground is zero, and
yaw 0 through 3 turns local east toward north in quarter turns.

| Kind | Local sockets |
| --- | --- |
| Foundation | Four sides and top |
| Floor | All six |
| Wall, stair | East, west, top and bottom |
| Roof | Four sides and bottom |
| Pillar | Top and bottom |

Pass an anchor index and local face to `zbuild_snap_candidate`. It tries four
yaws in order from the preference and returns the first legal opposing socket.
Pass the result to `zbuild_place` to commit. Direct placement also requires an
empty cell and positive support. Only foundations at Z zero start at 100%.
Matching faces transfer support upward without loss and sideways at a cost
of 20 points. Nothing hangs from above. Layered breadth-first search keeps
the strongest route, even when a later placement improves an existing span.

`zbuild_remove` deletes by index. `zbuild_undo` removes the last surviving
placement. Both collapse zero-strength pieces and compact survivors in order.
Recomputation takes quadratic time and a bounded local index queue.

## Blueprints

Use a separate byte buffer of `ZBUILD_BLUEPRINT_MAX` bytes. The format is
ASCII ZBL1, a little-endian 32-bit count, then insertion-ordered records
(three little-endian signed 16-bit coordinates, one kind byte in enum order,
one yaw byte), followed by little-endian FNV-1a-32 over all preceding bytes.
The checksum detects accidental corruption. Import validates the complete
grid in a temporary world and replaces the destination only on success.
Scores are derived. A surviving support may occur later in the file.

## Run

```sh
cc -std=c23 -Iinclude src/zbuild.c app/main.c -o demo
./demo
cc -std=c23 -Iinclude src/zbuild.c tests/test_zbuild.c -o check
./check
```

Licensed under Apache-2.0.
