# zscene — transactional scene hierarchy

Fixed-capacity scene graphs in strict C23: generational node handles, local
and world transforms, typed properties, deterministic JSON inspection, and
transactional undo/redo. The caller owns every backing byte. There are no
package dependencies, hidden allocations, global mutable scenes, or recursive
hierarchy traversals.

## Storage and handles

```c
unsigned char storage[65536];
size_t needed = zscene_bytes_needed(32, 64, 128);
struct zscene scene;
if (!needed || needed > sizeof(storage) ||
    !zscene_init(&scene, storage, needed, 32, 64, 128))
    /* refuse the scene */;

zscene_node_t root = zscene_node_create(&scene, "root", ZSCENE_NODE_NULL);
zscene_node_t mesh = zscene_node_create(&scene, "mesh", root);
```

`zscene_bytes_needed` includes worst-case alignment padding. Keep the
`struct zscene` outside and non-overlapping with its storage. A zero property
or undo capacity is valid; zero nodes is not.

Handles contain a slot index and generation. Destroying a node destroys its
entire subtree and properties. Stale handles, double destruction, invalid
parents, and slot-reuse aliases are rejected. Generation wrap retires a slot
instead of aliasing an ancient handle.

## Hierarchy and transforms

Rotations are normalized `xyzw` quaternions. Position, rotation, and scale
must be finite, and a zero quaternion is rejected. Reparenting rejects self
ancestry and deeper cycles before changing any links. Roots, siblings, and
properties have canonical ordering for reproducible inspection.

```c
float pos[3] = {1, 0, 0};
float rot[4] = {0, 0, 0, 1};
float scale[3] = {1, 1, 1};
zscene_node_set_local_trs(&scene, mesh, pos, rot, scale);
zscene_update_world_transforms(&scene);
```

Propagation is dirty-driven and iterative. World position and rotation use
the parent's rotation and scale; world scale is component-wise. As with most
TRS scene graphs, non-uniform scale combined with rotated children does not
represent shear. Arithmetic overflow makes the update return `false`.

## Typed properties

Properties support `bool`, `i64`, `f32`, `vec3`, and bounded UTF-8 `str`.
Names are nonempty UTF-8 without ASCII controls. Float values must be finite.
A property's type is stable: remove it before recreating it with another type.
Both setters and getters take an explicit `enum zscene_prop_type`, so a wrong
type lookup fails rather than reinterpreting bytes.

## JSON introspection

`zscene_inspect_json` exports one subtree, or every root when passed
`ZSCENE_NODE_NULL`. Nodes include hexadecimal handles, names, parents, local
and world TRS values, typed properties, and children. Strings are UTF-8
validated and JSON escaped; 64-bit integer properties are JSON numbers and
handles are strings to avoid JavaScript precision loss.

Call `zscene_update_world_transforms` first when current world values are
needed. Output is deterministic. Any overflow, invalid root, non-finite value,
or small destination returns `false`, sets `out_len` to zero, and resets a
nonempty destination to `""`; no truncated JSON document escapes.

## Transactions and history

```c
union zscene_prop_value health = {.i64 = 100};
zscene_tx_begin(&scene);
zscene_prop_set(&scene, mesh, "health", ZSCENE_PROP_I64, &health);
zscene_node_reparent(&scene, mesh, ZSCENE_NODE_NULL);
zscene_tx_commit(&scene);
zscene_undo(&scene);                 /* both edits reversed */
zscene_redo(&scene);                 /* both edits reapplied */
```

Transform, property, and reparent edits are captured as before/after values.
Ordinary edits are single-step groups; a transaction is one group. Rollback
restores prior values. A full undo log rejects a new edit before mutation,
and a new edit after undo discards the redo branch. Empty transactions leave
redo history intact.

Node creation and destruction are structural setup operations, not edit
records: they clear history and are refused during a transaction. With
`max_undo=0`, ordinary edits still work without history and transactions are
unavailable.

## Dense entity storage

Include `zscene/zscene.h`. Declare `static alignas(64) unsigned char
memory[10000 * ZSC_ECS_ROW_BYTES + ZSC_ECS_PAD_BYTES];` (or allocate
`zsc_ecs_storage_bytes(10000)` bytes), call `zsc_ecs_columns_carve`,
and pass the columns and the same capacity to `zsc_ecs_init`.
Alternatively supply distinct 64-byte-aligned typed arrays of that capacity.
Keep all arrays, command buffers and the optional grid alive and disjoint.
Only write transform, velocity and user data directly. Structural changes
invalidate row numbers and table views. Keep entity handles across frames.

Bind an aligned typed array to each desired component bit while empty, with
a stable nonzero type ID and element size as stride. Spawn zeroes extension
bytes. Mask changes preserve them. Use types with a valid all-zero value and
deterministic byte representation, including any padding. The SHA3-256 digest
covers the dense live rows in order, including handles, binary64 fields,
masks, cell IDs, and bound extension schema and bytes. It excludes unused
storage, allocator history, pending commands and grid scheduling state.

Walk contiguous equal-mask tables with `zsc_ecs_archetype` starting at row
zero. A mask may occur in several runs after swap removal. For mixed masks,
give all workers one shared aligned index array with room for every row.
Each worker calls `zsc_ecs_query_slice` with its own range output. Iterate
`indices[k]` for `begin <= k < end`. Unused gaps between results are normal.
The source partitions start on 64-row boundaries, including for one-byte
components. Give each worker private command storage and range metadata.
Join workers before committing buffers in worker order. Targets must be
live at frame start. Capacity is checked in command order. Success clears
buffer counts and leaves spawned handles in the recorded commands. Failure
retains the buffers for correction or explicit rollback.

With a grid, predeclare unique coordinates in the cell array. Array indices
are stable cell IDs. Initialization resets occupancy and residency. Without
a grid, IDs are opaque. Interest uses cubic radii in cells around the current
position and the position predicted after the given seconds. The first
update requests loading or unloading and the next completes it. Prefetched
cells outside the current radius receive reduced simulation budgets. Limit
work to the smaller of occupancy and the active cell's per-tick budget.

## Build and verify

```sh
clang-23 -std=c23 -O2 -Wall -Wextra -Werror -pedantic \
  -fsanitize=address,undefined -Iinclude src/*.c \
  tests/test_zscene.c -lm -o zscene-test
./zscene-test

clang-23 -std=c23 -O2 -Wall -Wextra -Werror -pedantic \
  -fsanitize=address,undefined -Iinclude src/*.c app/main.c \
  -lm -o zscene
./zscene selftest
```

The suite covers generational handles, recursive destruction, 64-level cycle
checks, transform accuracy and dirty propagation, NaN/infinity refusal,
property CRUD and type mismatches, exact JSON and escaping, fail-closed small
buffers, transaction rollback/undo/redo, history exhaustion, and a 10,000-node
creation/propagation benchmark.

## License

Apache-2.0. See `LICENSE`.
