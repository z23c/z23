# zentitylife

Authoritative fixed-capacity entity lifecycle runtime. It joins generation-tagged
`zcontract_handle` identity, opaque `zscene_node_t` scene links, and `zcell_coord`
spatial membership without owning or allocating backing memory.

## Storage and identity

`zel_init` binds caller-provided entity, cell, destroy-queue, and event arrays.
The destroy queue must have at least as many entries as the entity table. Keep
all arrays disjoint and alive until the world is no longer used. Access to one
world is externally synchronized.

A fresh slot starts at generation 1. Every successful flush advances the slot's
generation before making it available, so an old handle never resolves to a
replacement. A slot that exhausts the generation space is permanently retired.
All entity operations validate the handle type, packed representation, index,
full generation-tagged value, and live state.

## Lifecycle

The public states are `SPAWNING`, `ACTIVE`, `DORMANT`, `DESTROYING`; `ALLOCATED`
and `MIGRATING` are atomic-operation transitions, while `DEAD` names reclaimed
slots. Spawn creates roots or children and emits `SPAWN`. Activation and
deactivation traverse the target subtree parent-first. A child cannot be
activated directly while its parent is inactive.

Reparenting preserves every entity's current lifecycle, scene and cell state. It
does not implicitly activate or deactivate the moved subtree, and it rejects
self-parenting and ancestry cycles. Migration moves one entity, updates resident
and active counts, increments per-cell and world migration telemetry, and emits
`MIGRATE`. Call it for each entity that should move; no hierarchy-wide migration
is implied.

`zel_mark_destroy` marks the complete target subtree and emits `DESTROY`
parent-first. Marked entities remain available through `zel_get`, `zel_state`
and `zel_list_in_cell` until `zel_flush_destroyed`. Flushing emits `DEAD` in
reverse mark order, unlinks and reclaims every marked slot, and makes all old
handles stale. Active counts change at marking; resident counts change at
reclamation.

## Events, queries and reproducibility

Events carry a monotone sequence, entity, parent, scene node, source and target
cells, and post-operation state. The bounded ring overwrites its oldest entry
when full and records that in `event_dropped`. Drain in chronological order.
A short entity-list destination returns `ZCONTRACT_CAPACITY` with the required
count and no partial list.

`zel_cell_count` reports active entities; `zel_cell_resident_count` includes
spawning, dormant and destroying residents. Empty cells are reclaimed after
migration or destroy flushing, and their table slots are reused; queries for an
untracked cell return zero. `zel_digest` (also available as `zel_state_digest`)
hashes explicit little-endian entity, tree, queue, cell and
migration fields in deterministic order. Pointer values, native padding and the
event ring are excluded. The digest detects divergence; it does not authenticate
state.

The example program runs the parent-with-two-children scenario and prints one
deterministic digest. The test executable additionally checks event ordering,
cycle rejection, failure atomicity, ring overflow, deferred readability, stale
handle rejection, strictly increasing generations, and generation exhaustion.
