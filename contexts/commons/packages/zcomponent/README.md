# zcomponent

A fixed-capacity, typed component registry and sparse-set store in ISO C23.
It supports 64 component types, generational entity handles, aligned
caller-owned storage, mask views, dirty epochs, and versioned snapshots with
ordered forward migration. The package performs no dynamic allocation.

## Storage and registration

Size store metadata with `zcomponent_store_bytes(capacity)`. Size each type
with `zcomponent_component_bytes(capacity, elem_size, elem_align)`. Store
backing must be 64-byte aligned. Component backing must be aligned to the
greater of 64 and `elem_align`. Extra bytes are permitted. The store object
and all occupied backing ranges must be disjoint. Short, null, misaligned,
zero-sized, and overflowing layouts are rejected. Keep the store, its
backings, and disjoint callback state alive for the store's lifetime.

A schema contains a type ID from 0 through 63, a nonzero version, element
size and alignment, optional validation and record codec hooks, an optional
migration pipeline, and callback context. Codec hooks are a pair. Element
size, alignment, and type ID stay fixed across schema versions; migration
upgrades the serialized record to the current in-memory layout.

`zcomponent_spawn` creates a packed generational handle. `zcomponent_destroy`
removes every attached component and retires that generation. Stale handles
and generation-wrap aliases are rejected. Attaching an existing component,
setting a missing one, or exceeding capacity fails before mutation.

## Sparse sets and views

Each type has a dense element array, dense entity array, sparse entity-to-
dense index, and dense dirty-epoch array. Attach, lookup, set, and remove are
O(1). Removal swaps the last dense row into the gap and repairs its sparse
index. Dense indices are unstable; retain entity handles instead.

```c
struct zcomponent_view view;
zcomponent_view_init(&store, (UINT64_C(1) << TRANSFORM) |
                     (UINT64_C(1) << HEALTH),
                     UINT64_C(1) << VEHICLE_TAG, &view);
zcomponent_entity entity;
bool has;
while (zcomponent_view_next(&view, &entity, &has) == ZCONTRACT_OK && has)
    update(entity);
```

A required bit must be present and an excluded bit must be absent. A dirty
view selects one type and yields only present rows whose epoch is strictly
greater than `since_epoch`. Attach and changed sets receive a new monotonic
epoch. Setting identical bytes is not a mutation. Removal preserves the moved
row's epoch; removed rows no longer appear in dirty views. Do not structurally
mutate a store while a view is active.

## Snapshots and migration

A snapshot contains every row of one type in entity-slot order. Its header
pins type, schema version, element layout, row count, and a noncryptographic
64-bit FNV-1a integrity checksum. Each entry contains the entity handle and
one typed persistence record. Encoding is deterministic when callbacks are
deterministic.

```c
size_t written;
zcomponent_snapshot_encode(&source, HEALTH, bytes, capacity, &written);
zcomponent_snapshot_decode(&destination, bytes, written, scratch, scratch_bytes);
```

The destination must already contain the same live entity handles. Spawn the
same slot sequence when restoring into a fresh store. Size element-aligned
decode scratch with `zcomponent_snapshot_scratch_bytes(count, elem_size, elem_align)`.
The count comes from the snapshot header. Scratch holds both elements and
validated entity indices and must be disjoint from the input, store object,
and occupied backing ranges. For a nonempty snapshot, an element-only
scratch buffer sized with `zcomponent_elements_bytes` returns `ZCONTRACT_CAPACITY`.

Decode verifies the checksum, exact input length, canonical entity order,
element layout, entity generations, record encoding, migration path,
deserialized values, destination capacity, and epoch headroom. All records
are migrated and staged in scratch before the first store mutation. Decode
merges the staged rows into the destination. It attaches missing components
and updates existing components with changed values. Rows absent from the
snapshot and byte-identical rows retain their values and epochs. Decoding
requires a codec pair, and older versions require a registered ordered
migration pipeline. Later versions, missing paths, rejected records, corrupt
input, and truncation fail closed. Codec, migration, and validation callbacks
must be deterministic and must not mutate the store, snapshot, or staged
data outside their output.

## Acceptance scenario

The application registers transform, health, inventory reference, and vehicle
tag components over 32 entities. It checks swap removal, filtered and dirty
views, then migrates a version-one health snapshot to version two with a
default shield value. The test additionally checks bad alignment, wrong
sizes, stale handles, missing migration, corruption, and every truncated
snapshot length, and prints a pinned deterministic 64-bit digest.

Run the checkout's capsule checker for `zcomponent` from the checkout
root to build and run both compiler configurations, compare their test
output, and execute package lint.
