# zworldedit

Standalone C23 transactional world editing with staged preview diffs,
generational entity handles, and a bounded undo/redo journal. Every array is
owned by the caller; the runtime performs no heap allocation and keeps no
global mutable state.

## Entities and handles

`zwe_world_init` takes separate live and staging entity arrays, a staging
change array, a circular journal change array, and a journal entry array.
All capacities are explicit, all ranges must be disjoint, and the world
structure itself must not overlap any array.

A handle contains a 32-bit generation and a 32-bit slot index. `ZWE_ROOT` is
the empty handle and names no entity. Deletion advances the generation, so a
handle from an earlier occupant cannot select a later one. A slot whose
generation reaches its integer limit is retired rather than wrapped.

Each live entity stores:

- a parent handle;
- double-precision position, xyzw unit quaternion, and positive scale;
- a 32-byte asset content hash;
- a 64-bit tag bitmask.

The quaternion norm may differ from one by at most `1e-12`. Every transform
component must be finite and every scale component must be greater than zero.
Creating a root uses parent `ZWE_ROOT`. Reparenting rejects self-parenting and
ancestry cycles. Deleting an entity that still has children is rejected.

## Transactions and preview

Call `zwe_tx_begin`, add any mix of `ZWE_CREATE`, `ZWE_DELETE`,
`ZWE_SET_TRANSFORM`, `ZWE_SET_PARENT`, `ZWE_BIND_ASSET`, and `ZWE_SET_TAGS`
with `zwe_tx_add`, then call `zwe_tx_preview` or `zwe_tx_commit`.

A create operation uses the operation's parent, transform, asset, and tags and
can return its new handle through the final `zwe_tx_add` argument. That handle
can be used by later operations in the same transaction. Other operations use
`entity` plus their corresponding field.

Operations update staging storage only. The live table and its digest remain
unchanged until a successful commit. `zwe_tx_preview` reports net created,
modified, and deleted entity counts, the failed operation index when relevant,
and before/after digests. Several changes to one entity still count as one
modified entity.

A failed operation marks the whole transaction failed. Commit then returns the
same status without changing the live table or journal. `zwe_tx_abort` clears
the staged work. Empty transactions are not committed.

## Undo and redo

Each staged operation records its slot's complete before-image and after-image.
Commit appends one journal transaction, undo restores before-images in reverse
order, and redo reapplies after-images in forward order. This restores entity
contents, generations, and allocation state exactly at any retained depth.

The circular journal evicts oldest transactions when either configured journal
capacity is needed by a new commit. Committing after undo first discards the
redo tail. Undo or redo during an active transaction is rejected.

## Digest

`zwe_world_digest` applies FNV-1a-64 to live entities in slot order. Each
canonical record contains the slot, generation, parent, IEEE binary64 object
representations, asset bytes, and tags. Integer fields are folded least
significant byte first. Unused slots, structure padding, and journal metadata
are excluded. The empty-world digest is the FNV offset basis
`14695981039346656037`.

## Build and run

```sh
cc -std=c23 -O1 -Wall -Wextra -Werror -pedantic -Iinclude \
  src/journal.c src/transaction.c src/zworldedit.c \
  tests/test_zworldedit.c -o zworldedit-test
./zworldedit-test
```

Build the demo by replacing `tests/test_zworldedit.c` with `app/main.c`.
The tests cover atomic failure, exact preview counts, cycles, repeated
undo/redo, stale handles, generation limits, circular journal behavior,
invalid arguments, overlapping storage, capacity limits, non-finite and
overflowing transforms, and deterministic digests.

## License

Apache-2.0. See `LICENSE`.
