# zchunkcache

A caller-owned C23 cache for verified hot-mount chunks. No heap, I/O,
hash verification or background workers. The caller authenticates the
32-byte content IDs and supplies the verification epoch.

## Storage and lifetime

Initialize a fresh cache with 1 to 256 slots and a slab of at least
`count * stride` bytes. Counts above 256 return `ZCC_ERR_CAPACITY`.
Initialization clears the managed storage on success.
Serialize calls. Supply valid, non-null buffers of the stated sizes,
including for empty plans. Keep writable outputs, cache, slots and slab
disjoint from each other and from inputs. Copy borrowed data out before
using it as input to another insertion. A successful get returns a
read-only view valid until that slot is discarded or storage is retired.

A put accepts 1 through `stride` bytes. Repeating an ID requires identical
bytes, updates the epoch and retains any pin or privacy flag. Use
`zcc_pin` to explicitly unpin. Free slots are used in index order, then
the least recently used unpinned slot is replaced. Gets and puts refresh
recency. An empty eviction returns a miss.

Private eviction overwrites the entire stride through a volatile byte
pointer before clearing metadata. Call `zcc_flush_private` before
retiring or reinitializing storage. It removes even pinned private entries
and leaves all public entries intact. Public bytes may remain after eviction.
Callers manage any copies outside the slab.

## Prefetch

Pass the target's flattened transitive dependency IDs in priority order.
The queue receives distinct misses in first-seen order. Each resident
reference refreshes recency in input order on success. Statistics count
distinct IDs. For a nonempty set the exact hit rate is
`hits / (hits + missing)`. Bytes saved sum the resident lengths once each.
The planner scans at most 256 slots per lookup and linearly searches the
output queue to deduplicate misses.

Errors leave an initialized cache unchanged. Failed initialization clears
the cache descriptor. Failed reads clear supplied outputs. A failed plan
clears supplied statistics and the queue within its valid declared capacity.

## Verification

Compile `src/zchunkcache.c` with `-std=c23 -Iinclude` and either
`tests/test_zchunkcache.c` or `app/main.c`. Run the app with `selftest`.
Its FNV-1a-64 digest covers slab snapshots after each insertion, the
missing ID and the slab after the private flush. Expected value is
`aeae03f7c96e63e0`.
