# zpagetbl

Bounded C23 geometry page bindings and exact 3D probe searches. Apache-2.0.
HASH_PQ_ONLY. No dependencies or heap allocation.

## Geometry

Initialize a table once per lifetime with a nonempty array of physical slots.
Keep handles within that lifetime and table. Supply a slot number and a
positive byte size to zpt_bind. Keys are unique. A successful replacement
or eviction increments the slot generation. Exhaustion fails without wrapping.
Use zpt_lookup for a key and zpt_resolve to check a saved handle. A pinned
page requires residency and must be unpinned with zpt_set_flags before removal.
The table exposes binding count, resident bytes and pinned bytes.

The linear probing index shares storage with the slots. Lookup is expected
constant time at moderate load and bounded by capacity even after deletions.
Leave spare capacity for short probe chains.

## Probes

Fill the first count entries of a nonempty probe array with unique IDs.
zpt_probe_build permutes them into a flat median k-d tree. Its in-place
sort and duplicate checks cost O(n²) at build time. Recursion depth is
O(log n). Treat all initialized structures and storage as read-only outside
the API. Keep outputs separate from each other and the backing storage.

Queries consider ZPT_ACTIVE entries. Distances use binary64 arithmetic on
binary32 coordinates. Radius queries include touching spheres. Both APIs
sort by squared center distance then ID. Pass a null hit buffer only with
zero capacity. A short buffer fails before writing results. Worst-case
work is O(n) visits plus O(m) insertion work per accepted candidate for
a result limit m. Empty trees and zero neighbors yield zero hits.

zpt_digest is a non-cryptographic reproducibility fingerprint of capacities,
counters, generation history, page bindings and ordered tree values. Each
scalar is encoded low byte first in eight bytes, preserving float bits.

## Qualification

From the repository root run `make pkg-verify PKG=zpagetbl`. The standalone
test checks stale handles, accounting, invalid inputs and a full-scan oracle
over 512 probes at 500 seeded query points. The demo prints the nearest ID,
resident bytes and a fixed digest.
