# zalloc

A dependency-free ISO C23 package for deterministic allocation from
caller-owned byte buffers. Keep allocator state and all storage disjoint
and alive throughout use. Initialize before use and synchronize access
externally. Allocation returns NULL for zero bytes, invalid alignment or
insufficient space. Alignments are powers of two in bytes.

## Arena

Use `zalloc_arena_alloc(&arena, bytes, alignment, zero)` to advance the
arena and optionally clear the requested bytes. Save the offset returned
by `zalloc_mark(&arena)` before a group of allocations. Rewind nested
groups from inner to outer with `zalloc_rewind(&arena, mark)`. Rewinding
invalidates later allocations and marks. Only use marks from this arena's
current history. Forward offsets are rejected. Offset zero resets the arena.

## Slab

Choose a block size at least `sizeof(size_t)`. Align the buffer and use
a multiple of the desired alignment as the block size. For N whole blocks,
provide a separate bitmap of `1 + (N - 1) / CHAR_BIT` bytes. Initialization
takes O(N) time and discards any partial trailing block.

Allocation and release take O(1) time. Idle blocks store the next index.
The bitmap guards changes to the list. Releasing a foreign address, an
interior address or an idle block returns false. Never access a released
block. Once its address is reused, the old pointer cannot be distinguished
from the new one.

## Ring

Call `zalloc_ring_next_frame(&ring)` to invalidate the previous frame
while retaining the next write position. Each allocation is contiguous.
The ring can wrap to the beginning when the tail is too short. A request
that would overlap this frame's reservations fails without advancing the
write position. An empty frame can restart at zero and use the whole buffer.

## Accounting

Copy `zalloc_stats snapshot = arena.stats;` or the corresponding slab or
ring member. Capacity and live and peak usage are in bytes. Usage includes
alignment gaps and any tail reserved by a wrap within a frame. Peak usage
survives rewind, release and frame changes. The counters track successful
allocations, failed allocations and attempts to release an idle slab block.
Counters saturate at SIZE_MAX. Reinitialization resets all statistics.

## Build

From this directory, compile the tests and demo separately.

```sh
cc -std=c23 -Iinclude src/zalloc.c tests/test_zalloc.c -o test_zalloc
./test_zalloc
cc -std=c23 -Iinclude src/zalloc.c app/main.c -o demo
./demo
```

Licensed under Apache-2.0.
