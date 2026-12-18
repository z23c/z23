# zgpugraph

Fixed-storage C23 frame-graph compiler for graphics, asynchronous compute, and transfer queues. The graph, compiled snapshot, barriers, synchronization records, and transient allocations reside in caller-provided objects.

## Graph construction

1. Initialize `struct zgpugraph` with `zgpugraph_init`.
2. Add resources and passes. Resource descriptors provide byte size, alignment, initial layout, initial access mask, initial queue, transient classification, and external-output classification.
3. Add one `READ`, `WRITE`, or `PRESENT` edge per resource in a pass. Each edge carries an exact layout and access mask.
4. Add explicit pass dependencies for ordering not represented by resource hazards.
5. Call `zgpugraph_compile`, then inspect `zgpugraph_get_compiled`.

Registration order establishes resource versions. A later read depends on the latest write. A later write depends on the latest write and intervening reads. `PRESENT` is a terminal read and a culling root. A `WRITE` to a resource marked `external_output` is also a root.

Reverse reachability omits passes that cannot reach a root. Topological ties use the lowest pass ID. Every dependency cycle is rejected, including a cycle in an otherwise unreachable subgraph. Compilation is transactional: any error leaves the previous compiled snapshot and digest unchanged.

## Barriers and queue synchronization

Each compiled pass contains barrier, wait, and signal ranges. A barrier records source and destination queues, layouts, access masks, hazard kind, and transition flags.

- Layout changes emit layout transitions.
- Write/read, write/write, and read/write sequences emit `RAW`, `WAW`, and `WAR` barriers. A `WAW` barrier is retained when its access mask and layout are unchanged.
- Read/read access-mask changes alone do not emit memory barriers.
- Queue changes emit ownership-transfer barriers even for read/read sequences.

One semaphore pair represents each cross-queue producer/consumer pass pair. Multiple resources crossing between that pair share the pair. Its resource field names the first crossing resource, or `ZGPUGRAPH_NONE` for an execution-only dependency. Wait and signal arrays use matching semaphore IDs and are grouped by scheduled pass.

A nonzero initial access mask participates in first-use hazard checks even when layout and queue stay unchanged. Any write bit counts as a prior write. The declared initial state is available on `initial_queue`. An undefined layout with a zero access mask can be adopted by the first queue. A different first queue with any other initial state produces `ZGPUGRAPH_CONFLICT`.

## Transient memory

Each used transient resource receives an inclusive `[first_use, last_use]` interval in scheduled-pass positions and an aligned offset in a compiler-sized heap. Unused or culled transients receive no allocation.

Allocation uses first fit over offset-ordered available ranges. Reservations include alignment padding so later coalescing loses no bytes. Finished reservations enter the free list once queue order or a dependency path orders their last use before the current allocation. Overlapping intervals always receive disjoint byte ranges.

Before ordinary transitions at first use, the compiler emits a `ZGPUGRAPH_BARRIER_ALIAS` memory barrier for each finished transient whose bytes overlap the new allocation, including partial overlaps. Padding alone does not count. The barrier names the successor. Its queues, access masks, and hazard connect the predecessor's last use to the successor's first use. Its `old_layout` is `ZGPUGRAPH_LAYOUT_UNDEFINED` and its `new_layout` is the successor's first-use layout. The successor retains its own layout transition. Different queues also get a matching signal and wait between those passes, shared with any existing dependency.

Offsets are relative to a caller-provided transient heap of at least `compiled.heap_size` bytes. Arithmetic and alignment failures return `ZGPUGRAPH_OVERFLOW` without replacing compiled state. The deterministic digest covers schedules, barriers, semaphores, lifetimes, offsets, and heap size using explicit little-endian hashing.

## Limits and build

Storage limits are the `ZGPUGRAPH_MAX_*` constants in the public header. Exceeding one returns `ZGPUGRAPH_CAPACITY`. Invalid identifiers, masks, layouts, zero sizes, and non-power-of-two alignments are rejected. Duplicate pass/resource edges and transient external outputs return an error during registration.

```sh
cc -std=c23 -O1 -Wall -Wextra -Werror -pedantic \
  -Iinclude -Isrc src/*.c tests/test_zgpugraph.c -o test_zgpugraph
./test_zgpugraph
cc -std=c23 -O1 -Wall -Wextra -Werror -pedantic \
  -Iinclude -Isrc src/*.c app/main.c -o zgpugraph_demo
./zgpugraph_demo
```
