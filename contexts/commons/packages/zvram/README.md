# zvram

`zvram` is an isolated C23 package for GPU offset sub-allocation, bounded
host-visible staging, and residency recovery. It uses only the ISO C library.
All state and metadata are caller-owned; no function allocates heap memory.
Device handles, command submission, and fence completion belong to the caller.

## Allocation and fence retirement

Initialize `zvram_allocator` with a block array and a heap size. `zvram_alloc`
best-fits a power-of-two-aligned range, leaving alignment padding available to
later allocations. The returned handle identifies the live range. A larger
block array permits more live ranges and split free ranges; exhaustion returns
`ZVR_ERR_NO_SPACE` without changing the heap.

`zvram_free` moves a live range to the fence-ordered retirement queue. Its bytes
are neither free nor reusable until `zvram_allocator_advance` observes a
completed fence greater than or equal to its retirement fence. A free whose
fence is already complete is reclaimed during the call. Reclamation coalesces
both physically adjacent free blocks immediately.

`used_bytes`, `retiring_bytes`, and `free_bytes` partition `heap_bytes`.
`largest_free_block` excludes deferred ranges. Handles are not reused during
one initialization. Calls that access the same allocator must be serialized.

## Staging and backpressure

Initialize `zvram_staging` with writable storage and a slice metadata array.
The storage base must satisfy every requested alignment. Each push copies a
disjoint source into one contiguous, aligned payload and tags it with a
transfer timeline fence. Issue fences must be nondecreasing and greater than
the completed transfer fence.

Alignment and wrap padding are included in the slice `span`. The ring may wrap
between slices, never within a payload. `ZVR_ERR_RING_FULL` reports byte or
metadata saturation without changing the queue. Advancing the completed fence
reclaims eligible slices in issue order. `zvram_staging_front` returns the
oldest pending slice. Calls that access the same ring must be serialized.

## Residency and recovery

Resources are sorted by `(handle, generation)` and carry a kind, byte size,
last-used frame, pin count, 32-byte caller-supplied content hash, and state.
Adding a resident resource must fit the budget. Touching updates its LRU age;
pinning and unpinning affect active resources.

`zvram_residency_evict` selects the oldest unpinned resident resources until
an incoming allocation fits. Equal ages are ordered by handle and generation.
If the victim output array is too small or pinned resources prevent eviction,
it returns `ZVR_ERR_BUDGET` without changing residency. Evicted records retain
their hashes until `zvram_residency_forget` removes them.

`zvram_mark_device_lost` moves every active resource to
`ZVRAM_NEEDS_REUPLOAD`, preserving hashes, pins, and deterministic order.
After `zvram_residency_begin_recovery`, reupload resources in array order and
confirm each unchanged hash with `zvram_mark_reuploaded`. A different hash is
rejected with `ZVR_ERR_CONTENT`. Pinned active resources therefore have a
stable reconstruction sequence.

`zvram_digest` is deterministic FNV-1a-64 telemetry over the canonical ledger,
including resource states and content hashes. It is not an authentication or
content-integrity mechanism; the caller chooses the content-hash algorithm.

## Verification

From the repository root:

```sh
mkdir -p build/zvram
clang -std=c23 -O1 -g -fsanitize=address,undefined -Wall -Wextra -Werror \
  -Icontexts/commons/packages/zvram/include \
  contexts/commons/packages/zvram/src/*.c \
  contexts/commons/packages/zvram/tests/test_zvram.c -o build/zvram/test-asan
cc -std=c23 -O2 -Wall -Wextra -Werror -pedantic \
  -Icontexts/commons/packages/zvram/include \
  contexts/commons/packages/zvram/src/*.c \
  contexts/commons/packages/zvram/tests/test_zvram.c -o build/zvram/test
cc -std=c23 -O2 -Wall -Wextra -Werror -pedantic \
  -Icontexts/commons/packages/zvram/include \
  contexts/commons/packages/zvram/src/*.c \
  contexts/commons/packages/zvram/app/main.c -o build/zvram/app
./build/zvram/test-asan
./build/zvram/test
./build/zvram/app selftest
```

Apache-2.0. See [LICENSE](LICENSE).
