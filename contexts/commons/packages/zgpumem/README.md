# zgpumem

`zgpumem` is an ISO C23 sub-allocator for caller-owned GPU memory slabs. It
returns block identifiers and byte offsets for native Vulkan, D3D12 or Metal
resources. The caller creates the slabs, queries resource requirements, binds
resources, submits copies and observes GPU completion. The package has no
graphics API dependency and allocates no host memory.

## Setup and allocation

Supply a pool, node and block arrays, and heap and memory-type tables to
`zgm_init`. Keep that storage alive and use external synchronization for
every operation on the pool. Initialize the budget of each heap before setup.
Populate type indices from the backend so each bit of a request's type mask
selects the corresponding type. Supply the backend's buffer-image granularity
or use 1 for a backend that supplies the necessary separation in its
individual resource requirements.

Register each existing slab with `zgm_add_block`. The returned one-based
index maps to the caller's native memory object. A slab is charged at its
full size and shares a budget with every type backed by its heap. Budgets
can change down to the current commitment. Size the block array within the
remaining native allocation count, accounting for memory objects managed
outside this pool. A slab can contain many allocations.
`zgm_remove_block` succeeds when the slab is entirely free. Release the
corresponding native object and clear its mapping before reusing the index.

`zgm_select_type` filters for compatible flags and budget for a proposed
new slab. On discrete devices GPU-only requests prefer pure device-local
memory to conserve the CPU-visible aperture. On UMA they prefer host-visible
device-local memory. Uploads favor device-local host-visible memory, including
ReBAR, with a host-visible fallback. Readback requires host-visible cached
memory. Types of equal preference favor higher budget headroom. Coherence
and any backend-specific flags can be enforced with the caller's type mask.
`zgm_allocate` tries blocks in preference order and can reuse a compatible slab
even when its heap is fully committed.

Use `ZGM_LINEAR` for buffers and linear images and `ZGM_NONLINEAR` for
optimal-tiled images. Alignment accepts any positive byte count. Opposite
layouts occupy different granularity pages, including across free gaps.
See the [Vulkan resource memory association rules](https://docs.vulkan.org/spec/latest/chapters/resources.html#resources-memory-aliasing).

Block allocation uses a two-level bitmap over size classes and up to four
entries in each of four candidate bins, then a bin sized for worst-case
padding. This keeps allocation within a block bounded independently of node
count. Bounded probes can miss a usable hole when earlier entries fail
alignment, granularity, metadata capacity or relocation placement constraints.
Each split uses at most two spare nodes. Free coalesces both neighbors
immediately in constant time. Cross-block allocation scans registered block
slots. A failed allocation leaves the output handle and allocator state intact.

## Resource lifetime and relocation

`zgm_free` is for resources with no outstanding GPU use. Otherwise submit the
last-use fence to `zgm_free_deferred`. Use one monotonic completion timeline
that covers all relevant queues and pass its observed value to
`zgm_advance_frame`. Already-completed retirements reclaim immediately.
A deferred handle resolves until its span is reclaimed. Deferred insertion
walks the ordered retirement queue, and advancement walks the ready prefix.

Opt in to relocation with `zgm_request.movable`. Keep native resources pinned
when the backend or application cannot recreate or rebind their references.
Pass a copy-byte budget, a node scan limit and output storage to
`zgm_plan_moves`. A persistent cursor lets a sequence of small calls cover
the pool. Each call charges the sizes of its reservations against its
budget. Share a decreasing budget across calls in the same frame if you
plan more than once. Each candidate may examine preceding block slots of
the same memory type and earlier holes in its original block. The heuristic
packs toward lower block IDs and offsets. The resulting improvement depends
on the remaining live, pinned and granularity-constrained spans.

Each returned command reserves its destination and pins its source.
`zgm_locate` continues to resolve the source. Create a destination
resource and schedule a backend-appropriate copy. After completion and
retirement of old resource references, switch native references and call
`zgm_finish_move` with `commit=true` to update the stable handle and reclaim
the source. With no pending GPU use of the destination, call it with
`commit=false` to cancel the reservation. Commands are one-shot. Allocation
handles and move commands belong to their originating pool initialization.

`zgm_measure` reports free bytes and the largest contiguous free span per
block or across the pool. Fragmentation is `(free - largest) / free`, or
zero if free bytes are zero. Reported free space includes alignment and
granularity gaps. `outstanding` includes allocations awaiting completion
or relocation and should reach zero at clean shutdown.
`zgm_verify_integrity` checks complete physical span coverage, coalescing,
alignment, opposite-layout placement, TLSF index membership, retirement
and reservation records, metadata accounting and heap commitments.

## Build and exercise

From this package directory, build with an ISO C23 toolchain.

```sh
cc -std=c23 -Wall -Wextra -Werror -Iinclude src/*.c tests/test_zgpumem.c -o test-zgpumem
./test-zgpumem
cc -std=c23 -O2 -Wall -Wextra -Werror -Iinclude src/*.c app/main.c -o zgpumem
./zgpumem
```

The benchmark simulates 10,000 allocation and free operations across a
256 MiB device slab and a 64 MiB upload slab, then compacts a fragmented
layout with a 16 MiB copy budget per simulated frame. It checks placement
and integrity and prints a deterministic FNV-1a digest. GPU copy time and
frame latency depend on the native backend and workload.
