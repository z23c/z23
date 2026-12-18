# zvkmem

Volume III.2 provides an ISO C23 device-memory suballocator, memory-type
selector, transient frame-graph aliasing planner, and defragmentation move
planner. The caller owns the metadata, scratch arrays and device memory.
Offsets and sizes are in bytes. Serialize calls that share a block.

Initialize a block with a fixed array of nodes and a power-of-two buffer-image
granularity. A successful allocation returns a byte offset, size and generation
handle. Pass the handle to the same block initialization. A released handle
becomes invalid, and an exhausted slot issues no further handles.

Allocations of different kinds occupy different granularity pages. The allocator
splits ranges at the allocation boundaries and coalesces available neighbors on
release. TLSF uses 64 first-level rows and 16 subdivisions per row, with at most
16 probes per occupied size class. Alignment, granularity and metadata checks
can reject all probed candidates even when a range deeper in a class would fit.
Splitting can require two spare metadata nodes. Replacing an exhausted
slot can require one more. Statistics count
alignment gaps as available bytes. Fragmentation measures the fraction of
available bytes outside the largest available range, or zero when full.

Device-only and transient allocations require device-local memory. Upload and
readback require host-visible memory. Upload prefers device locality and
coherence, readback prefers caching and coherence, and transient attachments
prefer lazy allocation. The selector ranks preference matches before remaining
heap budget and uses the lowest type index for ties.

Provide one workspace entry and one placement slot per resource. Resource IDs
are unique and pass intervals include both endpoints. Placements follow input
order. The aliasing planner starts with a decreasing-size first-fit layout and
proves the minimum by searching placement orders. Each order determines the
earliest valid offset after concurrently live predecessors. An optimum can be
ordered by byte offset, so the search covers every potential optimum. Peak live
bytes give a lower bound. Search time can grow exponentially. When a disjoint
initial layout would overflow, the planner uses up to one stack frame per resource to find a
representable layout before writing workspace. Padding may produce negative
savings. Empty plans have zero size and savings.

The defragmentation planner preserves allocation order. A copy's source and
destination are disjoint. Apply copies in plan order because a later move can
reuse a region vacated by an earlier one. Allocations with insufficient space
for a disjoint copy stay in place. Planning leaves the block intact. Coordinate
copies, bindings and replacement allocation state with device synchronization.

The digest hashes little-endian integer fields with FNV-1a. It covers physical
ranges, slot generations and availability order. An optional aliasing plan adds
its heap size and placements in input order.
