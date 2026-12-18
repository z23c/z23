# zclusterpage

A caller-owned C23 geometry page codec and residency cache. Pages contain
meshlet-local positions, normals, triangle indices, bounding spheres and LOD
errors. The intended pipeline cooks pages offline and streams them into
byte-budgeted device allocations at runtime.

## Page format

A page occupies at most 65,536 bytes. The little-endian schema header is
followed by a 32-bit cluster count, cluster records and a trailing 64-bit
FNV-1a checksum covering all preceding bytes. Match the checksum to the page
catalog on admission. The checksum detects corruption and is unkeyed.

A cluster record has a 56-byte header with binary32 AABB endpoints, sphere
center and radius, child and parent error, a 32-bit page identifier, vertex and
triangle counts, position bit width and a reserved zero byte. Each vertex
uses a 7- or 8-byte word. From the low bit, it stores x, y, z at the selected
width, two 8-bit octahedral normal coordinates and zero padding. An axis
with zero extent uses code zero. Each triangle stores three local index bytes
in its original order.

The encoder tries widths from 11 through 16 and checks the actual binary32
reconstruction against the caller's Euclidean error limit. Multi-axis
error comparisons allow for norm rounding. The encoder reports an out-of-range
error if no width qualifies. Use round-to-nearest arithmetic with binary32
floats. Normals can have any finite, nonzero length and decode to unit length
within float rounding. The output sphere covers both original and decoded
vertices. The compression ratio includes all headers and the checksum.
Its baseline is 24 bytes per vertex and 12 per triangle.

## Streaming lifecycle

Keep the catalog in parent-before-child order. List any additional parents in
increasing catalog-index order. Pass immutable catalog and edge arrays,
writable slots and a byte budget to the cache. Each catalog entry records
encoded size, expected checksum and the size of its VRAM allocation.
Request the roots and render a mesh once its root upload completes. Roots
remain protected for the cache lifetime. A shared cache reserves room for
all its roots and begins non-root reads once those roots are resident.

Queue requests with projected screen-space error in pixels. Each dispatch
selects the eligible request with the highest error per VRAM byte. After I/O,
admit the page using scratch space for one eviction ID per catalog entry.
Admission verifies the page and reserves VRAM bytes before an upload starts.
It evicts only unpinned leaves, lowest screen error first, then least recently
used. After each planned removal, its parents can become eviction candidates.
A failed plan leaves page states and telemetry intact.

The device owner serializes cache operations, synchronizes and retires the
listed victims in order, and reports upload completion after the device fence.
Uploading children protect their parents while their bytes are reserved.
Explicit eviction likewise requires synchronizing and retiring the allocation
before reuse. The owner stops drawing or allocating against retired page IDs.
A dispatched read can be canceled after the caller retires its I/O.

Each request counts as a hit if the page is resident and a miss otherwise.
Resident bytes count completed uploads. Uploading bytes account for reserved
allocations, and the two counters together stay within budget. The cache's
compression ratio uses the aggregate raw and encoded bytes of resident pages.

## Reproduction

From the checkout root, run:

```sh
./build/bin/z23-capsule check zclusterpage --root=.
```

The example and test exercise seven pages arranged in three detail levels,
including a leaf with two parents. Each page contains two 64-vertex,
98-triangle clusters. The test records a digest of the complete encoded pages.
