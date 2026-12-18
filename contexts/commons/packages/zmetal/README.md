# zmetal

A portable ISO C23 planner for Metal-3 unified memory, tile-based deferred
rendering (TBDR), and untracked resources. All library storage belongs to the
caller. The package uses no SDK headers, device runtime, or allocator.

Use `include/zmetal/zmetal.h` to plan storage and synchronization, encode
portable submission records, and cache precompiled pipeline binaries. A device
backend supplies capabilities, opaque resource tokens, and precompiled binaries.
It translates the records to its shader argument layout and command encoders,
creates heap resources, submits synchronization operations, and owns the
lifetime of the corresponding device objects.

## Planning and encoding

- A CPU/GPU streaming resource uses shared storage on a unified-memory device.
  On a discrete device the plan requests private storage and a staged blit.
  A GPU-only transient attachment can use memoryless storage within the tile
  budget.
- A render pass takes same-sample-count attachments in promotion priority order.
  Mark an attachment transient when dropping its pre-pass and post-pass
  multisample contents is valid. Clear actions survive promotion. A multisample
  resolve keeps its single-sample destination write, and a spill keeps the
  supplied private actions. The promotion budget charges a full tile per
  memoryless attachment. Traffic counts each modeled full-surface load, store,
  and resolve write at its declared byte size. Reported savings exclude
  compression, partial coverage, and hardware counters.
- The Tier 2 argument buffer table stores flat descriptors with a resource
  kind, token, and generation. Initialize a residency slot for each resource ID
  in the supported range. Unregistering keeps the generation as a tombstone.
  Register a larger generation to reuse that ID. Validate the descriptor table
  before submission and keep its referenced resources resident until execution
  completes. Synchronize table and registry updates through the caller.
- Each indirect command buffer record has a 48-byte stride. Its first two
  little-endian words hold the opcode and inheritance flags. A draw payload
  holds four 32-bit words in vertex count, instance count, first vertex, and
  first instance order. Indexed draws hold five words in index count, instance
  count, first index, signed base vertex, and first instance order. A mesh
  payload holds group, object thread, and mesh thread triples. Unused bytes are
  zero. The optional fixed-point depth bias is stream state. Compaction consumes
  sorted, disjoint live ranges and retains their command order.
- The heap planner derives inclusive lifetimes from pass accesses and packs
  aligned allocations by first fit in input resource order. The baseline is
  the sequential, aligned layout of the same resources. Peak bytes measure
  the resulting heap extent. Reduction is reported in basis points rounded
  down. For resources that alias, retire each old allocation before making
  its range available to the next owner. The submitted synchronization must
  order any reuse of those bytes.
- The synchronization solver reduces the dependency graph to the edges needed
  for conflicting reads and writes and for physical heap reuse. Each pass is
  one encoder scope. Issue the update at the producer and the wait before the
  consumer uses the resource. Same-queue edges use fences. Cross-queue edges
  use one event timeline per producer queue. Use a fresh timeline or advance
  its base each frame and issue its signals in producer pass order. Edges
  sharing a producer pass and value share one signal. The solver uses one
  caller-supplied scratch byte per pair of passes.
- The archive keys canonical pipeline inputs and the fast-math flag. Include
  shader content and all other pipeline inputs in the key bytes. It compares
  full keys after hashing and stores immutable binary copies. Use a new
  archive version when backend or binary compatibility changes. Resetting
  a version invalidates previously returned views and resets telemetry.
- The session digest uses FNV-1a-64 with version 1. It hashes the stream storage
  plan, pass totals and attachment fields, residency and descriptor counts,
  ICB header state and active record bytes, heap totals, and synchronization
  edges in that order. Scalar fields use eight-byte little-endian words. It
  omits pointers, capacity, and host struct padding.

Callers provide valid, aligned arrays of the stated lengths and keep view
metadata and backing storage intact between calls. Invalid inputs and capacity
failures leave outputs unchanged. The fence solver may use scratch on a
capacity failure. An archive miss increments telemetry and leaves the result
view untouched.

From the checkout root, run `z23-capsule check zmetal --root=.`. The demo and
test use the same frame. At 1920×1080 it plans 265,420,800 fewer DRAM bytes
per frame, a 66.66% reduction in planned heap bytes, two fence edges, and two
cross-queue event edges.
