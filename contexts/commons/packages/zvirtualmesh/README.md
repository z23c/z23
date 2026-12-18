# zvirtualmesh

`zvirtualmesh/zvirtualmesh.h` declares the fixed-size mesh and page APIs
and the paged APIs for larger assets.
All arrays, page payloads,
traversal scratch and output storage belong to the caller.

## Building a hierarchy

Supply one node per group, then call `zvm_paged_build` once. Group zero
is the root. Each group owns a consecutive range of clusters in input
order and references consecutive, later child groups. The group hierarchy
is a tree. At cluster level every peer in a replacement group shares
the same descendants, forming a DAG. A child has one parent **group**.
Preserve exterior edges across representations when generating geometry.

Cluster descriptors occupy 32 bytes. Group IDs use 24 bits with
`ZVM_NO_GROUP` reserved for the root's parent. Triangle counts use 16 bits
and page IDs use 32 bits. These are in-memory fields, not a wire format.
Cluster offsets and counts use `size_t`. The builder validates membership,
requires exact leaves and merges cluster and child spheres bottom up.
Only use successfully built, immutable arrays for selection.

## Drawing and streaming

1. Initialize a zeroed cache with slots and both budgets. Install all root
   pages with `root=true`. The loader supplies verified sizes and the first
   64 bits of each SHA3-256 digest. The cache tracks these tags and rejects
   conflicting reinstalls. It does not hash or authenticate payload bytes.
2. Supply a stack entry per level, visible indices for the largest
   intermediate cut (cluster count is sufficient), and a bounded request
   array. Call `zvm_paged_select` with up to six inward planes and optionally
   an occlusion callback that returns true for fully hidden spheres.
3. Draw the returned indices in depth-first group order. Process requests
   from the front between frames. Each missing page keeps its highest
   parent pixel error divided by nearest group distance, with smaller page
   IDs winning ties. A full queue retains the best requests. Installations
   evict the oldest unpinned non-root pages until both budgets fit. Failed
   admission evicts nothing. Each successful pin needs one unpin.

All peers use the same conservative error (maximum over peers and children)
and nearest distance to their shared sphere. Pixel error is error times
view scale divided by that distance. Exact groups have zero pixel error.
Positive error inside the sphere gives infinity. The desired cut accepts
a group at or below threshold only when its parent exceeds threshold,
with a virtual infinite parent for the root. A missing visible peer forces
rollback of its sibling cut to the nearest complete resident ancestor.
Culled peers need no pages. Failed selection clears both output counts.
Traversal is iterative and uses no heap. Lookup and queue insertion are
linear in their respective caller budgets.

## Qualification

From the package directory run

```sh
cc -std=c23 -O2 -Wall -Wextra -Werror -pedantic -Iinclude src/*.c tests/test_zvirtualmesh.c -lm -o test_mesh
./test_mesh
cc -std=c23 -O2 -Wall -Wextra -Werror -pedantic -Iinclude src/*.c app/main.c -lm -o mesh_demo
./mesh_demo
```

The demo streams a five-level, 16,384-cluster scene with 256 logical
pages and 32 slots of 4,096 bytes each. It checks coverage during warmup
and reports mean selection CPU time over 1,000 frames per view, excluding
page installation and drawing. The fixture uses synthetic content tags.
Tests also cover 65,537 clusters in one group, deterministic replay,
bounded requests, culling, rollback, pinning and multi-page eviction.
