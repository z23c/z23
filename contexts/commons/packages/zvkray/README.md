# zvkray

Volume III.2 provides an ISO C23 reference BLAS and TLAS builder for indexed
triangles, plus a shader binding table layout planner. The BVHs and traversal
run on the CPU. Applications supply the resulting geometry, instances and SBT
layout to their device API and query the device for its acceleration structure
storage and compaction sizes.

BLAS and TLAS use a 12-bin surface area heuristic along all three axes.
When subdivision is required and no spatial split is available, the builder
divides the current order in two. It also switches to equal counts at depth
32 to bound construction stack use. Node zero is the root and has depth zero.
Reported SAH is the sum of each node's surface area divided by the root's
surface area, multiplied by one for branches or by the primitive count for
leaves. A zero-area root uses a weight of one for each node.

The caller supplies and retains the input and output arrays listed in the
header. Construction scratch can be reused after each build. BLAS build bytes
sum the supplied node, order and scratch capacities. Compacted bytes sum the
used nodes and primitive order. The input geometry and BLAS descriptor are
separate. Refit updates bounds and SAH in place after a vertex edit. Rebuild
the TLAS after changing instance transforms, masks or a referenced BLAS.
After a failed refit, repair the geometry and refit successfully before use.

The reference queries apply instance masks, use slab tests for both tree
levels, and solve the ray/triangle equations with shared-edge tests in
sheared ray coordinates. Affine transforms preserve the ray parameter
without normalizing its direction. The two interval endpoints are inclusive.
Facing is determined in object space, with the optional per-instance
reversal and cull override. Opacity flags carry instance metadata for
device integration. Both CPU queries report geometric triangle hits.

The SBT planner implements the alignment rules for
`VK_KHR_ray_tracing_pipeline`. Pass a base-aligned buffer address,
the device's handle size, handle and base alignments, and maximum group
stride. The shader record's inline data follows its handle. Each region
starts at a base-aligned offset, and the ray generation region contains
one record with equal stride and size. Empty optional regions have zero
offset, stride and size. The layout digest serializes the four regions in
ray generation, miss, hit group and callable order, then the total size.
The demo and tests pin the digest of a layout spanning 512 bytes.

Run `./build/bin/z23-capsule check zvkray --root=.` from the checkout root.
