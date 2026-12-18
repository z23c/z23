# zsimplify

Standalone ISO C23 mesh reduction for small, consistently oriented manifold
triangle clusters. All arrays belong to the caller. No heap or global state.
HASH_PQ_ONLY. The digest is a noncryptographic regression checksum.

```sh
cc -std=c23 -O2 -Wall -Wextra -Werror -pedantic -Iinclude src/*.c tests/test_zsimplify.c -lm -o test
./test
cc -std=c23 -O2 -Wall -Wextra -Werror -pedantic -Iinclude src/*.c app/main.c -lm -o demo
./demo
```

## Contract

Pass nonempty, distinct typed arrays, a positive target and finite nonnegative
boundary weight. Counts are in elements. Supply at least one work record per
vertex and optionally one lock byte per vertex. Use finite binary32 positions,
valid distinct indices and nonzero faces. Input must have manifold vertex fans
and no duplicate faces or self-intersections. Edge incidence and orientation
are checked. Failure leaves geometry and result unchanged, scratch unspecified.

On success use the updated triangle count and original vertex indexing.
Unreferenced slots remain in the array. The digest covers both counts, all
position bits including unused slots, and live indices in little-endian order.
Deterministic ties follow input traversal order. The reference implementation
rescans the mesh for each candidate and uses linear scratch.

Each unit plane contributes a symmetric outer product. Boundary edges add
weighted perpendicular planes. The solver compares a conditioned stationary
point with both endpoints and their midpoint. Each contraction must satisfy
the link condition and preserve positive normal agreement on surviving faces.
Open borders and nonzero mask entries keep their exact positions and IDs.
A locked endpoint can absorb a free one. Supply matching edges and positions
on both sides of each seam. Existing mismatches cannot be repaired here.

A successful reduction may stop above target when no admissible edge remains.
Check reached. Each interior contraction removes two triangles. A disk with
B boundary edges and I interior vertices has B + 2I - 2 faces by Euler's
formula. The 8 by 8 fixture has B = 32, so its minimum is 30. The test asks
for 29 and checks the constrained stop, border edges, area and zero error.

## Error and culling

peak_qem is the maximum accepted squared quadric cost evaluated in double
from compact float coefficients. It is sensitive to plane count and rounding.
distance_bound separately bounds symmetric surface distance. In one step,
the affine image of each triangle moves by at most the larger endpoint
displacement. Removed faces map to edges of surviving faces. Summing these
outward-rounded bounds is conservative, often loose. Consistently wound
coordinate-plane meshes that remain in that plane have zero surface distance
by unchanged boundary winding. General meshes do not get an exact Hausdorff
measurement. Use well-scaled coordinates and ordinary floating-point semantics.

Leaf spheres use a two-sweep diameter seed, incremental expansion and a final
outward refit. This is an enclosing approximation, without a minimum-radius
guarantee. Parent spheres strictly enclose all child spheres. Include a leaf
for the reduced geometry too if new positions extend outside those spheres.
Parent error adds the larger of distance_bound and the square root of peak_qem
to the maximum child error, rounding outward. Build bottom up. A renderer
must still select a complete cut, coordinating shared descendants and keeping
a parent visible until all required replacements are ready.
