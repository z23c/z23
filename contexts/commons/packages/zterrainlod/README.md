# zterrainlod

A caller-owned C23 heightfield, quadtree selector and collision sampler.
Build from this directory with a C23 compiler and the math library.

```sh
cc -std=c23 -O2 -Iinclude src/*.c app/main.c -lm -o demo
cc -std=c23 -O2 -Iinclude src/*.c tests/test_zterrainlod.c -lm -o qualify
./qualify
```

## Grid and view

Use a square row-major array indexed by z then x. The origin is (0,0),
y is up, and spacing is in metres from 1e-9 to 1e9. Supply exactly
(cells + 1) squared finite binary64 samples. The cell count is a power
of two from 2 through 2^20. Use local coordinates for each resident tile.
The caller owns tile residency, synchronization and all storage. Keep
inputs immutable during calls and outputs separate from inputs and each
other. Selection reads metadata only. Sampling checks touched cells.
The digest scans the whole grid and returns zero for invalid input.
It folds binary64 bits in row order including signed zero and provides a
reproducibility check only. It has no cryptographic role.

A patch contains patch_cells squared cells. Choose an even power of two
such that patch_cells times 2^max_lod equals cells. LOD 0 uses unit
sample stride. Allocate up to (cells / patch_cells) squared patches.
Selection culls by far_distance using the nearest horizontal point in
each tile and clearance, a lower bound on vertical distance to terrain
(use zero if unknown). Apply any directional frustum culling afterwards.

Supply error_per_step in metres so error_per_step times 2^k bounds
the geometric deviation at each coarse level k. The caller must derive
this bound from the terrain. The pixel error is world error times focal
length in pixels divided by distance. A tile splits below radius R(k),
the larger of the pixel threshold distance and four tile widths.
R(k+1) = 2 R(k). If a level k tile splits, every edge point lies within
R(k) plus its diagonal, strictly below 1.5 R(k). Thus any adjacent
level k+1 tile must also split. This enforces 2:1 without a repair pass.

## Rendering

Patch x and z are sample indices. For local (i,j), add (i,j) times
2^lod, then multiply by spacing. Use ztl_vertex for y. Split each quad
from its minimum x,z corner to maximum x,z. Pass each triangle vertex
through ztl_index with the patch stitch mask and drop repeated indices.
This removes odd boundary vertices facing a coarser neighbor. A return
of SIZE_MAX flags invalid indices. Scalar evaluators return NaN for
invalid arguments.

The smoothstep band for level k runs from 0.75 R(k+1) to 0.875 R(k+1).
The final eighth leaves at least one fine cell fully morphed before
edge indices change, preserving the incident triangle strip.
At the split distance all child vertices lie on the parent triangles.
Odd coordinates use horizontal, vertical or diagonal midpoints. On a
mixed boundary fine vertices reach the parent height while the coarse
vertices remain unmorphed by the diagonal bound above. Equal levels
use identical world coordinates for their distance calculation.

## Collision

Collision uses the full-resolution diagonal surface, independent of view.
ztl_bilinear is a separate interpolation option. ztl_sample returns the
upward triangle normal, choosing the x >= z half on a local diagonal.
ztl_ray returns the earliest contact on origin + t times direction for
0 <= t <= limit, including coplanar starts. At a crease either incident
face can supply the ray normal. Direction need not be normalized.
The walk clips to the grid and splits each visited interval at its
diagonal. Vertical separation is affine on each resulting interval.

For collision keep absolute heights, ray components and limit at most
1e100 and horizontal origins within 1e9 grid steps of zero. These bounds
reserve arithmetic headroom. Use local metre-scale coordinates and
ordinary direction magnitudes for accurate binary64 hit reconstruction.
Invalid queries leave the hit or surface untouched.
