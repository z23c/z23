# zsubdiv

Double precision polygon and triangle refinement in ISO C23. Build the demo
from this directory with the system math library.

```sh
cc -std=c23 -O1 -Wall -Wextra -Werror -pedantic -Iinclude src/*.c app/main.c -lm
./a.out
```

## Mesh layout

Use distinct caller-owned objects for input, output and scratch. Large
objects can use static storage as in the demo. Initialize the mesh to zero.
Set `vertices`, `faces`, `corners` and fill `point`. Face f occupies the
half-open interval from `offset[f]` to `offset[f+1]` in `index`. Offsets
start at zero and end at `corners`. Indices start at zero. Wind faces
consistently. Each corner stores the sharpness of its outgoing edge in
`sharp`. Give both sides the same nonnegative value.

* `zs_validate` counts unique edges and boundary edges and computes V−E+F.
  Each vertex must have one connected disk or half-disk fan. Closed fans
  need at least three spokes. Geometric intersections are outside this check.
* `zs_refine` emits one level. Old vertex numbers persist. Edge points
  follow in order of first encounter, then face points for `ZS_CATMARK`.
  Use `ZS_LOOP` for cosine beta or `ZS_WARREN` for the simplified beta.
  Both require triangles. Catmull–Clark accepts arbitrary face degrees.
* `zs_limit` samples a vertex of the supplied cage. The position uses the
  stationary subdivision mask. For smooth vertices, the first Fourier mode
  gives the tangent directions. Open fans use a boundary tangent and a
  transverse sine mode. When `regular_frame` is true, `u` and `v` are unit
  tangents and `normal` follows face winding. Permanent interior creases
  and degenerate frames return position only. Samples are vertex based,
  with no continuous face parameter input.

Boundaries follow a cubic spline. Positive infinity keeps an edge sharp.
Finite sharpness blends the edge mask toward the midpoint and falls by
one per level to zero. Vertex transitions use the mean sharpness of
expiring spokes. Two sharp spokes give a crease and three or more pin
a corner. A single permanent spoke uses a separate stationary position
mask. Finite transitions advance only the local ring before evaluation.

All operations return false on invalid input or insufficient capacity.
The limits are 4096 vertices, 4096 faces, 12288 corners and 1024 spokes
per vertex. Coordinate magnitude is bounded by `DBL_MAX / 65536`.
Limit sampling supports up to 64 finite transition levels.

## Checks

The tests compare the symmetry generators and centroid through level four
within floating point roundoff. For the centered unit cube, the exact
limit of the positive corner is (1/4, 1/4, 1/4). At level three the
maximum coordinate error is 1/1296, below 0.001. The Euclidean distance
is √3/1296. The digest covers quantized coordinates in mesh order.
