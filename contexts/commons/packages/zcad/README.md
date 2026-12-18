# zcad

A caller-owned C23 sketch and solid builder. Coordinates use right-handed SI
meters and angles use radians. Link with the C math library. No heap or global
library state is required. Reserve a mesh in static storage on small stacks.

Zero-initialize tables and sketches. Parameter names are nonempty C strings of
at most 23 bytes. Addition starts revision 1. Each successful set advances it,
including equal values. Bounds are inclusive. Invalid edits leave state intact.

Use zero-based point indices. The solver uses damped Gauss–Newton on free
coordinates with distance in meters and normalized angular residuals. It
accepts a peak below 1e-12 within 100 steps. Start near the desired solution,
with noncollapsed angle segments. A local minimum, invalid input or conflicting
constraints returns a zero result and leaves the sketch unchanged.

Extrusion accepts 3–128 simple CCW vertices without collinear neighbors.
Revolution accepts 2–128 positive-radius samples ordered by increasing Z,
with flat end caps. A full turn uses at least three segments. The triangle
counts are 4n−4 for extrusion and 2n times the segment count for
revolution. The mesh holds 4096 triangles. Polygonal revolution volumes
use the regular polygon area factor instead of π. The planar mate aligns
the positive normals and the axis intersections, choosing roll deterministically.

Use separate input and output objects. Failed builders clear the full output.
Geometry components are limited to magnitude 1e9. Use heights, radii, axial
steps and axis lengths of at least 1e-12 and polygon turns with absolute
double area above 1e-18. Predicates use floating point, so avoid nearly
degenerate profiles. The demo hashes rounded billionths of solved positions,
triangle vertices and transform components as little-endian 64-bit words.

```sh
cc -std=c23 -Iinclude src/zcad.c tests/test_zcad.c -lm -o test_zcad
./test_zcad
cc -std=c23 -Iinclude src/zcad.c app/main.c -lm -o demo
./demo
```
