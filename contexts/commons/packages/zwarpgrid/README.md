# zwarpgrid

Deform a triangle mesh in two or three dimensions, then use the resulting
points as landmarks for a continuous thin-plate spline. See `app/main.c`
for a square with three handles and a sample at its center.

Use one caller-owned `zw_mesh` per mesh and one `zw_spline` per fit.
Keep these large objects in long-lived storage. Treat their fields as
read-only after initialization. Use finite coordinates and set z to zero
in two dimensions. Keep input arrays separate from the workspace and
supply a distinct result point to `zw_warp`. Functions return false on
invalid input or numerical failure. Use only successfully initialized objects.

## Mesh

Call `zw_init` with up to 512 points, 1024 nondegenerate triangles and
distinct zero-based handles. Pin at least one vertex per component.
Reinitialize with new targets for a new pose. Two distinct handles in
the plane or three noncollinear handles in space determine a rigid pose.

The initial pose fits the handle centroids and a proper rotation. Each
`zw_step` solves the pinned Laplacian by conjugate gradients and updates
local rotations by Jacobi SVD. The weakest singular direction completes
a right-handed frame. Uniform edges have unit weight. Cotangent edges
sum half the opposite cotangents before clamping negative sums to zero
to keep distortion nonnegative on obtuse meshes.

Read `position` and `energy` after each step. Energy sums the two directed
squared edge residuals per edge with half its weight. A finite step that
would increase energy retains the previous pose and returns true. Stop
when improvement falls below the desired tolerance or the frame budget ends.

## Spline

Call `zw_fit` with up to 64 distinct source landmarks spanning the ambient
space and their targets. The pivoted system includes a constant and all
linear terms. The radial kernel is r² log r in the plane and r in space,
with value zero at the origin. Zero regularization interpolates landmarks.
Positive regularization smooths the fit. The distance kernel uses a negative
diagonal shift because its quadratic form on affine-null weights is negative.
The reported bending energy uses the corresponding positive sign convention.
Evaluate any number of points with `zw_warp`. Ill-conditioned systems may
fail the pivot tolerance.

Build from this directory with
`cc -std=c23 -O1 -Wall -Wextra -Werror -pedantic -Iinclude src/*.c app/main.c -lm`.
Substitute `tests/test_zwarpgrid.c` for the demo to run the analytical checks.
