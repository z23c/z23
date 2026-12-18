# zvoxelsdf

A sparse signed distance volume for surface tracing and diffuse lighting.
The demo combines a sphere and a box, then reports brick use, hit distance,
direct light and ambient visibility.

## Building a volume

Pass a grid, a page table with at least nx × ny × nz entries and a pool
of 8 × 8 × 8 double samples per brick to zv_build through zv_spec. Keep the
three storage regions separate. A failed build may leave partial contents.
Use a grid only after a successful build.

Coordinates are in voxels, from zero through 8n − 1 on each axis.
The field must be finite and deterministic with a positive Lipschitz
bound L. Use 1 for the supplied primitives. Keep the callback and its
read-only context valid and unchanged throughout the grid lifetime.

At a brick center, a magnitude above 8L certifies one sign through the
far interpolation faces. The page then stores zero for exterior or
UINT32_MAX for interior. Other entries are one-based pool indices.
Trilinear interpolation obtains missing corner values from the callback.
Curved surfaces have interpolation error between lattice nodes. Choose
voxel spacing to suit the curvature. Normals use centered differences
with a positive spacing h.

The three set operations use exact min and max at k = 0. Positive k
selects a quadratic blend with continuous first derivatives across the
transition at an absolute distance difference of k.

## Lighting queries

Ray directions are normalized internally. Start and end are nonnegative
distances clipped to the volume. The marcher seeks the first zero crossing,
accepting any sampled distance at or below epsilon as convergence.
It can skip certified exterior pages. Elsewhere it divides the distance
by √3 L to account for all three interpolation slopes. A miss returns
positive infinity. Invalid inputs, stalled progress and exhausted budgets
return NaN. Use 1 to 1000000 steps and a small positive epsilon.

Start shadow rays slightly above the surface. Larger positive sharpness
narrows the penumbra. Shadow and ambient visibility range from zero for
blocked to one for open. Ambient visibility uses 1 to 4096 cosine-weighted
hemisphere taps at four radial depths. Samples outside the volume,
including normal and ambient probes, yield NaN.
