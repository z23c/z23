# zshadowmap

Double precision shadow calculations in C23. Link the source with the standard
math library. All storage belongs to the caller or is local to a call. Functions
return false on invalid arguments and leave outputs unchanged. Keep input and
output regions disjoint. Use finite coordinates and positive linear depths.

## Cascades

Call `zsm_splits` with 1 to 256 cascades and space for one more edge than
cascades. Lambda runs from uniform (0) to geometric (1). Feed adjacent edges
to `zsm_fit` as axial distances for a symmetric perspective camera. Supply
the tangent of half the vertical field angle and the width to height ratio.
The square map needs at least two pixels per side.

The minimum sphere center lies on the camera axis. For corner radius k times
depth, its distance is min(far, (near + far)(1 + k²)/2). The square reserves
half a texel per side plus roundoff before rounding its center on a world
anchored grid. Keep the light direction and up reference fixed. Rotation
preserves scale. Crossing a rounding boundary moves the projection in whole
texels. Very large coordinates may require a local origin.

Dot world positions with the returned axes and normalize using the returned
bounds. The light axis points along the rays. Extend depth for upstream
casters if needed. Overlap adjacent slices and use `zsm_blend` on camera
depth across that overlap to weight the second visibility.

## Filtering

Use `zsm_offset` with the surface normal and direction toward the light.
Add the returned vector before projection and pass the depth term as bias.
The scales multiply sine and tangent of incidence respectively. Both share
a displacement limit. Tune it to surface separation and texel size.

Pass a row-major map to `zsm_pcss` with coordinates and search radius in
texels, rotation in radians and 1 to 4096 taps per pass. Only sampled
depths are validated. Borders clamp. For a spot light use its physical
diameter and the world length of a texel at receiver depth. For directional
light use twice the tangent of its angular half width and the fitted texel
size. Penumbra is a full world width. Choose a search radius covering the
largest expected filter radius. With no blockers the result is fully lit
with zero blocker depth and width.
