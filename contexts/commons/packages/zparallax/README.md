# zparallax

A double precision heightfield sampler for relief shading. The caller supplies
all storage. Include `zparallax/zparallax.h` and link the math library.

## Coordinates and tracing

A map stores rows of doubles in [0,1], with at least two samples on each axis.
The count and output capacities are in elements. UV corners address the first
and last sample centers. Height 1 is the top. Tracing checks the bilinear
footprints it visits. Normal generation checks the entire map before writing.
Output ranges must be disjoint from the input samples.

Pass a tangent-space view pointing toward the eye with positive z.
`zp_parallax` subtracts `t * scale * view.xy / view.z` from the starting UV.
The denominator has a floor of 1e-12 times the largest absolute component.
The first sampled crossing brackets the hit. Choose 1 to 65536 layers and
0 to 64 refinement steps. Secant interpolation solves planar ramps in one
step. Set binary for bisection. Narrow features between layers can be skipped.

For convex curvature k, local depth is `t - k * squared_uv_distance`.
The search stops at the curved layer bottom, tangent point or texture edge,
whichever comes first. A ray without a crossing returns ZP_MISS. Invalid
inputs return ZP_INVALID. Only ZP_HIT writes the UV and local depth.

## Shading

`zp_shadow` marches from the hit toward a positive-z light in the local
tangent plane. Use the trace scale and 1 to 65536 steps. Zero softness
gives hard occlusion. Positive softness sets the width of the penumbra
per unit of depth traveled. The strongest blocker determines visibility.
Scale, curvature and softness accept values from zero through 1e12.

`zp_basis` takes screen derivatives of position and UV, or two triangle
edges and their corresponding UV differences, plus a shading normal.
It projects the positive-u direction onto the tangent plane and orients
the bitangent toward positive v. The sign records frame handedness.

`zp_normals` writes signed unit vectors in row order. Both filters use
one-sided slopes at boundaries. Sobel smoothing repeats boundary samples.
Pass a vector and the frame to `zp_perturb` to obtain a unit shading normal
in the original position space. The shading functions return false on error.
