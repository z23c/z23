# zraymarch

Compose signed distances in a C23 callback and trace the resulting surface.
All state lives in caller storage. Include `zraymarch/zraymarch.h` and link
`src/zraymarch.c` with the math library. The demo shades a smooth union.

## Geometry

Initialize unused members to zero and set scale to 1 for native dimensions.
The local Y axis runs along capsules and capped cylinders, through the hole
of a torus, and outward from the plane at Y = 0.

| Kind | Local dimensions |
| --- | --- |
| Sphere | radius |
| Rounded box | positive core half extents plus a rounding radius |
| Capsule | segment half length in extent.y and cap radius |
| Ring torus | major radius in extent.x at least as large as the tube radius |
| Cylinder | positive half height in extent.y and radius |
| Plane | signed local Y coordinate |

Shapes scale uniformly, rotate about X, Y and Z in order in radians, then
translate by center. The inverse mapping rescales the local distance into
world units to preserve the unit Lipschitz bound.

`zr_csg(a,b,op,curve,width)` returns a distance and the first material's
weight h. Mix as h A + (1 − h) B. Subtraction cuts B from A. Positive
width gives a continuously differentiable polynomial or exponential blend.
Zero selects the hard operation and splits ties equally.

For fixed `width` and 1-Lipschitz inputs, the result f is globally
1-Lipschitz. Wherever the inputs are differentiable and `width > 0`,
`grad f = h grad a + (1-h) grad b` with `0 <= h <= 1` (use −b in place
of b for subtraction). This convex combination has norm at most 1.
The global bound also holds at seams because min, max and their smooth
blends are monotone in both operands and shift by the same amount when
both operands shift equally. Thus for every point q with f(q) = 0,
`|f(p)| <= |p-q|`. This conservative lower bound lets `zr_trace` advance
without tunneling past the blended field’s own zero set.

Smooth intersection and subtraction shrink the solid inward relative to
the hard boundary `max(a,b) = 0` or `max(a,-b) = 0`, respectively. The
smooth maximum exceeds the hard maximum by at most `width/4` (`ZR_POLY`) or
`width * ln(2)` (`ZR_EXP`), with equality at a tie. These are field offsets,
not bounds on travel along a ray. The result can overestimate distance
to the hard surface. For example, on x = y the polynomial intersection
of x <= 0 and y <= 0 vanishes at x = y = −width/4 instead of the origin.

## Sampling

Supply a conservative unit Lipschitz field, positive outside. Rays use
normalized directions and a closed interval of nonnegative world distances.
Use omega 1 for standard steps or between 1 and 2 for acceleration. If
successive empty spheres fail to overlap, tracing retries the safe endpoint
and continues with standard steps. Each field evaluation consumes one
sample. A start inside the surface counts as a hit. Epsilon measures field
residual, so grazing rays can have larger distance error. Check the status
before using the result. ZR_LIMIT indicates exhaustion or stalled progress.

Choose a normal offset small relative to feature size and large enough
to change the coordinates. Normals may be ambiguous at sharp seams.
Start shadow rays beyond the surface tolerance. Higher sharpness narrows
the penumbra. Ambient visibility averages the clamped ratio of field
distance to travel over evenly spaced normal taps. Both lighting functions
return values from zero to one.

Use finite inputs and field samples of magnitude at most 1e70. Scale and
ambient spacing must be at least 1e-70. Invalid queries return ZR_INVALID,
NaN or false. Shadow exhaustion and zero gradients also yield NaN.
Batch points and output must be disjoint, with capacity in doubles.
Keep the callback context separate from output. A failed sample can leave
the preceding batch results in place.
