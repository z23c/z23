# zheightmap

Sample terrain on a unit grid with height along +y. All angles are radians.
See app/main.c for a complete example. Compile src/*.c with -Iinclude and
link with -lm.

## Storage and coordinates

Supply width × depth doubles in row order, x varying fastest. Each dimension
must be at least two. Use zh_capacity(width, depth) for the number of doubles
in the maximum pyramid. Zero indicates an invalid size. Pass separate arrays
to zh_build and keep both unchanged while querying the resulting grid.
Rebuild after editing samples. Output objects must be disjoint from the grid
and its arrays. Keep sample magnitudes, ray components and ray limits at or
below 1e60. All inputs must be finite.

## Differential geometry

ZH_CATMULL uses centered tangents with one-sided quadratic ends and a
linear fallback for two samples. ZH_CUBIC uses derivatives of four-point
interpolants at shared knots to reproduce cubics along axes with at least
four samples. Both modes have continuous first derivatives. zh_eval clamps
coordinates to the grid and returns the derivatives on the inside. At a
knot it uses the cell on the positive side where available.

The normal points up. Mean curvature uses this orientation. Profile and
planform curvatures use the negative directional second derivative along
the gradient and across it, divided by (1 + slope²)^(3/2) and slope
respectively, where slope here is gradient magnitude. Both are zero at a
stationary point. The returned slope angle is the arctangent of that
magnitude. zh_ground clamps all three coordinates to the surface and tests
the angle against an inclusive limit between zero and a right angle.

## Visibility

zh_horizon writes one elevation per sample for an azimuth measured from +x
toward +z. It maximizes rise over distance on each polynomial segment,
including the initial tangent. An outward ray with no terrain has elevation
−π/2. zh_shadow uses strict comparison. For one site, gather the angles
from uniformly spaced azimuths and call zh_sky_view for the cosine-weighted
visible fraction of the upper hemisphere. Its complement gives occlusion.

zh_ray returns the first surface contact along origin + t direction for
0 ≤ t ≤ limit inside the grid. Direction need not have unit length. The
pyramid starts with one outward-rounded upper bound per cell, including
positive polynomial terms to cover overshoot. Each successive level stores
exact maxima over up to four children with dimensions rounded up by half.
Traversal tests the root and individual cell bounds. A grid DDA visits
crossed cells in order. The restricted bicubic has degree at most six.
Derivative roots split it into monotone intervals for crossing and tangency
tests. No ray step size is required. Floating-point resolution limits the
distinction between a grazing contact and a near miss, especially at large
coordinate offsets.
