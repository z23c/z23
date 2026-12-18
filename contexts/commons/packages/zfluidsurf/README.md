# zfluidsurf

Fit a smooth surface to equal-mass liquid particles. All arrays belong to
the caller. Include `zfluidsurf/zfluidsurf.h` and link both source files
with the math library. The example samples a vertical line through a sheet.

## Fitting

`zfs_fit` takes positions, count, support radius h, smoothing fraction
lambda, axis ratio limit kr, destination and capacity. Each center moves
a fraction lambda toward the neighborhood mean. The weight at distance d
is max(0, 1 − (d / (2h))³), including the particle itself.

The Yu–Turk construction uses the weighted second moment about that mean.
`raw` retains this matrix, including zero variance perpendicular to a plane.
Cyclic Jacobi rotations diagonalize it. The eigenvalues of `covariance`
have a lower bound of the largest eigenvalue divided by kr and a numerical
floor of h² times machine epsilon. For these regularized values v, the
support radii are h times v divided by their geometric mean. The symmetric
matrix G applies the reciprocal radii in the principal frame. An isolated
particle has G = I/h.

## Sampling

Pass the fitted kernels unchanged to `zfs_eval` or `zfs_raster`. Each
contributes a cubic spline of unit integral at q = |G (x − center)|,
with knots at 0, 0.5 and 1. The sample contains density, its analytical
gradient and the outward unit normal (zero at stationary points).
Point evaluation leaves distance zero.

The grid starts at origin, uses uniform spacing and stores x fastest,
then y, then z. All nodes receive field values. Linear interpolation
along grid edges locates level crossings. Distance is Euclidean to the
nearest such point, negative above the density level and limited in
magnitude to band. Only nodes within the band need distance updates.
This approximates continuous surface distance. Refine the grid to resolve
thin features, since a surface between nodes can escape detection.

Coordinates have magnitude at most 1e20. Use h and step in [1e-20, 1e20],
lambda in [0, 1], kr in [1, 1e6], a positive finite level and band in
(0, 1e20]. Choose spacing resolvable at the origin. Capacities count
elements. Arrays must be disjoint. Empty particle arrays may be null.
Invalid arguments return false. Fitting takes quadratic time and each
field query scans all particles.

## Sheet comparison

An ellipsoid has exact support volume 4π / (3 det G) = 4πh³ / 3.
At a fixed relative radius q its enclosed volume scales by q³.
This equality applies to individual kernels. Overlapping supports do
not give the enclosed volume of a combined surface by addition.

The test compares kr = 1 and 4 on a 15 by 15 sheet with half-unit spacing,
h = 1 and lambda = 0.5. Bisection finds the upper level 0.8 surface at
81 locations across one interior cell. Peak-to-peak height variation
falls from 0.00271233 to 0.000117742 at equal support volume.
