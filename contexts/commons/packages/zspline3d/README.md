# zspline3d

A double precision C23 curve library. The caller owns the controls, optional
weights and breakpoints, and the arc table. Keep those arrays alive and
unchanged while using the table. Compile the demo from this directory with

```sh
cc -std=c23 -O1 -Wall -Wextra -Werror -pedantic -Iinclude src/*.c app/main.c -lm -o demo
```

Use `tests/test_zspline3d.c` in place of the demo for the numerical checks.

## Curves and parameters

Initialize a `zs_curve` with finite points and distinct neighbors. Omit a
repeated closing point. `zs_spans` validates the inputs and gives the upper
parameter bound. Each span occupies one unit of u. At internal joins
`zs_eval` uses the right span. The open endpoint uses the left span.
Closed curves wrap positive and negative parameters.

* `ZS_CENTRIPETAL` interpolates two or more points with the Barry–Goldman
  recurrence and square roots of chord lengths. Open ends use reflected
  neighbors. A loop needs three points. Leave weights and breaks null.
  Centripetal spacing prevents interior cusps and self-crossings within
  each nondegenerate segment. Separate segments may cross.
* `ZS_UNIFORM` uses a cubic B-spline with four or more controls. Open
  curves have count minus three spans. Periodic curves have count spans.
* `ZS_CLAMPED` has count minus three spans, at least four controls and
  interpolated endpoints. Optional breaks supply one strictly increasing
  value per span boundary, including both ends. End knots have multiplicity
  four. Interior knots are simple. Omit breaks for equal spacing.

Both B-splines accept one positive finite weight per point for rational
evaluation. Omitted weights equal one. The distinct-neighbor restriction
also applies to weighted controls. Derivatives through third order are
with respect to u, so their scale can change at unequal knot intervals.
Curvature requires nonzero speed and torsion also requires nonzero curvature.

## Travel and orientation

Give `zs_build` separate node storage and a positive absolute distance
tolerance. Start with at least one node per span plus one and allow extra
space for subdivision. The five-point Gauss–Legendre estimate is compared
with two half intervals down to depth 28. A zero count signals failure,
including exhausted space or precision. Discard partial nodes on failure.

The last node holds total distance in s. Pass evenly spaced distances to
`zs_inverse` and evaluate the returned parameters. Binary search brackets
a Newton iteration with bisection fallback. Distances wrap on loops.
Accuracy depends on numerical integration and inversion. Straight chords
can be shorter than traveled arcs, especially in tight turns.

Seed `zs_start` with a tangent and an independent up direction. Advance
`zs_transport` in path order with successive tangents. The discrete Bishop
frame uses the shortest rotation and reorthogonalizes at each step. Sample
bends finely. Opposite tangents have no unique shortest rotation. A lap
can accumulate geometric rotation even with zero local twist.

`zs_project` compares endpoints and refines sampled minima of squared
distance with bracketed Newton steps. Request a positive number of samples
per span. The minimum is 16. Increase density for sharp turns or large
weight ratios since multiple stationary points inside one interval may
hide the global minimum. Endpoint minima can have nonzero slope.

Check the sample or frame ok flag, table or span count, and scalar results
for failure. Invalid scalar results are NaN. Counts and capacities must
describe accessible arrays.
