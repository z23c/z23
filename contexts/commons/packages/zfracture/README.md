# zfracture

Partition a uniform box into up to 32 convex cells. Each site owns the points
no farther from it than from any other site. The clipper preserves outward
winding and closes each cut by reversing the exposed edge loop. Signed
tetrahedral moments give volume, centroid and the full centroidal inertia
tensor in the original axes. Use metres, kilograms and seconds.

Pass distinct sites inside the closed box and disjoint buffers. Allocate the
large mesh in caller storage with sufficient space. Discard it on failure.
The integration formulas are analytic with binary64 rounding. Use local
coordinates. Bounds beyond 1e8 times the corresponding extent, unresolved
geometry, nonfinite results and a relative volume discrepancy above 1e-10
can cause rejection. The digest checks active fields in order, including
floating-point bits, for repeatability under identical arithmetic settings.
It provides no authentication. HASH_PQ_ONLY applies.

Zero initialize a graph, set its cell count, mark anchors and supply unique
undirected bonds with positive strengths in newtons. Each impact compares
the magnitude of impulse divided by duration against every incident bond.
Only strictly greater force breaks a bond. Island zero is supported.
Free components use one plus their lowest cell index. The new free mass
and any already free struck component still connected to the hit share
a common velocity increment equal to impulse divided by participating mass.
When none participates, supports absorb the impulse. Other free components
coast. Failed impacts leave the graph unchanged.

Run from this directory, substituting app/main.c for the demonstration.

```sh
cc -std=c23 -O2 -Wall -Wextra -Werror -pedantic -Iinclude src/*.c tests/test_zfracture.c -lm -o check
./check
```
