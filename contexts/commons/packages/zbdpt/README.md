# zbdpt

This scalar bidirectional path tracer measures mean incoming irradiance
divided by pi over a camera face. The demo estimates the view factor
between two unit squares separated by one unit.

## Sampling

Set each face's origin and two edge vectors. Their cross product points
toward the active side. A triangle spans the origin and the two edge tips.
A quad spans the full parallelogram. Split other planar quads along a
diagonal. Back faces absorb. Use distinct surfaces with disjoint interiors.

Set diffuse reflectance `rho` in [0,1], or select `mirror` for ideal
reflection with that reflectance. Positive `emission` adds constant
radiance. The camera index selects a surface that can also scatter and
emit. Its own emission is excluded from the measurement.

Call `zb_trace` with a scene, a seeded 64-bit state and a separate sample.
All storage belongs to the caller. Average `bdpt` over calls. The paired
`pt` estimate uses the same camera walk alone. Both walks start uniformly
in area, with cosine directions. Light selection covers the union of
emitting faces. Roulette survival equals reflectance, cancelling that factor
on sampled bounces. Depth limits total vertices including both endpoints,
so a finite depth truncates the reflection series.

Scenes support 64 faces and depths 2 through 32. Use vector lengths up to
1e20, edge cross product length above 1e-18 and emission up to 1e100.
Invalid input or a failed numerical evaluation returns false and leaves
outputs unchanged.

## Weights

Order vertices from light to camera. For each vertex supply the area
density from the light side and the density from the camera side, including
survival at the preceding bounce. The first forward and last reverse
densities select the endpoints. For n vertices, `zb_weights` writes n+1
values to a separate array. Entry s uses the first s forward factors and
the last n-s reverse factors. This includes paths that hit either endpoint
by chance. Squared products are normalized after shifting log densities
by the largest feasible value.

A diffuse edge contributes the product of the two facing cosines divided
by pi times squared distance. At an ideal mirror the reflected direction
is deterministic. Expressing the constraint in projected solid angle gives
the same delta factor in either direction. It cancels from relative
densities. A delta at index i excludes connections i and i+1. A path
with no feasible strategy returns false.

## Checks

The tests compare a closed uniform box against the geometric sum
Le/(1-rho), and parallel panels against their exact view factor.
A divider blocks every direct path between a wall and a ceiling strip.
The floor provides indirect illumination for the paired variance test.
