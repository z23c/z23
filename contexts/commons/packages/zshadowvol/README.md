# zshadowvol

Build a finite, closed triangle volume and measure its signed winding at a
receiver. See `app/main.c` for a complete call.

## Inputs and storage

Pass a closed, outward-oriented indexed surface to `zv_build`. Every edge
must have two opposite uses and every vertex one connected fan. Supply an
embedded surface and keep point lights outside the solid. The builder checks
connectivity and degeneracy. It does not detect self-intersection.

For `ZV_SUN`, `light` points toward the sun. For `ZV_POINT`, it is a position.
Each far vertex moves a positive finite world-space distance away from the
light along its ray. Choose the distance to place the triangulated far cap
beyond all receivers of interest.

Initialize a zeroed `zv_volume` with four disjoint arrays and capacities in
elements. For V vertices and F triangles, allow F adjacency records, 3F/2
edges and 5F triangles. Convex meshes use 2V vertices. Saddles may need
extra copies to separate disconnected lit runs at one vertex. A conservative
vertex bound is 2(V + 3F). Keep input, output and descriptor storage separate.
On failure discard array contents before reuse. Keep all four arrays alive
and unchanged while querying.

## Geometry and counts

Neighbor k lies across the edge from corner k to corner (k + 1) modulo 3.
Only a strictly positive facing sign is lit. Each lit face owns its boundary
against dark or grazing neighbors. The near cap uses the lit triangles and
the far cap reverses their extruded copies. Edge indices address the near
half of the vertex array. Add half the vertex count for far indices.

The viewing ray extends from eye through receiver. Z-fail sums signed exits
beyond the receiver. Z-pass starts with eye winding and applies crossings up
to the receiver. A coincident eye uses a line parallel to the x axis.
Nonzero winding indicates shadow within the finite volume. Overlapping
shadows can have winding above one. Beyond the far cap the volume ends
even if a light ray remains blocked.

Predicates use exact signed products of binary64 coordinates. Extruded
coordinates round to double precision. For shared edges and surface points
the viewing line shifts symbolically by (t, t², t³) as positive t approaches
zero. Both stencil methods use this boundary rule. The two digests cover
ordered silhouette geometry and indexed volume geometry respectively,
using little-endian words with signed zero normalized.
