# zvoronoifrac

Partition a convex solid into unit-density shards. Supply an axis-aligned
box in `zvf_body`. For a convex hull, add up to ten supporting planes to
its bounding box. Each plane retains points satisfying
`dot(x - point, normal) <= 0`. Set the cut count to zero for a plain box.

Pass one to 24 distinct sites inside the solid to `zvf_fracture`. Reserve
one `zvf_shard` per site in a separate array. Large arrays are best placed
in static storage. On success, index i describes site i. On failure,
discard the output. Coordinates and normal components must be finite
with magnitude at most 1e40. Choose units that keep cuts and sites
separated at double precision. Degenerate cells can cause failure.

Each outward face lists its vertices in world coordinates and the
neighbor index or `ZVF_WALL`. The symmetric `area[j]` entries measure
shared area with site j. Zero means no bond. Multiply the area by
cohesive strength to obtain a force limit.

Face triangles form signed tetrahedra about the site for volume and
centroid integration. A second pass about the centroid integrates the
quadratic moments directly. The symmetric inertia matrix uses world
axes through the centroid. Multiply volume and inertia by density for
a uniform material. All integrations are analytic up to rounding.

`zvf_seed` samples uniform directions with radial distance R times the
square of a uniform variate. At distance d the stress is
`stress * (1 - d/R)`. Only points inside the solid at or above threshold
are retained. Supply a positive radius up to 1e40, nonnegative stress
and threshold, and storage for at most 24 sites. The return value counts
accepted points after at most 128 trials per requested site. Invalid
inputs and fully suppressed impacts yield zero.
