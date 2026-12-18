# zmeshcut

Split a closed triangle surface on the plane `dot(n, p) = d`. The positive
piece holds points with larger dot products. Its new faces point along
`-n`, and the negative piece has the opposite cap winding.

## Calling the library

Include `zmeshcut/zmeshcut.h` and compile the three sources in `src` with
the math library. See `app/main.c` for a tetrahedron split.

Supply outward counterclockwise triangles with identical positions on shared
edges. Each corner carries its own UV pair and normal. Both attributes are
interpolated linearly on split edges. Cap UVs use an orthonormal plane basis
relative to the first boundary point. Cap normals are unit length.

Set each output mesh's `faces` and `capacity`. Pass disjoint storage for
both descriptors, both triangle arrays, the input and the edge workspace.
All pointers must be valid, including for zero counts. For a transverse cut
of F triangles, 2F workspace entries and 4F triangles per output suffice.
Allow extra workspace for coplanar triangles, which contribute up to three
edges each before cancellation. On success the final `cap_count` triangles
of each output are caps. On failure the descriptors remain unchanged and
array contents may have changed.

## Geometry

The splitter cancels opposite planar edges, follows directed loops, bridges
holes and clips ears while retaining intermediate boundary vertices.
Measurement integrates signed tetrahedra at unit density. The tensor uses
the center of mass as origin and the input coordinate axes. Empty pieces
have zero moments. Edge pairing checks take quadratic time.

Use finite coordinates, a nonzero normal and a consistently oriented,
embedded surface. The calculations use double precision. Near-coincident
features, underflow, or a cut through a saddle vertex can make the section
ambiguous. A range or topology error can result. Edge checks do not detect
all self-intersections.
