# zgeodesic

Intrinsic distance on connected triangular surfaces in three dimensions.
Compile the files in `src` with C23, add `include` to the header search path
and link the math library. See `app/main.c` for a complete example.

Supply one `zg_vertex` per point and one `zg_face` per triangle to `zg_build`.
Use disjoint arrays and zero-based indices. Keep the mesh and its two work
arrays intact between calls. The input points and triangles can be reused
after assembly. Supply a manifold triangulation with finite coordinates,
positive face areas and no isolated vertices. Topology is assumed.

Each face stores half cotangents opposite its three edges. `zg_apply` sums
their symmetric edge contributions into a separate output array. Both arrays
need at least one double per vertex. The resulting positive semidefinite
stiffness has constants in its kernel. Vertex mass is either one third of
each incident area or the mixed Voronoi area with half an obtuse triangle
assigned to its obtuse corner. Curvature is the integrated angle defect
using a full turn at every vertex, intended for closed surfaces. Subtract
pi at boundary vertices for the boundary turning angle.

`zg_distance` takes one to n source indices. For each unit impulse the heat
step uses the square of the mean distinct edge length. The negative unit
heat gradient on each face contributes to the weak divergence with the
positive stiffness sign convention. A flat face field contributes zero.
Both systems use conjugate gradients with a limit of 4n iterations.
The Poisson solve pins the source at zero. Negative estimates are clipped
to zero. Each vertex retains the smallest distance and its source index
in `owner`. The first source wins ties except at a source itself.

After a successful solve, `zg_path` follows the edge of steepest distance
decrease at each vertex. It returns the number of indices including both
endpoints, or zero for invalid input, insufficient space or a local minimum.
Distances are approximations and depend on mesh quality. Boolean operations
return false for rejected input or numerical failure. Discard partial results
on failure.
