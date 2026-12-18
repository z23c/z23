# zremesh

The four passes of Botsch–Kobbelt isotropic remeshing operate on an oriented
triangle surface. Include `zremesh/zremesh.h` and compile both source files
with the C23 math library. See `app/main.c` for a complete call.

Fill a zero-initialized `zr_mesh` with up to 256 points and 512 faces using
zero-based indices. List sharp edges once each in `feature`. Edges incident
to one face are automatically marked as boundary edges. Every vertex must
have one connected fan. Adjacent faces must traverse shared edges in opposite
directions. Use point norms at most 1e50 and doubled face areas above 1e-60.

Pass distinct input, output and quality objects to `zremesh`. The target
length L must be positive and at most 1e50. Choose 0 to 128 rounds and a
relaxation factor from 0 to 1. Zero rounds measures the original mesh.
All working storage is bounded and local to the call. Allow 256 KiB of
stack for the routine. Invalid data and capacity exhaustion leave both
outputs unchanged. Vertex and face indices may change on success.

1. Bisect the longest edge above 4L/3 until none remain. Subedges inherit
   sharp and boundary markings.
2. Merge eligible endpoints below 4L/5 in shortest-first order. A merge
   must satisfy the link condition, keep constrained vertices in place,
   preserve incident face orientation and avoid new edges above 4L/3.
3. Exchange convex interior diagonals when squared valence error decreases.
   Boundary vertices aim for four neighbors and interior vertices for six.
4. Visit unconstrained points in index order. Project the mean neighbor
   displacement onto the plane perpendicular to the area-weighted normal,
   scale by the relaxation factor and reject any local face reversal.

Tangential motion preserves a flat sheet and removes first-order normal
motion. Finite steps can change curvature, and connectivity changes can
change enclosed volume. Local orientation checks do not detect distant
surface intersections. Constraints can prevent the target length from
being reached.

The report includes Euler characteristic, minimum angle in radians, edge
length extrema, edit counts and a 64-bit digest of ordered coordinates,
faces, sharp pairs and quality measurements. Reproducibility assumes the
same input ordering and floating-point arithmetic.
