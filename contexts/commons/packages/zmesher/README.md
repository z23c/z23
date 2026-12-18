# zmesher

Allocation-free C23 geometry for small engineering meshes. Coordinates use
right-handed Cartesian axes in meters. Indices start at zero. Link libm.

```sh
cc -std=c23 -O2 -Iinclude src/zmesher.c app/main.c -lm -o demo
cc -std=c23 -O2 -Iinclude src/zmesher.c tests/test_zmesher.c -lm -o test_mesh
./demo
./test_mesh
```

Pass separate, correctly sized arrays for inputs, workspace and outputs.
Capacities count elements. A zero count or false indicates failure. Result
buffers and counts are cleared on failure. Scratch has no persistent state.

* Bowyer–Watson insertion takes 2n+1 workspace entries for n distinct points.
  Allow 2n−5 output faces or use a tighter known bound. Faces are CCW.
  Collinear hull edges are allowed. An entirely collinear set fails.
  The final pass checks circumcircles and exposed edges.
* Triangle quality reports signed area, extreme angles in radians and
  circumradius divided by twice the inradius. Smoothing and refinement
  expect an indexed conforming CCW manifold. Smoothing visits vertices
  sequentially, skipping boundary vertices and rejecting nonpositive moves.
  Refinement bisects the longest edge of the largest oversized face and
  splits its neighbor at the same midpoint. Both operations retain the input.
* Number a convex hex around the bottom face counterclockwise viewed from
  above, then the matching top face. Six tets share diagonal 0–6. Neighboring
  cells must agree on face diagonals. For warped faces the diagonal defines
  the piecewise planar surface. Tet quality requires positive orientation and
  gives determinant / 6, minimum interior dihedral in radians and 3r/R
  (one for a regular tet).

Predicates use long double arithmetic with a relative incircle tolerance.
Coordinates are bounded to ±1e30 m. Quality queries reject absolute triangle
determinants or positive tet determinants below 1e−50 in SI units. Rescale
ill-conditioned data before use. Near degeneracy or an insufficient finite
enclosing triangle can cause triangulation to fail. These routines use
linear scans and quadratic verification for small caller-bounded workloads.

Licensed under Apache-2.0.
