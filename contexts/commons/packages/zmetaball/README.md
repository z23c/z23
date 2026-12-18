# zmetaball

Sample a negative-inside field on a cubic lattice. A callback returns its value
and analytic gradient at any point. Keep its data immutable and separate from
the working arrays. The outer layer must be strictly positive. Use a spacing
that resolves the features and gives distinct coordinates.

For a ball of radius r and weight w the contribution subtracted from the level
is w times max(0, 1 − distance²/r²)³. The first two derivatives vanish at the
support boundary. Union takes the minimum, intersection the maximum, and
difference the maximum with the second operand negated. A tie uses the first
gradient. Hard joins can have discontinuous normals.

## Storage

Supply (cells + 1)³ nodes and disjoint vertex and triangle arrays. Counts are
in elements. On success read nv and nf and use zero-based triangle indices.
On failure discard the partial arrays. For each cube allow at most twelve
triangles for marching or six for dual contouring. Allow eight vertex slots
per lattice node for marching or one per cell for dual contouring.

- zm_march uses six tetrahedra around the same body diagonal in every cube.
  Shared faces have identical splits. Crossings share indexed vertices, with
  exact zeros assigned to the outside and welded at their lattice node.
  Normals use the analytic gradient at the linearly interpolated point.
- zm_dual bisects crossing edges and fits one vertex per active cell. zm_qef
  normalizes plane normals and diagonalizes the centered Gram matrix with
  Jacobi rotations. Tikhonov damping anchors unconstrained directions at
  the mass point. If needed it searches cell faces, edges and corners.
- zm_measure needs a scratch table with at least as many entries as vertices
  and distinct edges. Three entries per triangle suffice for a closed mesh.
  It checks opposite edge pairs and returns signed volume and Euler
  characteristic. A connected sphere-like surface has Euler characteristic 2.

Use regular surfaces with nonzero crossing gradients. Singular contacts and
multiple sheets in one dual cell may require finer sampling. Edge pairing
alone cannot establish connectedness or rule out self-intersections.

See app/main.c for a two-ball example and tests/test_zmetaball.c for the
sphere, box and rank-deficient plane systems.
