# zharmonic

Deform a mesh inside a closed triangular cage. Supply finite double precision
positions and outward oriented faces with zero-based indices. The caller
provides all arrays and ensures a closed surface without self-intersections.

For each rest point, store one packed row of coefficients.

- `zh_mvc` writes one weight per vertex. It integrates directions over
  spherical triangles and uses planar barycentric coordinates on the surface.
  Edges and vertices reduce to two weights and one weight, respectively.
- `zh_green` takes an interior point. It writes vertex weights followed by
  one coefficient per face, using solid angles and inverse distance integrals.
  For each new pose, call `zh_normals` once to obtain oriented unit normals
  scaled by the root mean square of the two tangential stretches.

Pass the rows and new positions to `zh_deform`. Include the scaled normals
for Green coordinates. For mean values, pass a null pointer and zero faces.
All capacities count elements. Keep outputs separate from inputs and discard
the output of a failed call. See `app/main.c` for a tetrahedron example.

Both methods reproduce rigid motion and uniform positive scaling. Mean
values also reproduce affine shear. Green coordinates can reduce angular
distortion under shear. Neither method guarantees volume preservation.
