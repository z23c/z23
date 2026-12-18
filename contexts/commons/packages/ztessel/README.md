# ztessel

Include `ztessel/ztessel.h` and compile `src/ztessel.c` with the math library.
Supply three positions and unit normals in A, B, C order. Barycentric
coordinates use that order and must be nonnegative with sum one.
Keep input and output storage separate.

* `zt_build` constructs ten cubic position controls and six quadratic
  normal controls. The indices are powers of A, B, C. `zt_pn` evaluates
  the position and unit shading normal from those controls.
* `zt_phong` blends the linear point toward the weighted sum of its three
  tangent plane projections. Alpha ranges from zero to one. The shading
  normal is the normalized linear blend of vertex normals.
* `zt_factor` takes projected pixel coordinates and unit normals in a
  common frame. It rounds up the pixel length divided by target pixels
  per segment, scaled by one plus curvature weight times normal difference
  length. The integer result ranges from 1 to 64. Zero indicates failure.
* `zt_count` gives the required number of output triangles for AB, BC, CA,
  or zero for invalid counts. Pass that capacity to `zt_emit`. Equal
  factors give a regular grid. Unequal factors join each boundary to an
  inset grid at the highest resolution, using a center fan at low counts.
  Winding follows the input in parameter space.

For continuous seams use identical endpoint positions, normals, projected
coordinates and factor settings on both sides. The optional height function
receives an undisplaced sample and a read-only context. Return the signed
distance along its normal. Use the same deterministic function and data
across a seam. Samples may repeat. A null function leaves positions unchanged.
The emitted normals are the original patch normals.

Boolean operations report failure for invalid inputs or undefined geometry,
including zero area, opposing normals with a vanishing sum, and arithmetic
outside the supported finite range. Use only successfully constructed
patches. Discard the output on failure since emission can stop partway.
