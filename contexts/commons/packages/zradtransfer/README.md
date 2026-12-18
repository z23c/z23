# zradtransfer

Supply disjoint arrays of n patches, n states and n² doubles.
Capacities count elements. List each convex planar triangle or quad
counterclockwise from its emitting side. Use finite coordinates in
scene units, nonnegative emission and reflectance in [0, 1) per band.
Both `zr_build` and `zr_solve` reject perfectly reflecting materials.

Call `zr_build` after geometry changes. The optional visibility function
receives each unordered pair once, lower index first. A false result
blocks the entire pair. Subdivide patches for partial shadows.

The row-major entry F[i,j] is the fraction leaving i that reaches j.
The contour integral uses an analytical logarithmic edge primitive,
shared-corner integration and adaptive 16-point quadrature (up to 16 subdivisions per branch). Both directions
share a single area-weighted exchange. Any excess row scales incident
pairs together. Missing row weight escapes the scene.

Call `zr_solve` with a separate report. Each solve starts at emission.
One step is a Gauss-Seidel sweep or a Southwell shot from the largest
area-weighted sum of unshot channels, breaking ties by lowest index.
The residual is the maximum absolute component of E + rho F B - B.
ZR_LIMIT retains the current solution when the step limit is reached.
For a shooting preview, add rho times ambient to B.
The estimate divides intercepted unshot power by effective loss area
and is zero when loss vanishes. Reported fluxes exclude this estimate.

Compile app/main.c with src/zradtransfer.c, the include directory and
the math library. The demo prints the floor response to a warm emitter.
