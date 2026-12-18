# zsphfluid

A double precision, equal-mass 3D particle solver. The caller supplies
disjoint arrays of `n` particles and `n` work records. See `app/main.c`
for a falling cube. Compile both C sources in `src` with the public
include directory and the standard math library.

`zs_build` indexes the box from the origin to `box` in cells of side
`h`. It computes density including self contribution, and the reciprocal
squared row norm of the normalized density Jacobian as `alpha`.
The Wendland C2 kernel has support radius `h`. For q = r/h below one
its value is 21 (1-q)^4 (1+4q) / (2 pi h^3).

After a build or successful step, `zs_neighbors` writes the other indices
strictly inside the radius to a separate array of at least n-1 slots.
Rebuild after changing particle positions or grid parameters. Queries
scan 27 cells and filter bucket collisions. With bounded occupancy and
well distributed hashes a sweep takes expected O(n) time and O(n) storage.
Dense clusters can require quadratic work.

`zs_step` applies gravity, XSPH mixing, approaching-pair viscosity and
Akinci cohesion. The first DFSPH projection limits predicted compression.
Advection is limited to 0.2 h per substep. Box contacts cancel outward
normal velocity and preserve tangential motion. A positional correction
limits measured density to rho0 within one part per million. Lower density
is allowed at exposed surfaces. The second projection bounds the absolute
normalized density rate by 0.0001 per second. `zs_project` runs this
signed velocity solve alone.

Use positive mass and reference density in [1e-16, 1e16], radius in
[1e-8, 1e8], duration in [1e-12, 1e6], mixing in [0, 1], and viscosity
and cohesion in [0, 1e8]. Vector components are limited to magnitude
1e12 and each box axis to half the signed integer cell range.
Invalid inputs, unresolved constraints and exhaustion of the 4096
substeps return false. A failed solve can leave partial updates.
