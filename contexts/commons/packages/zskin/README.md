# zskin

Allocation-free ISO C23 material evaluations. Compile src/*.c with -Iinclude
and link the math library. Run tests/test_zskin.c or app/main.c separately.
The package uses caller storage and has no cryptographic dependencies
(HASH_PQ_ONLY). The digest packs eight rounded 8-bit reference measurements
in order from the most significant byte. It is a regression check.

## Diffusion

Use the same length unit for radius, pitch and positive RGB mean free paths.
The point profile is singular at zero. Multiplying by the radial area element
gives a mixture of exponential densities with scales d and 3d and masses
A/4 and 3A/4. The kernel integrates those densities exactly between half-pitch
boundaries, splits noncentral bins equally between signs and folds overflow
into the outside pair. Radius zero gives one unit tap. Two orthogonal passes
approximate the disk profile. Multiply by albedo once and reserve the
specular fraction for the two mirror lobes (normal reflectance 0.028).

## Fiber

Use elevations in [-pi/2, pi/2], azimuths in [-pi, pi], tilt in [0,0.4],
width in [0.001,1] and nonnegative RGB absorption. This is a reduced cylindrical
model with two glints and forward transmission. Unit-area tents in the sum
of elevations peak at -2 tilt, zero and +4 tilt. The azimuth densities depend
on the cosine of the difference. Path length depends on the squared sine of
half the elevation difference. Swapping directions preserves every term.

Each shape integrates to at most one under solid angle since the elevation
Jacobian is at most one. Attenuation only decreases the path budgets, which
sum to F + (1-F)^2 (1+F) = 1 - F^2 (1-F). F is fixed at 0.046. Values are
densities and can exceed one. No multiple scattering compensation is applied.

## Leaves

Use unit vectors and one evaluation per channel. Same-side reflection and
opposite-side transmission divide their budgets between diffuse and glossy
terms. The cosine-weighted diffuse integral is at most one including wrap.
The glossy density integrates to one about its axis before clipping and
projection. Thus the total projected integral cannot exceed the sum of
the two coefficients. Invalid inputs leave the output unchanged.

For a y-up plant rotate each rest offset then add its deformed parent
position. The three rotations preserve length and sum to at most 0.42 radians
in absolute angle. Share time across the plant and vary phase by branch.
